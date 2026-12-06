/// Permissionless execution of an exact, admitted native-oracle question.
module aea.oracle_issue_input;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.handler;
import aea.hashing;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.oracle_action;
import aea.oracle_intent;
import aea.oracle_intent_record;
import aea.oracle_request;
import aea.persistence : sol_get_clock_sysvar, reconcileReceipts;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.state;

enum OracleIssueStatus : ulong
{
    ok,
    shape = 1120,
    binding,
    authority,
    revision,
    address,
    observation,
    budget,
    hash,
    postcondition,
}

private struct Context
{
    AccountLayout layout;
    AgentState state;
    SnapshotView snapshot;
    OracleIntentView question;
    OracleRequestPermit permit;
    OracleRequestQuote quote;
    PdaSigner treasury;
    ubyte[32][8] hashes;
    ubyte[32] instructionHash;
    ulong[8] rentEpochs;
    ulong questionRevision, treasuryBalance;
}

@safe pure nothrow @nogc
private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

@safe pure nothrow @nogc
private void data(const(ubyte)[] bytes, ref const Context context, size_t index,
        ref const(ubyte)[] output)
{
    ref const AccountView account = context.layout.original.accounts[index];
    output = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
}

@safe pure nothrow @nogc
private ulong roles(const(ubyte)[] bytes, ref const Context context)
{
    ref const Frame frame = context.layout.original;
    if (frame.count != 8)
        return OracleIssueStatus.binding;
    foreach (i; 0 .. 8)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex != i || account.executable)
            return OracleIssueStatus.binding;
        const writable = i >= 2 && i != 5;
        if (account.writable != writable || account.signer)
            return OracleIssueStatus.authority;
        const owner = bytes[account.ownerOffset .. account.ownerOffset + 32];
        switch (i)
        {
        case 0:
        case 1:
        case 2:
        case 5:
            if (!equalBytes(owner, context.layout.program[]))
                return OracleIssueStatus.binding;
            break;
        case 3:
        case 4:
        case 7:
            if (!allZero(owner) || account.dataLength != 0)
                return OracleIssueStatus.binding;
            break;
        case 6:
            break; // Native Request quote validates the registry owner and shape.
        default:
            return OracleIssueStatus.binding;
        }
    }
    return 0;
}

private ulong load(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    const captured = captureLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (captured != DecodeStatus.ok)
        return cast(ulong) captured;
    const checked = roles(bytes, context);
    if (checked != 0)
        return checked;
    const(ubyte)[] raw;
    data(bytes, context, 0, raw);
    if (decodeCore(raw, context.state.core) != StateStatus.ok)
        return OracleIssueStatus.shape;
    ref const Core core = context.state.core;
    static foreach (i, field; ["agent", "journal", "treasury", "receipts"])
        if (!equalBytes(__traits(getMember, core, field)[], context.layout.keys[[0, 1, 3, 5][i]][]))
            return OracleIssueStatus.binding;
    data(bytes, context, 1, raw);
    ActionState action;
    const authenticated = authenticateActionRecord(raw, context.layout.program, action);
    if (authenticated != SnapshotStatus.ok)
        return cast(ulong) authenticated;
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    if (validatePair(core, action.journal) != StateStatus.ok)
        return OracleIssueStatus.shape;
    data(bytes, context, 5, raw);
    const receiptContext = ReceiptContext(context.layout.program, core.receipts, core.agent, core
            .journal);
    ReceiptHead head;
    const receipts = validateReceiptPage(raw, receiptContext, head);
    if (receipts != ReceiptStatus.ok)
        return cast(ulong) receipts;
    context.treasuryBalance = number!8(bytes, context.layout.original.accounts[3].lamportsOffset);
    foreach (i; 0 .. 8)
        context.rentEpochs[i] = number!8(bytes, context.layout.original.accounts[i].rentOffset);
    return reconcileReceipts(context.state, head);
}

private ulong command(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected) || selected
            .opcode != 0x3d)
        return OracleIssueStatus.shape;
    const wire = selected.wire;
    if (wire.length != 28 || wire[1] != 1 || number!2(wire, 2) != 24)
        return OracleIssueStatus.shape;
    if (number!8(wire, 4) != context.state.core.revision || number!8(wire, 12) != context.state
            .journal.revision)
        return OracleIssueStatus.revision;
    context.questionRevision = number!8(wire, 20);
    ubyte[40] clock;
    ubyte[24] rent;
    if (sol_get_clock_sysvar(clock.ptr) != 0 || sol_get_rent_sysvar(rent.ptr) != 0)
        return OracleIssueStatus.observation;
    if (number!8(rent[], 8) != 0x4000000000000000UL)
        return OracleIssueStatus.observation;
    context.permit = OracleRequestPermit.init;
    context.permit.registry = 6;
    context.permit.response = 7;
    context.permit.slot = number!8(clock[], 0);
    context.permit.rentPerByte = number!8(rent[], 0);
    context.permit.maximumDebit = context.state.core.reserved;
    return 0;
}

private bool derive(string domain, bool sequence)(ref const Context context, ubyte index,
        ref PdaSigner output) @system nothrow @nogc
{
    output = PdaSigner.init;
    output.accountIndex = index;
    output.count = sequence ? 3 : 2;
    output.lengths[0] = domain.length;
    static foreach (i, ch; domain)
        output.seeds[0][i] = ch;
    output.lengths[1] = 32;
    output.seeds[1] = context.state.core.agent;
    static if (sequence)
    {
        output.lengths[2] = 8;
        static foreach (i; 0 .. 8)
            output.seeds[2][i] = cast(ubyte)(context.state.core.activeSequence >> (8 * i));
    }
    SolSeed[3] seeds;
    foreach (i; 0 .. output.count)
        seeds[i] = SolSeed(output.seeds[i].ptr, output.lengths[i]);
    ubyte[32] address;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, output.count, context.layout.program.ptr, address.ptr, &bump) != 0)
        return false;
    if (!equalBytes(address[], context.layout.keys[index][]))
        return false;
    output.lengths[output.count] = 1;
    output.seeds[output.count][0] = bump;
    ++output.count;
    return true;
}

private bool protect(const(ubyte)[] bytes, ref Context context, bool compare, bool requested)
@system nothrow @nogc
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    ubyte[32] digest;
    foreach (i; 0 .. 8)
    {
        ref const AccountView account = frame.accounts[i];
        if (number!8(bytes, account.rentOffset) != context.rentEpochs[i])
            return false;
        if (i == 3 || i == 4 || (requested && i >= 6))
            continue;
        const input = HashInput(bytes[account.recordOffset .. account.dataOffset],
                bytes[account.dataOffset .. account.dataOffset + account.dataLength], null);
        if (!hashParts(input, digest))
            return false;
        if (compare)
        {
            if (!equalBytes(digest[], context.hashes[i][]))
                return false;
        }
        else
            context.hashes[i] = digest;
    }
    const input = HashInput(null, bytes[frame.instructionOffset .. frame.programOffset], null);
    if (!hashParts(input, digest))
        return false;
    if (compare)
        return equalBytes(digest[], context.instructionHash[]);
    context.instructionHash = digest;
    return true;
}

@safe pure nothrow @nogc
private bool balances(const(ubyte)[] bytes, ref const Context context, bool requested)
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    foreach (i; [3, 4])
    {
        ref const AccountView account = frame.accounts[i];
        if (account.dataLength != 0 || !allZero(bytes[account.ownerOffset .. account.ownerOffset + 32]))
            return false;
        const wanted = i == 3 ? context.treasuryBalance - context.quote.funding : requested ? context
            .quote.receipt.payerRemaining : context.quote.openingBalance;
        if (number!8(bytes, account.lamportsOffset) != wanted)
            return false;
    }
    return true;
}

private ulong fund(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    if (context.quote.funding == 0)
        return 0;
    ubyte[12] wire;
    wire[0] = 2;
    static foreach (i; 0 .. 8)
        wire[4 + i] = cast(ubyte)(context.quote.funding >> (8 * i));
    CpiRequest request;
    request.data = wire[];
    request.count = 2;
    request.signerCount = 1;
    request.signers[0] = context.treasury;
    foreach (i; 0 .. 2)
    {
        request.accounts[i].index = cast(ubyte)(3 + i);
        request.accounts[i].key = context.layout.keys[3 + i];
        request.accounts[i].writable = true;
        request.accounts[i].signer = i == 0;
    }
    CpiResult result;
    const status = invoke(bytes, context.layout, request, result);
    return cast(ulong) status;
}

pragma(inline, false)
private ulong publish(ubyte[] bytes, ref Context context, ref const Plan!OracleIntent plan,
        ref const OracleRequestReceipt receipt) @system nothrow @nogc
{
    if (receipt != context.quote.receipt || !balances(bytes, context, true))
        return OracleIssueStatus.postcondition;
    if (!protect(bytes, context, true, true))
        return OracleIssueStatus.postcondition;
    ref const AccountView account = context.layout.original.accounts[2];
    // Pure plan was admitted before either CPI. No account write precedes this
    // header rewrite, and no fallible operation follows it.
    return cast(ulong) rewriteOracleIntent(context.question, plan.state,
            bytes[account.dataOffset .. account.dataOffset + account.dataLength]);
}

pragma(inline, false)
private ulong execute(ubyte[] bytes, ref Context context, ref const Plan!OracleIntent plan)
@system nothrow @nogc
{
    if (plan.effectCount != 1 || plan.effects[0] != Fx(FxTag.persistOracleIntent, 2, 1))
        return OracleIssueStatus.postcondition;
    if (!protect(bytes, context, false, false))
        return OracleIssueStatus.hash;
    const funded = fund(bytes, context);
    if (funded != 0)
        return funded;
    if (!balances(bytes, context, false) || !protect(bytes, context, true, false))
        return OracleIssueStatus.postcondition;
    context.permit.maximumDebit = context.quote.receipt.debit;
    context.permit.useQuote(context.quote);
    Result!OracleRequestReceipt result;
    requestOracle(bytes, context.layout, context.permit, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleRequestReceipt receipt) { return publish(bytes, context, plan, receipt); });
}

pragma(inline, false)
private ulong admit(ubyte[] bytes, ref Context context, ref const OracleRequestQuote quote)
@system nothrow @nogc
{
    if (quote.funding > context.treasuryBalance)
        return OracleIssueStatus.budget;
    if (context.treasuryBalance - quote.funding < context.state.core.reserveFloor)
        return OracleIssueStatus.budget;
    context.quote = quote;
    const observed = OracleIssue(quote.receipt, quote.openingBalance, quote.funding);
    Result!(Plan!OracleIntent) result;
    issueOracleIntent(context.state.core, context.state.journal, context.question, observed, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!OracleIntent plan) { return execute(bytes, context, plan); });
}

pragma(inline, false)
private ulong prepare(ubyte[] bytes, ref Context context, ref const OracleIntentView question)
@system nothrow @nogc
{
    if (question.state.revision != context.questionRevision)
        return OracleIssueStatus.revision;
    if (!equalBytes(question.state.purse[], context.layout.keys[4][])
            || !equalBytes(question.state.response[], context.layout.keys[7][]))
        return OracleIssueStatus.binding;
    PdaSigner questionSigner;
    if (!derive!("aea-h2-question", true)(context, 2, questionSigner))
        return OracleIssueStatus.address;
    if (!derive!("aea-h2-vault", false)(context, 3, context.treasury))
        return OracleIssueStatus.address;
    if (!derive!("aea-h2-oracle", false)(context, 4, context.permit.payer))
        return OracleIssueStatus.address;
    context.question = question;
    context.permit.wire = question.wire;
    Result!OracleRequestQuote result;
    quoteOracleRequest(bytes, context.layout, context.permit, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleRequestQuote value) { return admit(bytes, context, value); });
}

pragma(inline, false)
private ulong question(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    OracleActionContext bound;
    bound.core = context.state.core;
    bound.journal = context.state.journal;
    bound.program = context.layout.program;
    bound.question = context.layout.keys[2];
    context.snapshot.bytes(bound.snapshot);
    const(ubyte)[] raw;
    data(bytes, context, 2, raw);
    Result!OracleIntentView result;
    authenticateOracleQuestion(bound, raw, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleIntentView value) { return prepare(bytes, context, value); });
}

ulong runOracleIssueInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    auto status = load(bytes, context);
    if (status == 0)
        status = command(bytes, context);
    return status == 0 ? question(bytes, context) : status;
}
