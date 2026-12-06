/// Permissionless recovery of terminal oracle requests without usable advice.
module aea.oracle_cleanup_input;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.creation_policy : creationRent;
import aea.decision;
import aea.decision_record;
import aea.oracle_consumption;
import aea.oracle_funding;
import aea.handler;
import aea.hashing;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.oracle_action;
import aea.oracle_close;
import aea.oracle_intent;
import aea.oracle_intent_hash;
import aea.oracle_intent_record;
import aea.oracle_keys;
import aea.oracle_response;
import aea.persistence : sol_get_clock_sysvar, reconcileReceipts;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.state;

enum OracleCleanupStatus : ulong
{
    ok,
    shape = 1140,
    binding,
    authority,
    revision,
    address,
    clock,
    overflow,
    unfinished,
    decisionRequired,
    hash,
    postcondition,
}

private struct Context
{
    AccountLayout layout;
    AgentState state;
    SnapshotView snapshot;
    OracleIntentView question;
    OracleClosePermit permit;
    OracleCloseReceipt predicted;
    ubyte[32][8] hashes;
    ubyte[32] instructionHash;
    ulong[8] rentEpochs;
    ulong slot, questionRevision, treasuryBalance;
    Consumption[] consumption;
    bool funding;
}

private struct Consumption
{
    ubyte[decisionRecordBytes] record;
    OracleFunding provision;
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
    if (frame.count != (context.consumption.length ? 8 : 7))
        return OracleCleanupStatus.binding;
    ubyte[32] native;
    oracleProgramKey(native);
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex != i || account.executable)
            return OracleCleanupStatus.binding;
        if (account.writable != (i != 5) || account.signer)
            return OracleCleanupStatus.authority;
        const owner = bytes[account.ownerOffset .. account.ownerOffset + 32];
        switch (i)
        {
        case 0:
        case 1:
        case 2:
        case 5:
            if (!equalBytes(owner, context.layout.program[]))
                return OracleCleanupStatus.binding;
            break;
        case 3:
        case 4:
        case 7:
            if (!allZero(owner) || account.dataLength != 0)
                return OracleCleanupStatus.binding;
            break;
        case 6:
            if (!equalBytes(owner, native[]))
                return OracleCleanupStatus.binding;
            break;
        default:
            return OracleCleanupStatus.binding;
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
        return OracleCleanupStatus.shape;
    ref const Core core = context.state.core;
    static foreach (i, field; ["agent", "journal", "treasury", "receipts"])
        if (!equalBytes(__traits(getMember, core, field)[], context.layout.keys[[0, 1, 3, 5][i]][]))
            return OracleCleanupStatus.binding;
    data(bytes, context, 1, raw);
    ActionState action;
    const authenticated = authenticateActionRecord(raw, context.layout.program, action);
    if (authenticated != SnapshotStatus.ok)
        return cast(ulong) authenticated;
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    if (validatePair(core, action.journal) != StateStatus.ok)
        return OracleCleanupStatus.shape;
    data(bytes, context, 5, raw);
    const receiptContext = ReceiptContext(context.layout.program, core.receipts, core.agent, core
            .journal);
    ReceiptHead head;
    const receipts = validateReceiptPage(raw, receiptContext, head);
    if (receipts != ReceiptStatus.ok)
        return cast(ulong) receipts;
    context.treasuryBalance = number!8(bytes, context.layout.original.accounts[3].lamportsOffset);
    foreach (i; 0 .. context.layout.original.count)
        context.rentEpochs[i] = number!8(bytes, context.layout.original.accounts[i].rentOffset);
    return reconcileReceipts(context.state, head);
}

private ulong command(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected) || selected
            .opcode != (context.consumption.length ? 9 : 0x3e))
        return OracleCleanupStatus.shape;
    const wire = selected.wire;
    if (wire.length != 28 || wire[1] != 1 || number!2(wire, 2) != 24)
        return OracleCleanupStatus.shape;
    if (number!8(wire, 4) != context.state.core.revision || number!8(wire, 12) != context.state
            .journal.revision)
        return OracleCleanupStatus.revision;
    context.questionRevision = number!8(wire, 20);
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return OracleCleanupStatus.clock;
    context.slot = number!8(clock[], 0);
    if (context.slot < context.state.journal.completedSlot)
        return OracleCleanupStatus.clock;
    context.permit = OracleClosePermit.init;
    context.permit.response = 6;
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

private bool protect(const(ubyte)[] bytes, ref Context context, bool compare) @system nothrow @nogc
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    ubyte[32] digest;
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        if (number!8(bytes, account.rentOffset) != context.rentEpochs[i])
            return false;
        if (i == 3 || (context.funding ? i == 7 : (i == 4 || i == 6)))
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
private bool released(const(ubyte)[] bytes, ref const Context context, bool drained)
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    foreach (i; [3, 4])
    {
        ref const AccountView account = frame.accounts[i];
        if (account.dataLength != 0 || !allZero(bytes[account.ownerOffset .. account.ownerOffset + 32]))
            return false;
        const purse = drained ? 0UL : context.predicted.payerBalance;
        const treasury = context.treasuryBalance + (drained ? context.predicted.payerBalance : 0);
        if (number!8(bytes, account.lamportsOffset) != (i == 3 ? treasury : purse))
            return false;
    }
    ref const AccountView response = frame.accounts[6];
    ubyte[32] native;
    oracleProgramKey(native);
    if (!equalBytes(bytes[response.ownerOffset .. response.ownerOffset + 32], native[]))
        return false;
    return response.dataLength == 0 && number!8(bytes, response.lamportsOffset) == 0;
}

@safe pure nothrow @nogc
private bool statePlan(ref const AgentState before, ref const Plan!AgentState plan)
{
    if (plan.effectCount != 2 || validatePair(plan.state.core, plan.state.journal) != StateStatus.ok)
        return false;
    const core = before.core.revision, journal = before.journal.revision;
    if (core == ulong.max || journal == ulong.max)
        return false;
    if (plan.effects[0] != Fx(FxTag.persistJournal, journal + 1, journal))
        return false;
    return plan.effects[1] == Fx(FxTag.persistCore, core + 1, core);
}

pragma(inline, false)
private ulong persist(ubyte[] bytes, ref const Context context, ref const OracleIntentView terminal,
        ref const Plan!AgentState plan) @system nothrow @nogc
{
    if (!statePlan(context.state, plan))
        return OracleCleanupStatus.postcondition;
    ubyte[coreBytes] core;
    ubyte[actionRecordBytes] action = void;
    if (encodeCore(plan.state.core, core[]) != StateStatus.ok)
        return OracleCleanupStatus.postcondition;
    const encoded = encodeActionRecord(plan.state.journal, context.snapshot,
            plan.state.journal.intentHash, action[]);
    if (encoded != SnapshotStatus.ok)
        return OracleCleanupStatus.postcondition;
    ref const Frame frame = context.layout.original;
    ref const AccountView question = frame.accounts[2];
    const rewritten = rewriteOracleIntent(context.question, terminal.state,
            bytes[question.dataOffset .. question.dataOffset + question.dataLength]);
    if (rewritten != OracleIntentStatus.ok)
        return cast(ulong) rewritten;
    // Every proof and encoding passed. No fallible operation follows this write.
    copyBytes(core[], bytes[frame.accounts[0].dataOffset .. frame.accounts[0].dataOffset + coreBytes]);
    copyBytes(action[], bytes[frame.accounts[1].dataOffset .. frame.accounts[1].dataOffset + actionRecordBytes]);
    if (context.consumption.length)
        copyBytes(context.consumption[0].record[], bytes[frame.accounts[7].dataOffset .. frame
                .accounts[7].dataOffset + decisionRecordBytes]);
    return 0;
}

pragma(inline, false)
private ulong finish(ubyte[] bytes, ref const Context context, ref const OracleIntentView terminal,
        ref const Instruction candidate) @system nothrow @nogc
{
    if (candidate.op != Op.settleExpense && candidate.op != Op.reconcileExpired)
        return OracleCleanupStatus.postcondition;
    if (candidate.settlement.received != 0)
        return OracleCleanupStatus.postcondition;
    Instruction verified = candidate;
    if (context.consumption.length)
    {
        const debit = context.consumption[0].provision.debit;
        if (verified.settlement.spent > context.state.journal.maximumDebit)
            return DecisionStatus.budget;
        if (debit > context.state.journal.maximumDebit - verified.settlement.spent)
            return DecisionStatus.budget;
        verified.settlement.spent += debit;
    }
    verified.settlement.resourcesReleased = true;
    verified.settlementVerified = verified.recoveryVerified = true;
    Result!(Plan!AgentState) result;
    agentHandler(context.state, verified, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) { return persist(bytes, context, terminal, plan); });
}

pragma(inline, false)
private ulong settle(ubyte[] bytes, ref const Context context, ref const Plan!OracleIntent plan)
@system nothrow @nogc
{
    OracleIntentView terminal = context.question;
    terminal.state = plan.state;
    ubyte[32] commitment;
    if (!oracleTerminalHash(terminal, context.layout.program, commitment))
        return OracleCleanupStatus.hash;
    if (context.consumption.length && !consumeHash(context, commitment))
        return OracleCleanupStatus.hash;
    Result!Instruction result;
    oracleIntentSettlement(context.state.core, context.state.journal, terminal, commitment, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Instruction candidate) { return finish(bytes, context, terminal, candidate); });
}

private ulong transfer(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    ubyte[12] wire;
    wire[0] = 2;
    static foreach (i; 0 .. 8)
        wire[4 + i] = cast(ubyte)(context.predicted.payerBalance >> (8 * i));
    CpiRequest request;
    request.data = wire[];
    request.count = 2;
    request.signerCount = 1;
    request.signers[0] = context.permit.payer;
    const ubyte[2] indices = [4, 3];
    foreach (i, index; indices)
    {
        request.accounts[i].index = index;
        request.accounts[i].key = context.layout.keys[index];
        request.accounts[i].writable = true;
        request.accounts[i].signer = i == 0;
    }
    CpiResult result;
    return cast(ulong) invoke(bytes, context.layout, request, result);
}

pragma(inline, false)
private ulong drain(ubyte[] bytes, ref Context context, ref const Plan!OracleIntent plan,
        ref const OracleCloseReceipt receipt) @system nothrow @nogc
{
    if (!closedAsExpected(receipt, context.predicted) || !released(bytes, context, false))
        return OracleCleanupStatus.postcondition;
    if (!protect(bytes, context, true))
        return OracleCleanupStatus.postcondition;
    const moved = transfer(bytes, context);
    if (moved != 0)
        return moved;
    if (!released(bytes, context, true) || !protect(bytes, context, true))
        return OracleCleanupStatus.postcondition;
    return settle(bytes, context, plan);
}

@safe pure nothrow @nogc
private bool closedAsExpected(ref const OracleCloseReceipt receipt, ref const OracleCloseReceipt expected)
{
    if (receipt.refunded != expected.refunded || receipt.payerBalance != expected.payerBalance)
        return false;
    ref const OracleObservation actual = receipt.evidence, predicted = expected.evidence;
    if (actual.body.length != 0 || predicted.body.length != 0)
        return false;
    static foreach (field; [
        "disposition", "outcome", "httpStatus", "fulfilledSlot", "received", "total"
    ])
        if (__traits(getMember, actual, field) != __traits(getMember, predicted, field))
            return false;
    return equalBytes(actual.digest[], predicted.digest[]) && equalBytes(actual.fulfiller[], predicted
            .fulfiller[]);
}

pragma(inline, false)
private ulong execute(ubyte[] bytes, ref Context context, ref const Plan!OracleIntent plan)
@system nothrow @nogc
{
    if (plan.effectCount != 1 || plan.effects[0] != Fx(FxTag.persistOracleIntent, 3, 2))
        return OracleCleanupStatus.postcondition;
    if (context.consumption.length)
    {
        const funded = provision(bytes, context);
        if (funded != 0)
            return funded;
    }
    if (!protect(bytes, context, false))
        return OracleCleanupStatus.hash;
    Result!OracleCloseReceipt result;
    closeOracle(bytes, context.layout, context.permit, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleCloseReceipt receipt) { return drain(bytes, context, plan, receipt); });
}

@safe pure nothrow @nogc
private ulong recoverable(OracleDisposition disposition)
{
    if (disposition > OracleDisposition.stale)
        return OracleCleanupStatus.shape;
    final switch (disposition)
    {
    case OracleDisposition.pending:
    case OracleDisposition.needsExpiry:
        return OracleCleanupStatus.unfinished;
    case OracleDisposition.ready:
        return OracleCleanupStatus.decisionRequired;
    case OracleDisposition.failed:
    case OracleDisposition.expired:
    case OracleDisposition.stale:
        return 0;
    }
}

pragma(inline, false)
private ulong preview(ubyte[] bytes, ref Context context, ref const OracleObservation observation)
@system nothrow @nogc
{
    const checked = context.consumption.length ? retain(bytes, context, observation) : recoverable(
            observation.disposition);
    if (checked != 0)
        return checked;
    context.predicted = OracleCloseReceipt.init;
    context.predicted.evidence = observation;
    context.predicted.evidence.body = null;
    const purse = number!8(bytes, context.layout.original.accounts[4].lamportsOffset);
    const refund = number!8(bytes, context.layout.original.accounts[6].lamportsOffset);
    if (refund > ulong.max - purse)
        return OracleCleanupStatus.overflow;
    context.predicted.refunded = refund;
    context.predicted.payerBalance = purse + refund;
    if (context.predicted.payerBalance > ulong.max - context.treasuryBalance)
        return OracleCleanupStatus.overflow;
    const observed = OracleCloseObservation(context.predicted, context.slot);
    Result!(Plan!OracleIntent) result;
    closeOracleIntent(context.state.core, context.state.journal, context.question, observed, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!OracleIntent plan) { return execute(bytes, context, plan); });
}

pragma(inline, false)
private ulong observe(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    const role = OracleResponseRole(context.permit.expected, 6);
    Result!OracleObservation result;
    observeOracleFrame(bytes, context.layout.original, role, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleObservation value) { return preview(bytes, context, value); });
}

pragma(inline, false)
private ulong expire(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    if (context.state.core.phase != Phase.prepared || context.slot <= context.state.journal
            .deadlineSlot)
        return observe(bytes, context);
    Instruction instruction;
    instruction.op = Op.expire;
    instruction.slot = context.slot;
    Result!(Plan!AgentState) result;
    agentHandler(context.state, instruction, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) {
        if (!statePlan(context.state, plan))
            return cast(ulong) OracleCleanupStatus.postcondition;
        context.state = plan.state;
        return observe(bytes, context);
    });
}

pragma(inline, false)
private ulong prepare(ubyte[] bytes, ref Context context, ref const OracleIntentView question)
@system nothrow @nogc
{
    if (question.state.revision != context.questionRevision)
        return OracleCleanupStatus.revision;
    if (!equalBytes(question.state.purse[], context.layout.keys[4][])
            || !equalBytes(question.state.response[], context.layout.keys[6][]))
        return OracleCleanupStatus.binding;
    PdaSigner signer;
    if (!derive!("aea-h2-question", true)(context, 2, signer))
        return OracleCleanupStatus.address;
    if (!derive!("aea-h2-vault", false)(context, 3, signer))
        return OracleCleanupStatus.address;
    if (!derive!("aea-h2-oracle", false)(context, 4, context.permit.payer))
        return OracleCleanupStatus.address;
    context.question = question;
    Result!OracleExpectation result;
    oracleIntentExpectation(question, context.slot, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const OracleExpectation expected) {
        context.permit.expected = expected;
        return expire(bytes, context);
    });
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

ulong runOracleCleanupInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    context.consumption = null;
    context.funding = false;
    return start(bytes, context);
}

private ulong start(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    auto status = load(bytes, context);
    if (status == 0)
        status = command(bytes, context);
    return status == 0 ? question(bytes, context) : status;
}

/// Permissionless ready-response consumption using only controller-committed policy.
ulong runOracleConsumeInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    context.funding = false;
    return consumeStart(bytes, context);
}

pragma(inline, false)
private ulong consumeStart(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    Consumption[1] consumption = void;
    consumption[0].provision = OracleFunding.init;
    context.consumption = consumption[];
    return start(bytes, context);
}

private bool consumeHash(ref const Context context, ref ubyte[32] commitment) @system nothrow @nogc
{
    ubyte[80] prefix;
    static foreach (i, ch; "AEA-H2-CONSUME1")
        prefix[i] = ch;
    copyBytes(context.layout.program[], prefix[16 .. 48]);
    copyBytes(context.layout.keys[7][], prefix[48 .. 80]);
    const terminal = commitment;
    const input = HashInput(prefix[], terminal[], context.consumption[0].record[]);
    return hashParts(input, commitment);
}

private ulong quote(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    ref OracleFunding funding = context.consumption[0].provision;
    if (!derive!("aea-h2-decision", true)(context, 7, funding.question))
        return OracleCleanupStatus.address;
    if (!derive!("aea-h2-vault", false)(context, 3, funding.treasury))
        return OracleCleanupStatus.address;
    ubyte[24] rent;
    if (sol_get_rent_sysvar(rent.ptr) != 0 || number!8(rent[], 8) != 0x4000000000000000UL)
        return DecisionStatus.budget;
    ulong minimum;
    if (!creationRent(decisionRecordBytes, number!8(rent[], 0), minimum))
        return DecisionStatus.budget;
    funding.questionBalance = number!8(bytes, context.layout.original.accounts[7].lamportsOffset);
    funding.treasuryBalance = context.treasuryBalance;
    funding.questionRentEpoch = context.rentEpochs[7];
    funding.treasuryRentEpoch = context.rentEpochs[3];
    funding.debit = minimum > funding.questionBalance ? minimum - funding.questionBalance : 0;
    if (funding.debit > context.question.state.maximumDecisionDebit || funding.debit > funding
            .treasuryBalance)
        return DecisionStatus.budget;
    if (funding.treasuryBalance - funding.debit < context.state.core.reserveFloor)
        return DecisionStatus.budget;
    return 0;
}

pragma(inline, false)
private ulong retain(ubyte[] bytes, ref Context context, ref const OracleObservation observation)
@system nothrow @nogc
{
    if (observation.disposition != OracleDisposition.ready)
        return DecisionStatus.phase;
    if (context.state.core.phase != Phase.prepared || context.slot > context.question.state
            .deadlineSlot)
        return DecisionStatus.temporal;
    const quoted = quote(bytes, context);
    if (quoted != 0)
        return quoted;
    DecisionMeta meta;
    ref const OracleIntent question = context.question.state;
    static foreach (field; ["agent", "journal", "response", "policy", "profile"])
        __traits(getMember, meta, field) = __traits(getMember, question, field);
    meta.question = context.layout.keys[2];
    meta.questionId = question.id;
    meta.bodyHash = observation.digest;
    meta.nonce = question.sequence;
    meta.policyEpoch = question.policyEpoch;
    meta.retainedSlot = context.slot;
    meta.fulfilledSlot = observation.fulfilledSlot;
    meta.storageDebit = context.consumption[0].provision.debit;
    meta.format = question.decisionFormat;
    meta.permission = question.decisionPermission;
    Result!RetainedDecision result;
    retainOracleAdvice(question, observation, meta, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const RetainedDecision record) {
        return cast(ulong) encodeRetainedDecision(record, context.consumption[0].record[]);
    });
}

private ulong provision(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    context.funding = true;
    if (!protect(bytes, context, false))
        return OracleCleanupStatus.hash;
    const funded = fundOracleRecord!(7, decisionRecordBytes)(bytes, context.layout, context
            .consumption[0].provision);
    if (funded != 0)
        return funded;
    if (!protect(bytes, context, true))
        return OracleCleanupStatus.postcondition;
    context.treasuryBalance -= context.consumption[0].provision.debit;
    context.funding = false;
    return 0;
}
