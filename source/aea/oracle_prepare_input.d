/// Controller-authorized, treasury-funded retained oracle-question preparation.
module aea.oracle_prepare_input;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.creation_policy : creationRent;
import aea.handler;
import aea.hashing;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.oracle_action;
import aea.oracle_funding;
import aea.oracle_intent;
import aea.oracle_intent_hash;
import aea.oracle_intent_record;
import aea.oracle_response;
import aea.persistence : sol_get_clock_sysvar, reconcileReceipts;
import aea.protocol;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;
import aea.decision_format;

enum OraclePrepareStatus : ulong
{
    ok,
    shape = 1080,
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
    AgentState before;
    OracleProposal proposal;
    OracleFunding funding;
    ubyte[32][8] hashes;
    ubyte[32] instructionHash;
}

private struct Prepared
{
    AgentState state;
    OracleIntent question;
    SnapshotView snapshot;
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
        return OraclePrepareStatus.binding;
    foreach (i; 0 .. 8)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex != i || account.executable)
            return OraclePrepareStatus.binding;
        if (account.writable != (i < 4) || account.signer != (i == 6))
            return OraclePrepareStatus.authority;
        const owner = bytes[account.ownerOffset .. account.ownerOffset + 32];
        switch (i)
        {
        case 0:
        case 1:
        case 5:
            if (!equalBytes(owner, context.layout.program[]))
                return OraclePrepareStatus.binding;
            break;
        case 2:
        case 3:
        case 4:
        case 7:
            if (!allZero(owner) || account.dataLength != 0)
                return OraclePrepareStatus.binding;
            if (i == 7 && number!8(bytes, account.lamportsOffset) != 0)
                return OraclePrepareStatus.binding;
            break;
        case 6:
            break; // A signed controller may own arbitrary account state.
        default:
            return OraclePrepareStatus.binding;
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
    if (decodeCore(raw, context.before.core) != StateStatus.ok)
        return OraclePrepareStatus.shape;
    ref const Core core = context.before.core;
    static foreach (i, field; ["agent", "journal", "treasury", "receipts", "admin"])
        if (!equalBytes(__traits(getMember, core, field)[], context.layout.keys[[0, 1, 3, 5, 6][i]][]))
            return OraclePrepareStatus.binding;
    data(bytes, context, 1, raw);
    ActionState action;
    const authenticated = authenticateActionRecord(raw, context.layout.program, action);
    if (authenticated != SnapshotStatus.ok)
        return cast(ulong) authenticated;
    context.before.journal = action.journal;
    if (validatePair(core, action.journal) != StateStatus.ok)
        return OraclePrepareStatus.shape;
    data(bytes, context, 5, raw);
    const receiptContext = ReceiptContext(context.layout.program, core.receipts, core.agent, core
            .journal);
    ReceiptHead head;
    const receipts = validateReceiptPage(raw, receiptContext, head);
    if (receipts != ReceiptStatus.ok)
        return cast(ulong) receipts;
    return reconcileReceipts(context.before, head);
}

@safe pure nothrow @nogc
private ulong command(const(ubyte)[] bytes, ref Context context)
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected) || selected
            .opcode != 8)
        return OraclePrepareStatus.shape;
    const wire = selected.wire;
    if (wire.length < 128 || wire[1] != 3 || number!2(wire, 2) + 4 != wire.length)
        return OraclePrepareStatus.shape;
    const length = number!2(wire, 126);
    if (length > oracleWireLimit || length + 128 != wire.length)
        return OraclePrepareStatus.shape;
    if (number!8(wire, 4) != context.before.core.revision || number!8(wire, 12) != context.before
            .journal.revision)
        return OraclePrepareStatus.revision;
    context.proposal = OracleProposal.init;
    ref OracleProposal proposal = context.proposal;
    proposal.program = context.layout.program;
    proposal.purse = context.layout.keys[4];
    proposal.question = context.layout.keys[2];
    proposal.response = context.layout.keys[7];
    proposal.deadline = number!8(wire, 20);
    proposal.maximumDebit = number!8(wire, 28);
    proposal.maximumLocked = number!8(wire, 36);
    copyBytes(wire[52 .. 84], proposal.profile[]);
    copyBytes(wire[84 .. 116], proposal.candidates[]);
    proposal.decisionFormat = cast(DecisionFormat) wire[116];
    proposal.maximumDecisionDebit = number!8(wire, 117);
    proposal.decisionPermission = cast(DecisionPermission) wire[125];
    proposal.wire = wire[128 .. $];
    context.funding = OracleFunding.init;
    context.funding.questionBalance = number!8(bytes, frame.accounts[2].lamportsOffset);
    context.funding.treasuryBalance = number!8(bytes, frame.accounts[3].lamportsOffset);
    context.funding.questionRentEpoch = number!8(bytes, frame.accounts[2].rentOffset);
    context.funding.treasuryRentEpoch = number!8(bytes, frame.accounts[3].rentOffset);
    // Temporarily retain the controller's separate storage cap until quoting.
    context.funding.debit = number!8(wire, 44);
    return 0;
}

private bool derive(string domain, bool sequence)(ref Context context, ubyte index,
        ref PdaSigner output) @system nothrow @nogc
{
    output = PdaSigner.init;
    output.accountIndex = index;
    output.count = sequence ? 3 : 2;
    output.lengths[0] = domain.length;
    static foreach (i, ch; domain)
        output.seeds[0][i] = ch;
    output.lengths[1] = 32;
    output.seeds[1] = context.before.core.agent;
    static if (sequence)
    {
        output.lengths[2] = 8;
        static foreach (i; 0 .. 8)
            output.seeds[2][i] = cast(ubyte)(context.before.core.nextSequence >> (8 * i));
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

private ulong observe(ref Context context) @system nothrow @nogc
{
    ubyte[40] clock;
    ubyte[24] rent;
    if (sol_get_clock_sysvar(clock.ptr) != 0 || sol_get_rent_sysvar(rent.ptr) != 0)
        return OraclePrepareStatus.observation;
    if (number!8(rent[], 8) != 0x4000000000000000UL)
        return OraclePrepareStatus.observation;
    ulong minimum;
    if (!creationRent(oracleIntentBytes, number!8(rent[], 0), minimum))
        return OraclePrepareStatus.budget;
    const balance = context.funding.questionBalance;
    const debit = minimum > balance ? minimum - balance : 0;
    if (debit > context.funding.debit)
        return OraclePrepareStatus.budget;
    context.funding.debit = debit;
    context.proposal.storageDebit = debit;
    context.proposal.slot = number!8(clock[], 0);
    if (!derive!("aea-h2-question", true)(context, 2, context.funding.question))
        return OraclePrepareStatus.address;
    if (!derive!("aea-h2-vault", false)(context, 3, context.funding.treasury))
        return OraclePrepareStatus.address;
    PdaSigner purse;
    if (!derive!("aea-h2-oracle", false)(context, 4, purse))
        return OraclePrepareStatus.address;
    if (!oracleWireHash(context.proposal.wire, context.proposal.requestHash))
        return OraclePrepareStatus.hash;
    return 0;
}

private bool protect(const(ubyte)[] bytes, ref Context context, bool compare) @system nothrow @nogc
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    ubyte[32] digest;
    foreach (i; 0 .. 8)
    {
        if (i == 2 || i == 3)
            continue;
        ref const AccountView account = frame.accounts[i];
        const input = HashInput(bytes[account.recordOffset .. account.dataOffset],
                bytes[account.dataOffset .. account.dataOffset + account.dataLength],
                bytes[account.rentOffset .. account.rentOffset + 8]);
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

pragma(inline, false)
private ulong persist(ubyte[] bytes, ref Context context, ref const Prepared prepared) @system nothrow @nogc
{
    if (!protect(bytes, context, true))
        return OraclePrepareStatus.postcondition;
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return OraclePrepareStatus.postcondition;
    ubyte[coreBytes] core;
    ubyte[actionRecordBytes] action = void;
    if (encodeCore(prepared.state.core, core[]) != StateStatus.ok)
        return OraclePrepareStatus.postcondition;
    if (encodeActionRecord(prepared.state.journal, prepared.snapshot,
            prepared.state.journal.intentHash, action[]) != SnapshotStatus.ok)
        return OraclePrepareStatus.postcondition;
    ref const AccountView account = frame.accounts[2];
    if (account.dataLength != oracleIntentBytes)
        return OraclePrepareStatus.postcondition;
    const encoded = encodeOracleIntent(prepared.question, context.proposal.wire,
            bytes[account.dataOffset .. account.dataOffset + oracleIntentBytes]);
    if (encoded != OracleIntentStatus.ok)
        return cast(ulong) encoded;
    copyBytes(core[], bytes[frame.accounts[0].dataOffset .. frame.accounts[0].dataOffset + coreBytes]);
    copyBytes(action[], bytes[frame.accounts[1].dataOffset .. frame.accounts[1].dataOffset + actionRecordBytes]);
    return 0;
}

pragma(inline, false)
private ulong provision(ubyte[] bytes, ref Context context, ref const SnapshotView snapshot,
        ref const Plan!AgentState plan) @system nothrow @nogc
{
    if (plan.effectCount != 2 || validatePair(plan.state.core, plan.state.journal) != StateStatus.ok)
        return OraclePrepareStatus.postcondition;
    const oldCore = context.before.core.revision, oldJournal = context.before.journal.revision;
    if (oldCore == ulong.max || oldJournal == ulong.max)
        return OraclePrepareStatus.revision;
    if (plan.effects[0] != Fx(FxTag.persistJournal, oldJournal + 1, oldJournal)
            || plan.effects[1] != Fx(FxTag.persistCore, oldCore + 1, oldCore))
        return OraclePrepareStatus.postcondition;
    OracleActionContext bound;
    bound.core = plan.state.core;
    bound.journal = plan.state.journal;
    bound.program = context.layout.program;
    bound.question = context.layout.keys[2];
    snapshot.bytes(bound.snapshot);
    Result!(Plan!OracleIntent) question;
    prepareCommittedOracleQuestion(bound, context.proposal.wire, question);
    return question.match!((ref const SlonError error) => error.detail,
            (ref const Plan!OracleIntent value) {
        if (value.effectCount != 1 || value.effects[0] != Fx(FxTag.persistOracleIntent, 1, 0))
            return cast(ulong) OraclePrepareStatus.postcondition;
        if (!protect(bytes, context, false))
            return cast(ulong) OraclePrepareStatus.hash;
        const funded = fundOracleQuestion(bytes, context.layout, context.funding);
        if (funded != 0)
            return funded;
        Prepared prepared;
        prepared.state = plan.state;
        prepared.question = value.state;
        prepared.snapshot = snapshot;
        return persist(bytes, context, prepared);
    });
}

pragma(inline, false)
private ulong admit(ubyte[] bytes, ref Context context, ref const SnapshotView snapshot)
@system nothrow @nogc
{
    ubyte[32] digest;
    const hashed = hashObservedSnapshot(snapshot, context.layout.program, digest);
    if (hashed != SnapshotStatus.ok)
        return cast(ulong) hashed;
    Instruction instruction;
    instruction.op = Op.prepare;
    instruction.slot = context.proposal.slot;
    instruction.cash = context.funding.treasuryBalance;
    const admitted = admissionIntent(snapshot, context.before.core, digest, instruction.slot, instruction
            .intent);
    if (admitted != SnapshotStatus.ok)
        return cast(ulong) admitted;
    Result!(Plan!AgentState) result;
    agentHandler(context.before, instruction, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) { return provision(bytes, context, snapshot, plan); });
}

pragma(inline, false)
private ulong compile(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    ubyte[snapshotBytes] raw = void;
    const built = compileOracleSnapshot(context.before.core, context.proposal, raw[]);
    if (built != OracleActionStatus.ok)
        return cast(ulong) built;
    SnapshotView snapshot;
    const valid = inspectSnapshot(raw[], snapshot);
    return valid == SnapshotStatus.ok ? admit(bytes, context, snapshot) : cast(ulong) valid;
}

ulong runOraclePrepareInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    auto status = load(bytes, context);
    if (status == 0)
        status = command(bytes, context);
    if (status == 0)
        status = observe(context);
    return status == 0 ? compile(bytes, context) : status;
}
