/// Permissionless recovery of a committed question that never issued Request.
module aea.oracle_abandon_input;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.cpi : SolSeed;
import aea.creation : sol_try_find_program_address;
import aea.handler;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.oracle_action;
import aea.oracle_intent;
import aea.oracle_intent_hash;
import aea.oracle_intent_record;
import aea.persistence : sol_get_clock_sysvar, reconcileReceipts;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.state;

enum OracleAbandonStatus : ulong
{
    ok,
    shape = 1100,
    binding,
    authority,
    revision,
    address,
    clock,
    plan,
}

private struct Context
{
    AccountLayout layout;
    AgentState state;
    SnapshotView snapshot;
    OracleIntentView question;
    ulong slot, questionRevision;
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
    if (frame.count != 5)
        return OracleAbandonStatus.binding;
    foreach (i; 0 .. 5)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex != i || account.executable)
            return OracleAbandonStatus.binding;
        if (account.signer || account.writable != (i < 3))
            return OracleAbandonStatus.authority;
        const owner = bytes[account.ownerOffset .. account.ownerOffset + 32];
        if (i == 4)
        {
            if (!allZero(owner) || account.dataLength != 0)
                return OracleAbandonStatus.binding;
        }
        else if (!equalBytes(owner, context.layout.program[]))
            return OracleAbandonStatus.binding;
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
        return OracleAbandonStatus.shape;
    ref const Core core = context.state.core;
    static foreach (i, field; ["agent", "journal", "receipts", "treasury"])
        if (!equalBytes(__traits(getMember, core, field)[], context.layout.keys[[0, 1, 3, 4][i]][]))
            return OracleAbandonStatus.binding;
    data(bytes, context, 1, raw);
    ActionState action;
    const authenticated = authenticateActionRecord(raw, context.layout.program, action);
    if (authenticated != SnapshotStatus.ok)
        return cast(ulong) authenticated;
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    if (validatePair(core, action.journal) != StateStatus.ok)
        return OracleAbandonStatus.shape;
    data(bytes, context, 3, raw);
    const receiptContext = ReceiptContext(context.layout.program, core.receipts, core.agent, core
            .journal);
    ReceiptHead head;
    const receipts = validateReceiptPage(raw, receiptContext, head);
    if (receipts != ReceiptStatus.ok)
        return cast(ulong) receipts;
    return reconcileReceipts(context.state, head);
}

private ulong command(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected) || selected
            .opcode != 0x0e)
        return OracleAbandonStatus.shape;
    const wire = selected.wire;
    if (wire.length != 28 || wire[1] != 1 || number!2(wire, 2) != 24)
        return OracleAbandonStatus.shape;
    if (number!8(wire, 4) != context.state.core.revision
            || number!8(wire, 12) != context.state.journal.revision)
        return OracleAbandonStatus.revision;
    context.questionRevision = number!8(wire, 20);
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return OracleAbandonStatus.clock;
    context.slot = number!8(clock[], 0);
    return 0;
}

private bool canonical(string domain, bool sequence)(ref const Context context,
        ref const ubyte[32] expected) @system nothrow @nogc
{
    ubyte[domain.length] prefix = void;
    static foreach (i, ch; domain)
        prefix[i] = ch;
    ubyte[8] nonce;
    static foreach (i; 0 .. 8)
        nonce[i] = cast(ubyte)(context.state.core.activeSequence >> (8 * i));
    SolSeed[3] seeds;
    seeds[0] = SolSeed(prefix.ptr, prefix.length);
    seeds[1] = SolSeed(context.state.core.agent.ptr, 32);
    seeds[2] = SolSeed(nonce.ptr, 8);
    ubyte[32] address;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, sequence ? 3 : 2,
            context.layout.program.ptr, address.ptr, &bump) != 0)
        return false;
    return equalBytes(address[], expected[]);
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
        return OracleAbandonStatus.plan;
    ubyte[coreBytes] core;
    ubyte[actionRecordBytes] action = void;
    if (encodeCore(plan.state.core, core[]) != StateStatus.ok)
        return OracleAbandonStatus.plan;
    if (encodeActionRecord(plan.state.journal, context.snapshot,
            plan.state.journal.intentHash, action[]) != SnapshotStatus.ok)
        return OracleAbandonStatus.plan;
    ref const Frame frame = context.layout.original;
    ref const AccountView account = frame.accounts[2];
    const rewritten = rewriteOracleIntent(context.question, terminal.state,
            bytes[account.dataOffset .. account.dataOffset + account.dataLength]);
    if (rewritten != OracleIntentStatus.ok)
        return cast(ulong) rewritten;
    // No CPI and no fallible operation follows the first account write.
    copyBytes(core[], bytes[frame.accounts[0].dataOffset .. frame.accounts[0].dataOffset + coreBytes]);
    copyBytes(action[], bytes[frame.accounts[1].dataOffset .. frame.accounts[1].dataOffset + actionRecordBytes]);
    return 0;
}

pragma(inline, false)
private ulong finish(ubyte[] bytes, ref const Context context, ref const OracleIntentView terminal,
        ref const Instruction candidate) @system nothrow @nogc
{
    // Authenticated Prepared has no committed Request, purse funding or oracle
    // lock. Only its exact, already-paid storage debit remains an expense.
    if (terminal.state.phase != OracleIntentPhase.abandoned || candidate.op != Op.reconcileExpired)
        return OracleAbandonStatus.plan;
    Instruction verified = candidate;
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
    if (plan.effectCount != 1 || plan.effects[0] != Fx(FxTag.persistOracleIntent, 2, 1))
        return OracleAbandonStatus.plan;
    OracleIntentView terminal = context.question;
    terminal.state = plan.state;
    ubyte[32] commitment;
    if (!oracleTerminalHash(terminal, context.layout.program, commitment))
        return cast(ulong) OracleIntentStatus.hash;
    Result!Instruction candidate;
    oracleIntentSettlement(context.state.core, context.state.journal, terminal, commitment, candidate);
    return candidate.match!((ref const SlonError error) => error.detail,
            (ref const Instruction value) { return finish(bytes, context, terminal, value); });
}

pragma(inline, false)
private ulong abandon(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    Result!(Plan!OracleIntent) result;
    abandonOracleIntent(context.state.core, context.state.journal, context.question, context.slot, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const Plan!OracleIntent plan) { return settle(bytes, context, plan); });
}

pragma(inline, false)
private ulong expire(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    // Both pure transitions stay local until every later proof and codec passes.
    if (context.state.core.phase > Phase.terminal)
        return OracleAbandonStatus.shape;
    final switch (context.state.core.phase)
    {
    case Phase.idle:
        return cast(ulong) OracleIntentStatus.phase;
    case Phase.terminal:
        return abandon(bytes, context);
    case Phase.prepared:
        Instruction instruction;
        instruction.op = Op.expire;
        instruction.slot = context.slot;
        Result!(Plan!AgentState) result;
        agentHandler(context.state, instruction, result);
        return result.match!((ref const SlonError error) => error.detail,
                (ref const Plan!AgentState plan) {
            if (!statePlan(context.state, plan))
                return cast(ulong) OracleAbandonStatus.plan;
            context.state = plan.state;
            return abandon(bytes, context);
        });
    }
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
            (ref const OracleIntentView view) {
        if (view.state.revision != context.questionRevision)
            return cast(ulong) OracleAbandonStatus.revision;
        if (view.state.phase != OracleIntentPhase.prepared)
            return cast(ulong) OracleIntentStatus.phase;
        if (!canonical!("aea-h2-question", true)(context, bound.question))
            return cast(ulong) OracleAbandonStatus.address;
        if (!canonical!("aea-h2-vault", false)(context, context.state.core.treasury))
            return cast(ulong) OracleAbandonStatus.address;
        if (!canonical!("aea-h2-oracle", false)(context, view.state.purse))
            return cast(ulong) OracleAbandonStatus.address;
        context.question = view;
        return expire(bytes, context);
    });
}

ulong runOracleAbandonInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    auto status = load(bytes, context);
    if (status == 0)
        status = command(bytes, context);
    return status == 0 ? question(bytes, context) : status;
}
