/// Account interpreter for the implemented Slonad lifecycle. Authentication and
/// IO live here; the handler remains a pure const-state to Result/Plan mapping.
module aea.persistence;
import aea.mcp : CommandView, commandView;

import aea.bytes;
import aea.handler;
import aea.loader;
import aea.receipts;
import aea.slonad;
import aea.state;
import aea.action_record;
import aea.snapshot;

enum PersistenceStatus : ulong
{
    ok,
    malformed = 600,
    authority,
    account,
    clock,
    effect,
    stale,
    unsupported,
}

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc;

private struct Loaded
{
    Frame frame;
    AgentState state;
    ReceiptContext context;
    ReceiptHead head;
    SnapshotView snapshot;
    ulong cash;
    bool adminAuthorized;
}

private struct Writes
{
    bool journal;
    bool receipt;
}

private enum EffectPhase : ubyte
{
    start,
    receipt,
    journal,
    core,
}

private ulong read64(const(ubyte)[] bytes, size_t offset) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private void accountData(const(ubyte)[] bytes, ref const Frame frame, size_t index,
        ref const(ubyte)[] output)
@safe pure nothrow @nogc
{
    ref const AccountView view = frame.accounts[index];
    output = bytes[view.dataOffset .. view.dataOffset + view.dataLength];
}

private bool keyMatches(const(ubyte)[] bytes, ref const Frame frame, size_t index,
        ref const ubyte[32] key) @safe pure nothrow @nogc
{
    const size_t offset = frame.accounts[index].keyOffset;
    return equalBytes(bytes[offset .. offset + 32], key[]);
}

package(aea) ulong reconcileReceipts(ref const AgentState state, ref const ReceiptHead head)
@safe pure nothrow @nogc
{
    ref const Core core = state.core;
    if (head.count > receiptCapacity)
        return PersistenceStatus.account;
    if (head.count != core.archivedSequence)
        return PersistenceStatus.account;
    const ulong activeSlots = core.phase == Phase.idle ? 0 : 1;
    if (head.count + activeSlots > receiptCapacity)
        return PersistenceStatus.account;
    if (core.receiptSlots != receiptCapacity - head.count - activeSlots)
        return PersistenceStatus.account;
    ref const Journal pending = state.journal;
    if (pending.spent > ulong.max - head.spent)
        return StateStatus.invalid;
    if (pending.received > ulong.max - head.earned)
        return StateStatus.invalid;
    if (core.totalSpent != head.spent + pending.spent)
        return StateStatus.invalid;
    if (core.totalEarned != head.earned + pending.received)
        return StateStatus.invalid;
    return 0;
}

/// Exact roles: core, complete action record, receipt page, System-owned treasury,
/// then optional administrative signer. No aliased roles or extra accounts.
private ulong validateRoles(const(ubyte)[] bytes, ref const Frame frame) @safe pure nothrow @nogc
{
    if (frame.count != 4 && frame.count != 5)
        return PersistenceStatus.account;
    foreach (size_t i; 0 .. frame.count)
    {
        if (frame.accounts[i].canonicalIndex != i || frame.accounts[i].executable)
            return PersistenceStatus.account;
    }
    foreach (size_t i; 0 .. 3)
    {
        const size_t owner = frame.accounts[i].ownerOffset;
        if (!equalBytes(bytes[owner .. owner + 32],
                bytes[frame.programOffset .. frame.programOffset + 32]))
            return PersistenceStatus.account;
    }
    ref const AccountView treasury = frame.accounts[3];
    if (!allZero(bytes[treasury.ownerOffset .. treasury.ownerOffset + 32]))
        return PersistenceStatus.account;
    if (treasury.dataLength != 0)
        return PersistenceStatus.account;
    return 0;
}

private ulong loadAccounts(const(ubyte)[] bytes, ref Loaded output) @system nothrow @nogc
{
    output.frame = Frame.init;
    output.state = AgentState.init;
    output.context = ReceiptContext.init;
    output.head = ReceiptHead.init;
    output.snapshot = SnapshotView.init;
    output.cash = 0;
    output.adminAuthorized = false;
    Frame frame;
    const decoded = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    const roles = validateRoles(bytes, frame);
    if (roles != 0)
        return roles;
    const(ubyte)[] coreData, journalData, pageData;
    accountData(bytes, frame, 0, coreData);
    accountData(bytes, frame, 1, journalData);
    accountData(bytes, frame, 2, pageData);
    auto status = decodeCore(coreData, output.state.core);
    if (status != StateStatus.ok)
        return cast(ulong) status;
    copyBytes(bytes[frame.programOffset .. frame.programOffset + 32], output.context.program[]);
    ActionState action;
    const loaded = authenticateActionRecord(journalData, output.context.program, action);
    if (loaded != SnapshotStatus.ok)
        return cast(ulong) loaded;
    output.state.journal = action.journal;
    output.snapshot = action.snapshot;
    if (validatePair(output.state.core, output.state.journal) != StateStatus.ok)
        return StateStatus.invalid;
    ref const Core core = output.state.core;
    if (core.phase != Phase.idle && !keyEquals(output.snapshot, SnapshotKey.journal, core.journal[]))
        return PersistenceStatus.account;
    if (!keyMatches(bytes, frame, 0, core.agent))
        return PersistenceStatus.account;
    if (!keyMatches(bytes, frame, 1, core.journal))
        return PersistenceStatus.account;
    if (!keyMatches(bytes, frame, 2, core.receipts))
        return PersistenceStatus.account;
    if (!keyMatches(bytes, frame, 3, core.treasury))
        return PersistenceStatus.account;
    output.context.page = core.receipts;
    output.context.agent = core.agent;
    output.context.journal = core.journal;
    const receipts = validateReceiptPage(pageData, output.context, output.head);
    if (receipts != ReceiptStatus.ok)
        return cast(ulong) receipts;
    const reconciled = reconcileReceipts(output.state, output.head);
    if (reconciled != 0)
        return reconciled;
    output.cash = read64(bytes, frame.accounts[3].lamportsOffset);
    if (frame.count == 5)
        output.adminAuthorized = frame.accounts[4].signer && keyMatches(bytes, frame, 4, core.admin);
    output.frame = frame;
    return 0;
}

/// Exact mutation envelope: opcode, version 1, payload LE16, expected core and
/// journal revisions, then command arguments. No client slot, cash or proof flags.
private ulong decodeCommand(const(ubyte)[] raw, ref const Loaded loaded, ref Instruction output)
@safe pure nothrow @nogc
{
    output = Instruction.init;
    CommandView command;
    if (!commandView(raw, command))
        return PersistenceStatus.malformed;
    const bytes = command.wire;
    if (bytes.length < 20 || bytes[1] != 1)
        return PersistenceStatus.malformed;
    const size_t payload = bytes[2] | (cast(size_t) bytes[3] << 8);
    if (payload + 4 != bytes.length)
        return PersistenceStatus.malformed;
    if (read64(bytes, 4) != loaded.state.core.revision)
        return PersistenceStatus.stale;
    if (read64(bytes, 12) != loaded.state.journal.revision)
        return PersistenceStatus.stale;
    auto args = bytes[20 .. $];
    switch (command.opcode)
    {
    case 0x01:
        if (args.length != 80)
            return PersistenceStatus.malformed;
        output.op = Op.configure;
        copyBytes(args[0 .. 32], output.policy.hash[]);
        output.policy.reserveFloor = read64(args, 32);
        output.policy.actionCap = read64(args, 40);
        output.policy.windowCap = read64(args, 48);
        output.policy.windowSlots = read64(args, 56);
        output.policy.lastAdmission = read64(args, 64);
        output.policy.mandateEnd = read64(args, 72);
        break;
    case 0x02:
        if (args.length != 0)
            return PersistenceStatus.malformed;
        output.op = Op.coordinate;
        break;
    case 0x07:
        if (args.length != 0)
            return PersistenceStatus.malformed;
        output.op = Op.expire;
        break;
    case 0x0b:
        if (args.length != 1 || args[0] > 1)
            return PersistenceStatus.malformed;
        output.op = Op.setPaused;
        output.paused = args[0] == 1;
        break;
    case 0x0f:
        if (args.length != 0)
            return PersistenceStatus.malformed;
        output.op = Op.archive;
        break;
    default:
        return PersistenceStatus.unsupported;
    }
    output.adminAuthorized = loaded.adminAuthorized;
    output.cash = loaded.cash;
    return 0;
}

private bool permitsEffect(EffectPhase phase, FxTag effect) @safe pure nothrow @nogc
{
    if (phase > EffectPhase.core || effect > FxTag.persistDiscovery)
        return false;
    final switch (phase)
    {
    case EffectPhase.start:
        final switch (effect)
        {
        case FxTag.appendReceipt:
        case FxTag.persistJournal:
        case FxTag.persistCore:
            return true;
        case FxTag.provisionAccount:
        case FxTag.persistDiscovery:
        case FxTag.persistProbe:
        case FxTag.persistCapability:
        case FxTag.persistOracleIntent:
            return false;
        }
    case EffectPhase.receipt:
        return effect == FxTag.persistJournal;
    case EffectPhase.journal:
        return effect == FxTag.persistCore;
    case EffectPhase.core:
        return false;
    }
}

private bool validCoreSuccessor(ref const Core before, ref const Core after)
@safe pure nothrow @nogc
{
    if (before.revision == ulong.max)
        return false;
    if (after.revision != before.revision + 1)
        return false;
    static foreach (name; ["agent", "admin", "treasury", "journal", "receipts"])
        if (__traits(getMember, before, name) != __traits(getMember, after, name))
            return false;
    return true;
}

private bool validAppend(ref const AgentState before, ref const Plan!AgentState plan, ref const Fx effect)
@safe pure nothrow @nogc
{
    if (before.core.reserved != 0)
        return false;
    if (before.journal.phase != Phase.terminal || plan.state.core.phase != Phase.idle)
        return false;
    if (effect.a != before.journal.sequence || effect.b != before.core.archivedSequence)
        return false;
    return plan.state.core.archivedSequence == before.journal.sequence;
}

private bool validJournalEffect(ref const Journal before, ref const Journal after, ref const Fx effect)
@safe pure nothrow @nogc
{
    if (before.revision == ulong.max)
        return false;
    if (effect.a != before.revision + 1 || effect.b != before.revision)
        return false;
    return after.revision == effect.a;
}

/// Match a single effect only after checking its position in the effect sequence.
private bool auditEffect(ref const AgentState before, ref const Plan!AgentState plan, size_t i,
        ref EffectPhase phase, ref Writes output) @safe pure nothrow @nogc
{
    ref const Fx effect = plan.effects[i];
    // This local guard also prevents the SBF compiler emitting a switch assertion.
    if (effect.tag > FxTag.persistDiscovery)
        return false;
    if (!permitsEffect(phase, effect.tag))
        return false;
    final switch (effect.tag)
    {
    case FxTag.provisionAccount:
    case FxTag.persistDiscovery:
    case FxTag.persistProbe:
    case FxTag.persistCapability:
    case FxTag.persistOracleIntent:
        return false;
    case FxTag.appendReceipt:
        if (!validAppend(before, plan, effect))
            return false;
        phase = EffectPhase.receipt;
        output.receipt = true;
        return true;
    case FxTag.persistJournal:
        if (!validJournalEffect(before.journal, plan.state.journal, effect))
            return false;
        phase = EffectPhase.journal;
        output.journal = true;
        return true;
    case FxTag.persistCore:
        if (i != plan.effectCount - 1)
            return false;
        if (effect.a != plan.state.core.revision || effect.b != before.core.revision)
            return false;
        phase = EffectPhase.core;
        return true;
    }
}

/// The interpreter accepts exactly one lifecycle transition per transaction.
/// Generic composition remains available, but intermediate persistence effects
/// cannot silently collapse into a single final state at this boundary.
private bool auditEffects(ref const AgentState before, ref const Plan!AgentState plan,
        ref Writes output) @safe pure nothrow @nogc
{
    output = Writes.init;
    if (plan.effectCount == 0 || plan.effectCount > maxEffects)
        return false;
    if (validatePair(plan.state.core, plan.state.journal) != StateStatus.ok)
        return false;
    if (!validCoreSuccessor(before.core, plan.state.core))
        return false;
    EffectPhase phase;
    foreach (size_t i; 0 .. plan.effectCount)
    {
        if (!auditEffect(before, plan, i, phase, output))
            return false;
    }
    if (phase != EffectPhase.core)
        return false;
    if (!output.journal && plan.state.journal != before.journal)
        return false;
    if (!output.receipt && plan.state.core.archivedSequence != before.core.archivedSequence)
        return false;
    return true;
}

private ulong applyPlan(ubyte[] bytes, ref const Loaded loaded, ref const Plan!AgentState plan)
@system nothrow @nogc
{
    Writes writes;
    if (!auditEffects(loaded.state, plan, writes))
        return PersistenceStatus.effect;
    ref const Frame frame = loaded.frame;
    if (!frame.accounts[0].writable)
        return PersistenceStatus.account;
    if (writes.journal && !frame.accounts[1].writable)
        return PersistenceStatus.account;
    if (writes.receipt && !frame.accounts[2].writable)
        return PersistenceStatus.account;
    ubyte[coreBytes] core;
    ubyte[actionRecordBytes] journal = void;
    if (encodeCore(plan.state.core, core[]) != StateStatus.ok)
        return StateStatus.invalid;
    if (writes.journal)
    {
        SnapshotView snapshot = loaded.snapshot;
        ubyte[32] digest = plan.state.journal.intentHash;
        if (plan.state.journal.phase == Phase.idle)
            snapshot = SnapshotView.init;
        const status = encodeObservedAction(plan.state.journal, snapshot, digest, journal[]);
        if (status != SnapshotStatus.ok)
            return StateStatus.invalid;
    }
    ReceiptAppend append;
    if (writes.receipt)
    {
        const size_t at = frame.accounts[1].dataOffset;
        const status = stageValidatedAppend(loaded.context, loaded.head,
                bytes[at .. at + actionRecordBytes], append);
        if (status != ReceiptStatus.ok)
            return cast(ulong) status;
    }
    // Commit section: all possible errors, syscalls and bounds checks above.
    // No callback/CPI runs between loading and these writes. A future external
    // effect must refresh and reauthenticate its accounts before this section.
    if (writes.receipt)
    {
        const size_t page = frame.accounts[2].dataOffset;
        const size_t at = page + append.offset;
        copyBytes(append.record, bytes[at .. at + actionRecordBytes]);
        copyBytes(append.previous[], bytes[at + actionRecordBytes .. at + actionRecordBytes + 32]);
        copyBytes(append.digest[], bytes[at + actionRecordBytes + 32 .. at + receiptBytes]);
        copyBytes(append.header[], bytes[page .. page + receiptHeaderBytes]);
    }
    if (writes.journal)
    {
        const size_t offset = frame.accounts[1].dataOffset;
        copyBytes(journal[], bytes[offset .. offset + actionRecordBytes]);
    }
    const size_t offset = frame.accounts[0].dataOffset;
    copyBytes(core[], bytes[offset .. offset + coreBytes]);
    return 0;
}

/// Execute supported maintenance/admin commands on initialized accounts. This
/// does not initialize accounts, admit arbitrary intents, settle or release funds.
ulong runPersistedInstruction(ubyte[] bytes) @system nothrow @nogc
{
    // loadAccounts initializes every field, in bounded pieces. A single >1 KiB
    // constant initializer otherwise lowers to an unsupported SBF memcpy call.
    Loaded loaded = void;
    auto status = loadAccounts(bytes, loaded);
    if (status != 0)
        return status;
    ref const Frame frame = loaded.frame;
    Instruction instruction;
    status = decodeCommand(bytes[frame.instructionOffset .. frame.programOffset], loaded, instruction);
    if (status != 0)
        return status;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return PersistenceStatus.clock;
    instruction.slot = read64(clock[], 0);
    Result!(Plan!AgentState) result;
    agentHandler(loaded.state, instruction, result);
    return result.match!((SlonError error) => error.detail, (ref const Plan!AgentState plan) {
        return applyPlan(bytes, loaded, plan);
    });
}
