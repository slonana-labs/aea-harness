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
import aea.steps;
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

/// Every record is complete here before the commit section touches an account.
private struct Staged
{
    Writes writes;
    ReceiptAppend append;
    ubyte[coreBytes] core;
    ubyte[] journal;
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

@safe pure nothrow @nogc
{
    private bool pageBound(ref const AgentState state, ref const ReceiptHead head)
    {
        ref const Core core = state.core;
        const ulong activeSlots = core.phase == Phase.idle ? 0 : 1;
        return head.count <= receiptCapacity && head.count == core.archivedSequence
            && head.count + activeSlots <= receiptCapacity
            && core.receiptSlots == receiptCapacity - head.count - activeSlots;
    }

    private bool totalsReconciled(ref const AgentState state, ref const ReceiptHead head)
    {
        ref const Core core = state.core;
        ref const Journal pending = state.journal;
        return pending.spent <= ulong.max - head.spent
            && pending.received <= ulong.max - head.earned
            && core.totalSpent == head.spent + pending.spent
            && core.totalEarned == head.earned + pending.received;
    }

    package(aea) ulong reconcileReceipts(ref const AgentState state, ref const ReceiptHead head)
    {
        return inOrder!(check!(pageBound, PersistenceStatus.account),
                check!(totalsReconciled, StateStatus.invalid))(state, head);
    }

    private bool plainRole(size_t index, ref const Frame frame)
    {
        return frame.accounts[index].canonicalIndex == index && !frame.accounts[index].executable;
    }

    private bool programOwned(size_t index, const(ubyte)[] bytes, ref const Frame frame)
    {
        const size_t owner = frame.accounts[index].ownerOffset;
        return equalBytes(bytes[owner .. owner + 32],
                bytes[frame.programOffset .. frame.programOffset + 32]);
    }

    private bool systemTreasury(const(ubyte)[] bytes, ref const Frame frame)
    {
        ref const AccountView treasury = frame.accounts[3];
        return allZero(bytes[treasury.ownerOffset .. treasury.ownerOffset + 32])
            && treasury.dataLength == 0;
    }

    /// Exact roles: core, complete action record, receipt page, System-owned treasury,
    /// then optional administrative signer. No aliased roles or extra accounts.
    private bool exactRoles(const(ubyte)[] bytes, ref const Loaded loaded)
    {
        ref const Frame frame = loaded.frame;
        return (frame.count == 4 || frame.count == 5)
            && allIndices!plainRole(frame.count, frame)
            && allIndices!programOwned(3, bytes, frame) && systemTreasury(bytes, frame);
    }

    private bool pairValid(const(ubyte)[], ref const Loaded loaded)
    {
        return validatePair(loaded.state.core, loaded.state.journal) == StateStatus.ok;
    }

    private bool boundAccounts(const(ubyte)[] bytes, ref const Loaded loaded)
    {
        ref const Core core = loaded.state.core;
        return (core.phase == Phase.idle || keyEquals(loaded.snapshot, SnapshotKey.journal, core
                .journal[]))
            && keyMatches(bytes, loaded.frame, 0, core.agent)
            && keyMatches(bytes, loaded.frame, 1, core.journal)
            && keyMatches(bytes, loaded.frame, 2, core.receipts)
            && keyMatches(bytes, loaded.frame, 3, core.treasury);
    }

    /// Cash and administrative authority come from the accounts, never the caller.
    private void observeAuthority(ref Loaded output, const(ubyte)[] bytes)
    {
        ref const Frame frame = output.frame;
        output.cash = read64(bytes, frame.accounts[3].lamportsOffset);
        output.adminAuthorized = frame.count == 5 && frame.accounts[4].signer
            && keyMatches(bytes, frame, 4, output.state.core.admin);
    }
}

/// Fields are initialized in bounded pieces: one constant initializer above
/// 1 KiB lowers to an SBF memcpy call the target does not provide.
private ulong decodedFrame(const(ubyte)[] bytes, ref Loaded output) @system nothrow @nogc
{
    output.state = AgentState.init;
    output.context = ReceiptContext.init;
    output.head = ReceiptHead.init;
    output.snapshot = SnapshotView.init;
    output.cash = 0;
    output.adminAuthorized = false;
    return decodeFrame(bytes, EnvelopeProfile.standard, output.frame);
}

private ulong loadedCore(const(ubyte)[] bytes, ref Loaded output) @system nothrow @nogc
{
    ref const Frame frame = output.frame;
    const(ubyte)[] data;
    accountData(bytes, frame, 0, data);
    copyBytes(bytes[frame.programOffset .. frame.programOffset + 32], output.context.program[]);
    return decodeCore(data, output.state.core);
}

private void adoptAction(ref Loaded output, ref const ActionState action) @system nothrow @nogc
{
    output.state.journal = action.journal;
    output.snapshot = action.snapshot;
}

private ulong loadedAction(const(ubyte)[] bytes, ref Loaded output) @system nothrow @nogc
{
    ActionState action;
    const(ubyte)[] data;
    accountData(bytes, output.frame, 1, data);
    const status = authenticateActionRecord(data, output.context.program, action);
    return whenOk!adoptAction(status, output, action);
}

private ulong loadedReceipts(const(ubyte)[] bytes, ref Loaded output) @system nothrow @nogc
{
    ref const Core core = output.state.core;
    const(ubyte)[] data;
    accountData(bytes, output.frame, 2, data);
    output.context.page = core.receipts;
    output.context.agent = core.agent;
    output.context.journal = core.journal;
    const page = validateReceiptPage(data, output.context, output.head);
    const status = page == ReceiptStatus.ok ? reconcileReceipts(output.state, output.head) : cast(ulong) page;
    return whenOk!observeAuthority(status, output, bytes);
}

private ulong loadAccounts(const(ubyte)[] bytes, ref Loaded output, ref const Instruction)
@system nothrow @nogc
{
    return inOrder!(decodedFrame, check!(exactRoles, PersistenceStatus.account), loadedCore,
            loadedAction, check!(pairValid, StateStatus.invalid),
            check!(boundAccounts, PersistenceStatus.account), loadedReceipts)(bytes, output);
}

@safe pure nothrow @nogc
{
    private bool viewed(const(ubyte)[] raw, ref CommandView command, ref const Loaded,
            ref const Instruction)
    {
        return commandView(raw, command);
    }

    /// Opcode, version 1, payload LE16, expected core and journal revisions.
    private bool envelope(const(ubyte)[], ref const CommandView command, ref const Loaded,
            ref const Instruction)
    {
        const bytes = command.wire;
        return bytes.length >= 20 && bytes[1] == 1
            && (bytes[2] | (cast(size_t) bytes[3] << 8)) + 4 == bytes.length;
    }

    private bool currentRevisions(const(ubyte)[], ref const CommandView command,
            ref const Loaded loaded, ref const Instruction)
    {
        return read64(command.wire, 4) == loaded.state.core.revision
            && read64(command.wire, 12) == loaded.state.journal.revision;
    }

    private void configuration(ref Instruction output, const(ubyte)[] args)
    {
        output.op = Op.configure;
        copyBytes(args[0 .. 32], output.policy.hash[]);
        output.policy.reserveFloor = read64(args, 32);
        output.policy.actionCap = read64(args, 40);
        output.policy.windowCap = read64(args, 48);
        output.policy.windowSlots = read64(args, 56);
        output.policy.lastAdmission = read64(args, 64);
        output.policy.mandateEnd = read64(args, 72);
    }

    private void pauseFlag(ref Instruction output, const(ubyte)[] args)
    {
        output.op = Op.setPaused;
        output.paused = args[0] == 1;
    }

    private void operation(ref Instruction output, Op op)
    {
        output.op = op;
    }

    private ulong sized(bool exact)
    {
        return exact ? 0 : PersistenceStatus.malformed;
    }

    /// Commands without arguments.
    private ulong bare(const(ubyte)[] args, Op op, ref Instruction output)
    {
        return whenOk!operation(sized(args.length == 0), output, op);
    }

    private ulong selected(const(ubyte)[], ref const CommandView command, ref const Loaded,
            ref Instruction output)
    {
        const args = command.wire[20 .. $];
        switch (command.opcode)
        {
        case 0x01:
            return whenOk!configuration(sized(args.length == 80), output, args);
        case 0x02:
            return bare(args, Op.coordinate, output);
        case 0x07:
            return bare(args, Op.expire, output);
        case 0x0b:
            return whenOk!pauseFlag(sized(args.length == 1 && args[0] <= 1), output, args);
        case 0x0f:
            return bare(args, Op.archive, output);
        default:
            return PersistenceStatus.unsupported;
        }
    }

    private void observed(ref Instruction output, ref const Loaded loaded)
    {
        output.adminAuthorized = loaded.adminAuthorized;
        output.cash = loaded.cash;
    }

    /// Exact mutation envelope, then command arguments. No client slot, cash or proof flags.
    private ulong decodeCommand(const(ubyte)[] raw, ref const Loaded loaded, ref Instruction output)
    {
        output = Instruction.init;
        CommandView command;
        const status = inOrder!(check!(viewed, PersistenceStatus.malformed),
                check!(envelope, PersistenceStatus.malformed),
                check!(currentRevisions, PersistenceStatus.stale), selected)(raw, command, loaded, output);
        return whenOk!observed(status, output, loaded);
    }

    pragma(inline, true)
    private bool opensSequence(FxTag effect)
    {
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
    }

    pragma(inline, true)
    private bool follows(EffectPhase phase, FxTag effect)
    {
        final switch (phase)
        {
        case EffectPhase.start:
            return opensSequence(effect);
        case EffectPhase.receipt:
            return effect == FxTag.persistJournal;
        case EffectPhase.journal:
            return effect == FxTag.persistCore;
        case EffectPhase.core:
            return false;
        }
    }

    /// The range test is what lets the target drop each final switch's assertion.
    private bool permitsEffect(EffectPhase phase, FxTag effect)
    {
        return phase <= EffectPhase.core && effect <= FxTag.persistDiscovery && follows(phase, effect);
    }

    private bool sameIdentity(string name)(ref const Core before, ref const Core after)
    {
        return __traits(getMember, before, name) == __traits(getMember, after, name);
    }

    private bool validCoreSuccessor(ref const Core before, ref const Core after)
    {
        return before.revision != ulong.max && after.revision == before.revision + 1
            && sameIdentity!"agent"(before, after) && sameIdentity!"admin"(before, after)
            && sameIdentity!"treasury"(before, after) && sameIdentity!"journal"(before, after)
            && sameIdentity!"receipts"(before, after);
    }

    private bool validAppend(ref const AgentState before, ref const Plan!AgentState plan,
            ref const Fx effect)
    {
        return before.core.reserved == 0 && before.journal.phase == Phase.terminal
            && plan.state.core.phase == Phase.idle && effect.a == before.journal.sequence
            && effect.b == before.core.archivedSequence
            && plan.state.core.archivedSequence == before.journal.sequence;
    }

    private bool validJournalEffect(ref const Journal before, ref const Journal after,
            ref const Fx effect)
    {
        return before.revision != ulong.max && effect.a == before.revision + 1
            && effect.b == before.revision && after.revision == effect.a;
    }

    private bool finalCoreEffect(size_t index, ref const AgentState before,
            ref const Plan!AgentState plan)
    {
        ref const Fx effect = plan.effects[index];
        return index == plan.effectCount - 1 && effect.a == plan.state.core.revision
            && effect.b == before.core.revision;
    }

    private void enterReceipt(ref EffectPhase phase, ref Writes output)
    {
        phase = EffectPhase.receipt;
        output.receipt = true;
    }

    private void enterJournal(ref EffectPhase phase, ref Writes output)
    {
        phase = EffectPhase.journal;
        output.journal = true;
    }

    private void enterCore(ref EffectPhase phase)
    {
        phase = EffectPhase.core;
    }

    pragma(inline, true)
    private bool matchedEffect(size_t index, ref const AgentState before,
            ref const Plan!AgentState plan, ref EffectPhase phase, ref Writes output)
    {
        ref const Fx effect = plan.effects[index];
        final switch (effect.tag)
        {
        case FxTag.provisionAccount:
        case FxTag.persistDiscovery:
        case FxTag.persistProbe:
        case FxTag.persistCapability:
        case FxTag.persistOracleIntent:
            return false;
        case FxTag.appendReceipt:
            return whenTrue!enterReceipt(validAppend(before, plan, effect), phase, output);
        case FxTag.persistJournal:
            return whenTrue!enterJournal(validJournalEffect(before.journal,
                    plan.state.journal, effect), phase, output);
        case FxTag.persistCore:
            return whenTrue!enterCore(finalCoreEffect(index, before, plan), phase);
        }
    }

    /// Match a single effect only after checking its position in the effect sequence.
    private bool auditEffect(size_t index, ref const AgentState before,
            ref const Plan!AgentState plan, ref EffectPhase phase, ref Writes output)
    {
        const tag = plan.effects[index].tag;
        return tag <= FxTag.persistDiscovery && permitsEffect(phase, tag)
            && matchedEffect(index, before, plan, phase, output);
    }

    /// The interpreter accepts exactly one lifecycle transition per transaction.
    /// Generic composition remains available, but intermediate persistence effects
    /// cannot silently collapse into a single final state at this boundary.
    private bool auditEffects(ref const AgentState before, ref const Plan!AgentState plan,
            ref Writes output)
    {
        EffectPhase phase;
        output = Writes.init;
        return plan.effectCount != 0 && plan.effectCount <= maxEffects
            && validatePair(plan.state.core, plan.state.journal) == StateStatus.ok
            && validCoreSuccessor(before.core, plan.state.core)
            && allIndices!auditEffect(plan.effectCount, before, plan, phase, output)
            && phase == EffectPhase.core
            && (output.journal || plan.state.journal == before.journal)
            && (output.receipt || plan.state.core.archivedSequence == before.core.archivedSequence);
    }

    private bool audited(const(ubyte)[], ref const Loaded loaded,
            ref const Plan!AgentState plan, ref Staged staged)
    {
        return auditEffects(loaded.state, plan, staged.writes);
    }

    private bool writableRoles(const(ubyte)[], ref const Loaded loaded,
            ref const Plan!AgentState, ref const Staged staged)
    {
        ref const Frame frame = loaded.frame;
        return frame.accounts[0].writable
            && (!staged.writes.journal || frame.accounts[1].writable)
            && (!staged.writes.receipt || frame.accounts[2].writable);
    }

    private bool encodedCore(const(ubyte)[], ref const Loaded,
            ref const Plan!AgentState plan, ref Staged staged)
    {
        return encodeCore(plan.state.core, staged.core[]) == StateStatus.ok;
    }

    /// An idle journal retains no snapshot.
    private bool journalRecord(ref const Loaded loaded, ref const Plan!AgentState plan,
            ref Staged staged)
    {
        const SnapshotView none;
        return encodeObservedAction(plan.state.journal,
                plan.state.journal.phase == Phase.idle ? none : loaded.snapshot,
                plan.state.journal.intentHash, staged.journal) == SnapshotStatus.ok;
    }

    private bool encodedJournal(const(ubyte)[], ref const Loaded loaded,
            ref const Plan!AgentState plan, ref Staged staged)
    {
        return !staged.writes.journal || journalRecord(loaded, plan, staged);
    }

    private void writeReceipt(ubyte[] bytes, ref const Frame frame, ref const ReceiptAppend append)
    {
        const size_t page = frame.accounts[2].dataOffset;
        const size_t at = page + append.offset;
        copyBytes(append.record, bytes[at .. at + actionRecordBytes]);
        copyBytes(append.previous[], bytes[at + actionRecordBytes .. at + actionRecordBytes + 32]);
        copyBytes(append.digest[], bytes[at + actionRecordBytes + 32 .. at + receiptBytes]);
        copyBytes(append.header[], bytes[page .. page + receiptHeaderBytes]);
    }

    private void writeJournal(ubyte[] bytes, ref const Frame frame, ref const Staged staged)
    {
        const size_t offset = frame.accounts[1].dataOffset;
        copyBytes(staged.journal, bytes[offset .. offset + actionRecordBytes]);
    }

    /// Commit section: every error, syscall and bounds check precedes it. The
    /// receipt copies the terminal record before the journal write replaces it.
    /// No callback or CPI runs between loading and these writes; a future external
    /// effect must refresh and reauthenticate its accounts before this section.
    private void commit(ubyte[] bytes, ref const Loaded loaded, ref const Staged staged)
    {
        const size_t offset = loaded.frame.accounts[0].dataOffset;
        whenTrue!writeReceipt(staged.writes.receipt, bytes, loaded.frame, staged.append);
        whenTrue!writeJournal(staged.writes.journal, bytes, loaded.frame, staged);
        copyBytes(staged.core[], bytes[offset .. offset + coreBytes]);
    }
}

private ulong appended(const(ubyte)[] bytes, ref const Loaded loaded, ref Staged staged)
@system nothrow @nogc
{
    const size_t at = loaded.frame.accounts[1].dataOffset;
    return stageValidatedAppend(loaded.context, loaded.head,
            bytes[at .. at + actionRecordBytes], staged.append);
}

private ulong stagedReceipt(const(ubyte)[] bytes, ref const Loaded loaded,
        ref const Plan!AgentState, ref Staged staged) @system nothrow @nogc
{
    return staged.writes.receipt ? appended(bytes, loaded, staged) : 0;
}

private ulong applyPlan(ubyte[] bytes, ref const Loaded loaded, ref const Plan!AgentState plan)
@system nothrow @nogc
{
    ubyte[actionRecordBytes] journal = void;
    Staged staged;
    staged.journal = journal[];
    const status = inOrder!(check!(audited, PersistenceStatus.effect),
            check!(writableRoles, PersistenceStatus.account),
            check!(encodedCore, StateStatus.invalid), check!(encodedJournal,
            StateStatus.invalid), stagedReceipt)(bytes, loaded, plan, staged);
    return whenOk!commit(status, bytes, loaded, staged);
}

private void stamp(ref Instruction instruction, ref const ubyte[40] clock) @safe pure nothrow @nogc
{
    instruction.slot = read64(clock[], 0);
}

private ulong commanded(ubyte[] bytes, ref const Loaded loaded, ref Instruction instruction)
@system nothrow @nogc
{
    ref const Frame frame = loaded.frame;
    return decodeCommand(bytes[frame.instructionOffset .. frame.programOffset], loaded, instruction);
}

private ulong clocked(ubyte[], ref const Loaded, ref Instruction instruction) @system nothrow @nogc
{
    ubyte[40] clock;
    const ulong status = sol_get_clock_sysvar(clock.ptr) == 0 ? 0 : PersistenceStatus.clock;
    return whenOk!stamp(status, instruction, clock);
}

private ulong applied(ubyte[] bytes, ref const Loaded loaded, ref const Instruction instruction)
@system nothrow @nogc
{
    Result!(Plan!AgentState) result;
    agentHandler(loaded.state, instruction, result);
    return result.match!((SlonError error) => error.detail,
            (ref const Plan!AgentState plan) => applyPlan(bytes, loaded, plan));
}

/// Execute supported maintenance/admin commands on initialized accounts. This
/// does not initialize accounts, admit arbitrary intents, settle or release funds.
ulong runPersistedInstruction(ubyte[] bytes) @system nothrow @nogc
{
    // loadAccounts initializes every field, in bounded pieces.
    Loaded loaded = void;
    Instruction instruction;
    return inOrder!(loadAccounts, commanded, clocked, applied)(bytes, loaded, instruction);
}
