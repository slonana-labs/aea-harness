/// Controller-approved durable worker intents and permissionless atomic service
/// execution. The only forwarded signer is a separate readonly worker PDA.
module aea.worker_job_accounts;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.cpi_abi : SolSeed;
import aea.creation_policy : creationRent;
import aea.handler;
import aea.job_address;
import aea.job_hash;
import aea.job_record;
import aea.job_state;
import aea.loader;
import aea.mcp : commandView;
import aea.persistence : reconcileReceipts;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;
import aea.steps;
import aea.worker_job;
import aea.worker_job_context;
import aea.worker_job_snapshot;
import aea.worker_job_trust;
import aea.worker_job_transport;

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc;
extern (C) ulong sol_get_rent_sysvar(ubyte* output) nothrow @nogc;

@safe pure nothrow @nogc
private void accountData(ref const(ubyte)[] bytes, ref const WorkerContext context,
        size_t index, ref const(ubyte)[] output)
{
    ref const AccountView account = context.layout.original.accounts[index];
    output = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
}

@safe pure nothrow @nogc
private bool owner(const(ubyte)[] bytes, ref const WorkerContext context, size_t index,
        ref const ubyte[32] expected)
{
    const at = context.layout.original.accounts[index].ownerOffset;
    return equalBytes(bytes[at .. at + 32], expected[]);
}

@safe pure nothrow @nogc
{
    private bool expectedCount(ref const WorkerContext context)
    {
        return context.layout.original.count == (context.preparing ? 9 : 7);
    }

    private bool expectedRole(size_t index, ref const WorkerContext context)
    {
        ref const AccountView account = context.layout.original.accounts[index];
        const admin = context.preparing && index == 8;
        const writable = index < 2 || (!context.preparing
                && (index == context.treasuryIndex || index == context.jobIndex));
        return account.canonicalIndex == index && account.executable == (index == 3)
            && account.signer == admin && (admin || account.writable == writable);
    }

    private bool programOwned(const(ubyte)[] bytes, ref const WorkerContext context)
    {
        return owner(bytes, context, 0, context.layout.program)
            && owner(bytes, context, 1, context.layout.program)
            && owner(bytes, context, context.jobIndex, context.layout.keys[3]);
    }

    private bool emptyWallet(const(ubyte)[] bytes, ref const WorkerContext context, size_t index)
    {
        const ubyte[32] system;
        return owner(bytes, context, index, system)
            && context.layout.original.accounts[index].dataLength == 0;
    }

    private bool expectedRoles(const(ubyte)[] bytes, ref const WorkerContext context)
    {
        return expectedCount(context)
            && allIndices!expectedRole(context.layout.original.count, context)
            && programOwned(bytes, context)
            && emptyWallet(bytes, context, context.treasuryIndex)
            && emptyWallet(bytes, context, context.workerIndex);
    }

    /// The opcode alone selects the role table; every account is then checked against it.
    private ulong roles(const(ubyte)[] bytes, ref WorkerContext context)
    {
        const preparing = context.command.opcode == 0x10;
        context.preparing = preparing;
        context.treasuryIndex = preparing ? 5 : 2;
        context.jobIndex = preparing ? 6 : 5;
        context.workerIndex = preparing ? 7 : 6;
        return expectedRoles(bytes, context) ? 0 : WorkerStatus.identity;
    }

    private bool coreBound(const(ubyte)[], ref const WorkerContext context)
    {
        ref const Core core = context.state.core;
        return equalBytes(core.agent[], context.layout.keys[0][])
            && equalBytes(core.journal[], context.layout.keys[1][])
            && equalBytes(core.treasury[], context.layout.keys[context.treasuryIndex][]);
    }

    private bool pairValid(const(ubyte)[], ref const WorkerContext context)
    {
        return validatePair(context.state.core, context.state.journal) == StateStatus.ok;
    }
}

private ulong loadCore(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    const(ubyte)[] data;
    accountData(bytes, context, 0, data);
    return decodeCore(data, context.state.core) == StateStatus.ok ? 0 : WorkerStatus.state;
}

private ulong adoptAction(ref WorkerContext context, ref const ActionState action)
@system nothrow @nogc
{
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    return 0;
}

private ulong loadAction(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    ActionState action;
    const(ubyte)[] data;
    accountData(bytes, context, 1, data);
    const status = authenticateActionRecord(data, context.layout.program, action);
    return status == SnapshotStatus.ok ? adoptAction(context, action) : cast(ulong) status;
}

private ulong loadJob(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    Result!JobState loaded;
    const(ubyte)[] data;
    accountData(bytes, context, context.jobIndex, data);
    decodeJob(data, loaded);
    return loaded.match!((ref const SlonError error) => error.detail, (ref const JobState job) {
        context.job = job;
        return 0UL;
    });
}

pragma(inline, false)
private ulong loadRecords(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    return inOrder!(loadCore, check!(coreBound, WorkerStatus.identity), loadAction,
            check!(pairValid, WorkerStatus.state), loadJob)(bytes, context);
}

private bool boundJob(ref const WorkerContext context) @system nothrow @nogc
{
    ubyte[32] address;
    ubyte bump;
    ref const JobMeta meta = context.job.meta;
    return equalBytes(meta.program[], context.layout.keys[3][])
        && equalBytes(meta.job[], context.layout.keys[context.jobIndex][])
        && deriveJobAddress(meta.program, meta.customer, meta.nonce, address, bump)
        && equalBytes(address[], meta.job[])
        && verifyJobHashes(context.job) == JobStatus.ok;
}

private bool derivedRole(string domain)(ref const WorkerContext context, ubyte index, ref ubyte bump)
@system nothrow @nogc
{
    ubyte[domain.length] prefix;
    static foreach (i, ch; domain)
        prefix[i] = ch;
    const SolSeed[2] seeds = [
        SolSeed(prefix.ptr, prefix.length),
        SolSeed(context.state.core.agent.ptr, 32)
    ];
    ubyte[32] address;
    return sol_try_find_program_address(seeds.ptr, 2, context.layout.program.ptr, address.ptr, &bump) == 0
        && equalBytes(address[], context.layout.keys[index][]);
}

/// Published only after both program addresses are derived.
private bool workerSigner(ref WorkerContext context, ubyte bump) @safe pure nothrow @nogc
{
    context.signer.accountIndex = context.workerIndex;
    context.signer.count = 3;
    context.signer.lengths[0] = "aea-h2-worker".length;
    context.signer.lengths[1] = 32;
    context.signer.lengths[2] = 1;
    static foreach (i, ch; "aea-h2-worker")
        context.signer.seeds[0][i] = ch;
    context.signer.seeds[1] = context.state.core.agent;
    context.signer.seeds[2][0] = bump;
    return true;
}

private bool authorities(ref WorkerContext context) @system nothrow @nogc
{
    ubyte treasuryBump, workerBump;
    return derivedRole!"aea-h2-vault"(context, context.treasuryIndex, treasuryBump)
        && derivedRole!"aea-h2-worker"(context, context.workerIndex, workerBump)
        && workerSigner(context, workerBump);
}

@safe pure nothrow @nogc
{
    private bool wireShape(ref const WorkerContext context)
    {
        const wire = context.command.wire;
        return wire.length == (context.preparing ? 96 : 20) && wire[1] == 1
            && workerNumber!2(wire, 2) + 4 == wire.length;
    }

    private bool wireRevisions(ref const WorkerContext context)
    {
        const wire = context.command.wire;
        return workerNumber(wire, 4) == context.state.core.revision
            && workerNumber(wire, 12) == context.state.journal.revision;
    }

    private bool preparedTerms(ref const WorkerContext context)
    {
        const wire = context.command.wire;
        return workerNumber(wire, 20) == context.job.meta.revision
            && workerNumber!2(wire, 62) == 0
            && equalBytes(wire[64 .. 96], context.job.meta.termsHash[]);
    }

    private bool wireCommitment(ref const WorkerContext context)
    {
        return context.preparing ? preparedTerms(context) : workerSnapshotBound(context);
    }

    private ulong boundWire(const(ubyte)[], ref const WorkerContext context)
    {
        return inOrder!(check!(wireShape, WorkerStatus.policy),
                check!(wireRevisions, WorkerStatus.state),
                check!(wireCommitment, WorkerStatus.policy))(context);
    }

    private bool receiptIdentity(const(ubyte)[] bytes, ref const WorkerContext context)
    {
        ref const Core core = context.state.core;
        return equalBytes(core.admin[], context.layout.keys[8][])
            && equalBytes(core.receipts[], context.layout.keys[2][])
            && owner(bytes, context, 2, context.layout.program);
    }

    private bool treasuryFunded(const(ubyte)[], ref const WorkerContext context)
    {
        return context.job.meta.price <= ulong.max - context.cash
            && context.cash + context.job.meta.price >= context.treasuryFloor;
    }
}

private ulong receiptPage(const(ubyte)[] bytes, ref const WorkerContext context)
@system nothrow @nogc
{
    ref const Core core = context.state.core;
    const receipts = ReceiptContext(context.layout.program, core.receipts, core.agent, core.journal);
    ReceiptHead head;
    const(ubyte)[] data;
    accountData(bytes, context, 2, data);
    const status = validateReceiptPage(data, receipts, head);
    return status == ReceiptStatus.ok ? cast(ulong) reconcileReceipts(context.state, head) : cast(ulong) status;
}

private ulong receiptAdmission(const(ubyte)[] bytes, ref const WorkerContext context)
@system nothrow @nogc
{
    return inOrder!(check!(receiptIdentity, WorkerStatus.identity), receiptPage)(bytes, context);
}

private ulong capturedLayout(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    return captureWorkerLayout(bytes, EnvelopeProfile.standard, context.layout);
}

private ulong workerCommand(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    const selected = commandView(bytes[frame.instructionOffset .. frame.programOffset], context
            .command)
        && (context.command.opcode == 0x10 || context.command.opcode == 0x11);
    return selected ? 0 : WorkerStatus.policy;
}

/// Slot, balances and both rent floors, observed once before any CPI.
private ulong ledger(const(ubyte)[] bytes, ref const ubyte[40] clock, ref const ubyte[24] rent,
        ref WorkerContext context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    const rate = workerNumber(rent[], 0);
    context.slot = workerNumber(clock[], 0);
    context.cash = workerNumber(bytes, frame.accounts[context.treasuryIndex].lamportsOffset);
    context.jobBalance = workerNumber(bytes, frame.accounts[context.jobIndex].lamportsOffset);
    const supported = workerNumber(rent[], 8) == 0x4000000000000000UL
        && creationRent(jobBytes, rate, context.rentFloor)
        && creationRent(0, rate, context.treasuryFloor) && context.rentFloor != 0;
    return supported ? 0 : WorkerStatus.funding;
}

private ulong observedLedger(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    ubyte[40] clock;
    ubyte[24] rent;
    const read = sol_get_clock_sysvar(clock.ptr) == 0 && sol_get_rent_sysvar(rent.ptr) == 0;
    return read ? ledger(bytes, clock, rent, context) : WorkerStatus.state;
}

private bool trustedParties(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    return authenticateWorkerKernel(bytes, context) && boundJob(context) && authorities(context);
}

private ulong admissionGate(const(ubyte)[] bytes, ref const WorkerContext context)
@system nothrow @nogc
{
    return context.preparing ? receiptAdmission(bytes, context) : cast(ulong) executionReady(
            context.snapshot, context.state.core, context.state.journal,
            context.state.journal.intentHash, context.slot);
}

pragma(inline, false)
private ulong load(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    return inOrder!(capturedLayout, workerCommand, roles, loadRecords, boundWire, observedLedger,
            check!(trustedParties, WorkerStatus.identity),
            check!(treasuryFunded, WorkerStatus.funding), admissionGate)(bytes, context);
}

@safe pure nothrow @nogc
{
    private bool revisionsOpen(ref const WorkerContext context)
    {
        return context.state.core.revision != ulong.max
            && context.state.journal.revision != ulong.max;
    }

    private bool successorEffects(ref const WorkerContext context, ref const Plan!AgentState plan)
    {
        const journal = Fx(FxTag.persistJournal, context.state.journal.revision + 1,
                context.state.journal.revision);
        const core = Fx(FxTag.persistCore, context.state.core.revision + 1, context.state.core
                .revision);
        return plan.effects[0] == journal && plan.effects[1] == core
            && plan.state.journal.revision == journal.a && plan.state.core.revision == core.a;
    }

    private bool persistable(ref const WorkerContext context, ref const Plan!AgentState plan)
    {
        return plan.effectCount == 2
            && validatePair(plan.state.core, plan.state.journal) == StateStatus.ok
            && revisionsOpen(context) && successorEffects(context, plan);
    }

    /// The only account writes. Both records are complete before either is published.
    private ulong published(ubyte[] bytes, ref const WorkerContext context,
            ref const ubyte[coreBytes] core, ref const ubyte[actionRecordBytes] action)
    {
        const a = context.layout.original.accounts[0].dataOffset;
        const b = context.layout.original.accounts[1].dataOffset;
        copyBytes(action[], bytes[b .. b + actionRecordBytes]);
        copyBytes(core[], bytes[a .. a + coreBytes]);
        return 0;
    }
}

pragma(inline, false)
private ulong encoded(ubyte[] bytes, ref const WorkerContext context,
        ref const SnapshotView view, ref const Plan!AgentState plan) @system nothrow @nogc
{
    ubyte[coreBytes] coreWire;
    ubyte[actionRecordBytes] actionWire = void;
    const complete = encodeCore(plan.state.core, coreWire[]) == StateStatus.ok
        && encodeActionRecord(
                plan.state.journal, view, plan.state.journal.intentHash,
                actionWire[]) == SnapshotStatus.ok;
    return complete ? published(bytes, context, coreWire, actionWire) : WorkerStatus.state;
}

private ulong persist(ubyte[] bytes, ref const WorkerContext context,
        ref const SnapshotView view, ref const Plan!AgentState plan) @system nothrow @nogc
{
    return persistable(context, plan) ? encoded(bytes, context, view, plan) : WorkerStatus.state;
}

pragma(inline, false)
private ulong handled(ubyte[] bytes, ref const WorkerContext context,
        ref const SnapshotView view, ref const Instruction instruction) @system nothrow @nogc
{
    Result!(Plan!AgentState) planned;
    agentHandler(context.state, instruction, planned);
    return planned.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) => persist(bytes, context, view, plan));
}

private ulong admitDigest(ubyte[] bytes, ref const WorkerContext context,
        ref const SnapshotView view, ref const ubyte[32] digest) @system nothrow @nogc
{
    Instruction instruction;
    instruction.op = Op.prepare;
    instruction.slot = context.slot;
    instruction.cash = context.cash;
    const admitted = admissionIntent(view, context.state.core, digest, context.slot, instruction
            .intent);
    return admitted == SnapshotStatus.ok ? handled(bytes, context, view, instruction) : cast(ulong) admitted;
}

pragma(inline, false)
private ulong admitSnapshot(ubyte[] bytes, ref const WorkerContext context, ref const SnapshotView view)
@system nothrow @nogc
{
    ubyte[32] digest;
    const hashed = hashObservedSnapshot(view, context.layout.program, digest);
    return hashed == SnapshotStatus.ok ? admitDigest(bytes, context, view, digest) : cast(ulong) hashed;
}

pragma(inline, false)
private ulong prepared(ubyte[] bytes, ref const WorkerContext context,
        ref const WorkerPolicy policy, ref const WorkerAdmission admitted) @system nothrow @nogc
{
    ubyte[32] outputHash;
    // Compiled only once the result commitment exists.
    ulong compiled()
    {
        ubyte[snapshotBytes] raw = void;
        compileWorkerSnapshot(context, policy, admitted, outputHash, raw);
        SnapshotView view;
        const inspected = inspectSnapshot(raw[], view);
        return inspected == SnapshotStatus.ok ? admitSnapshot(bytes, context, view) : cast(ulong) inspected;
    }

    return jobContentHash(true, admitted.result[0 .. admitted.resultLength], outputHash)
        ? compiled() : WorkerStatus.result;
}

pragma(inline, false)
private ulong completed(ubyte[] bytes, ref const WorkerContext context, ref const Settlement settlement)
@system nothrow @nogc
{
    Instruction instruction;
    instruction.op = Op.complete;
    instruction.slot = context.slot;
    instruction.settlementVerified = true;
    instruction.settlement = settlement;
    return handled(bytes, context, context.snapshot, instruction);
}

pragma(inline, false)
private ulong executed(ubyte[] bytes, ref WorkerContext context, ref const WorkerAdmission admitted)
@system nothrow @nogc
{
    Result!Settlement settlement;
    executeWorkerJob(bytes, context, admitted, settlement);
    return settlement.match!((ref const SlonError error) => error.detail,
            (ref const Settlement value) => completed(bytes, context, value));
}

pragma(inline, false)
private ulong planned(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    WorkerPolicy policy;
    workerPolicy(context, policy);
    const slot = context.preparing ? context.slot : context.snapshot.number(SnapshotNumber
            .preparedSlot);
    const observation = WorkerObservation(slot, context.jobBalance, context.rentFloor);
    Result!WorkerAdmission admission;
    planWorkerJob(context.job, policy, observation, admission);
    return admission.match!((ref const SlonError error) => error.detail,
            (ref const WorkerAdmission value) => context.preparing
            ? prepared(bytes, context, policy, value) : executed(bytes, context, value));
}

ulong runWorkerJobInstruction(ubyte[] bytes) @system nothrow @nogc
{
    WorkerContext context = void;
    // These small mutable observation destinations are initialized separately;
    // larger fields are fully populated by capture/load before their first use.
    context.signer = typeof(context.signer).init;
    context.protectedHash[] = 0;
    const status = load(bytes, context);
    return status == 0 ? planned(bytes, context) : status;
}
