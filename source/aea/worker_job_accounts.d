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

private ulong roles(const(ubyte)[] bytes, ref WorkerContext context) @safe pure nothrow @nogc
{
    context.preparing = context.command.opcode == 0x10;
    context.treasuryIndex = context.preparing ? 5 : 2;
    context.jobIndex = context.preparing ? 6 : 5;
    context.workerIndex = context.preparing ? 7 : 6;
    ref const Frame frame = context.layout.original;
    if (frame.count != (context.preparing ? 9 : 7))
        return WorkerStatus.identity;
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        const admin = context.preparing && i == 8;
        const writable = i < 2 || (!context.preparing
                && (i == context.treasuryIndex || i == context.jobIndex));
        if (account.canonicalIndex != i || account.executable != (i == 3)
                || account.signer != admin || (!admin && account.writable != writable))
            return WorkerStatus.identity;
    }
    if (!owner(bytes, context, 0, context.layout.program)
            || !owner(bytes, context, 1, context.layout.program)
            || !owner(bytes, context, context.jobIndex, context.layout.keys[3]))
        return WorkerStatus.identity;
    ubyte[32] system;
    foreach (i; [context.treasuryIndex, context.workerIndex])
        if (!owner(bytes, context, i, system) || frame.accounts[i].dataLength != 0)
            return WorkerStatus.identity;
    return 0;
}

pragma(inline, false)
private ulong loadRecords(const(ubyte)[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    const(ubyte)[] data;
    accountData(bytes, context, 0, data);
    if (decodeCore(data, context.state.core) != StateStatus.ok)
        return WorkerStatus.state;
    ref const Core core = context.state.core;
    if (!equalBytes(core.agent[], context.layout.keys[0][])
            || !equalBytes(core.journal[], context.layout.keys[1][])
            || !equalBytes(core.treasury[], context.layout.keys[context.treasuryIndex][]))
        return WorkerStatus.identity;
    ActionState action;
    accountData(bytes, context, 1, data);
    const status = authenticateActionRecord(data, context.layout.program, action);
    if (status != SnapshotStatus.ok)
        return status;
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    if (validatePair(context.state.core, context.state.journal) != StateStatus.ok)
        return WorkerStatus.state;
    Result!JobState loaded;
    accountData(bytes, context, context.jobIndex, data);
    decodeJob(data, loaded);
    return loaded.match!((ref const SlonError error) => error.detail, (ref const JobState job) {
        context.job = job;
        return 0UL;
    });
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

private bool authorities(ref WorkerContext context) @system nothrow @nogc
{
    ubyte treasuryBump, workerBump;
    if (!derivedRole!"aea-h2-vault"(context, context.treasuryIndex, treasuryBump)
            || !derivedRole!"aea-h2-worker"(context, context.workerIndex, workerBump))
        return false;
    context.signer.accountIndex = context.workerIndex;
    context.signer.count = 3;
    context.signer.lengths[0] = "aea-h2-worker".length;
    context.signer.lengths[1] = 32;
    context.signer.lengths[2] = 1;
    static foreach (i, ch; "aea-h2-worker")
        context.signer.seeds[0][i] = ch;
    context.signer.seeds[1] = context.state.core.agent;
    context.signer.seeds[2][0] = workerBump;
    return true;
}

private ulong boundWire(ref const WorkerContext context) @safe pure nothrow @nogc
{
    const wire = context.command.wire;
    if (wire.length != (context.preparing ? 96 : 20) || wire[1] != 1
            || workerNumber!2(wire, 2) + 4 != wire.length)
        return WorkerStatus.policy;
    if (workerNumber(wire, 4) != context.state.core.revision
            || workerNumber(wire, 12) != context.state.journal.revision)
        return WorkerStatus.state;
    if (context.preparing)
    {
        if (workerNumber(wire, 20) != context.job.meta.revision
                || workerNumber!2(wire, 62) != 0
                || !equalBytes(wire[64 .. 96], context.job.meta.termsHash[]))
            return WorkerStatus.policy;
    }
    else if (!workerSnapshotBound(context))
        return WorkerStatus.policy;
    return 0;
}

private ulong receiptAdmission(const(ubyte)[] bytes, ref WorkerContext context)
@system nothrow @nogc
{
    ref const Core core = context.state.core;
    if (!equalBytes(core.admin[], context.layout.keys[8][])
            || !equalBytes(core.receipts[], context.layout.keys[2][])
            || !owner(bytes, context, 2, context.layout.program))
        return WorkerStatus.identity;
    const receipts = ReceiptContext(context.layout.program, core.receipts, core.agent, core.journal);
    ReceiptHead head;
    const(ubyte)[] data;
    accountData(bytes, context, 2, data);
    const status = validateReceiptPage(data, receipts, head);
    return status == ReceiptStatus.ok ? cast(ulong) reconcileReceipts(context.state, head) : cast(ulong) status;
}

pragma(inline, false)
private ulong load(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    const captured = captureWorkerLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (captured != DecodeStatus.ok)
        return captured;
    ref const Frame frame = context.layout.original;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], context.command)
            || (context.command.opcode != 0x10 && context.command.opcode != 0x11))
        return WorkerStatus.policy;
    const roleStatus = roles(bytes, context);
    if (roleStatus != 0)
        return roleStatus;
    const records = loadRecords(bytes, context);
    if (records != 0)
        return records;
    const wire = boundWire(context);
    if (wire != 0)
        return wire;
    ubyte[40] clock;
    ubyte[24] rent;
    if (sol_get_clock_sysvar(clock.ptr) != 0 || sol_get_rent_sysvar(rent.ptr) != 0)
        return WorkerStatus.state;
    context.slot = workerNumber(clock[], 0);
    if (workerNumber(rent[], 8) != 0x4000000000000000UL
            || !creationRent(jobBytes, workerNumber(rent[], 0), context.rentFloor)
            || !creationRent(
                0, workerNumber(rent[], 0), context.treasuryFloor)
            || context.rentFloor == 0)
        return WorkerStatus.funding;
    context.cash = workerNumber(bytes, frame.accounts[context.treasuryIndex].lamportsOffset);
    context.jobBalance = workerNumber(bytes, frame.accounts[context.jobIndex].lamportsOffset);
    if (!authenticateWorkerKernel(bytes, context) || !boundJob(context) || !authorities(context))
        return WorkerStatus.identity;
    if (context.job.meta.price > ulong.max - context.cash
            || context.cash + context.job.meta.price < context.treasuryFloor)
        return WorkerStatus.funding;
    return context.preparing ? receiptAdmission(bytes, context) : cast(ulong) executionReady(
            context.snapshot, context.state.core, context.state.journal,
            context.state.journal.intentHash, context.slot);
}

pragma(inline, false)
private ulong persist(ubyte[] bytes, ref const WorkerContext context,
        ref const SnapshotView view, ref const Plan!AgentState plan) @system nothrow @nogc
{
    if (plan.effectCount != 2 || validatePair(plan.state.core, plan.state.journal) != StateStatus.ok)
        return WorkerStatus.state;
    if (context.state.core.revision == ulong.max || context.state.journal.revision == ulong.max)
        return WorkerStatus.state;
    const journal = Fx(FxTag.persistJournal, context.state.journal.revision + 1, context.state
            .journal.revision);
    const core = Fx(FxTag.persistCore, context.state.core.revision + 1, context.state.core.revision);
    if (plan.effects[0] != journal || plan.effects[1] != core
            || plan.state.journal.revision != journal.a || plan.state.core.revision != core.a)
        return WorkerStatus.state;
    ubyte[coreBytes] coreWire;
    ubyte[actionRecordBytes] actionWire = void;
    if (encodeCore(plan.state.core, coreWire[]) != StateStatus.ok
            || encodeActionRecord(plan.state.journal, view, plan.state.journal.intentHash,
                actionWire[]) != SnapshotStatus.ok)
        return WorkerStatus.state;
    const a = context.layout.original.accounts[0].dataOffset;
    const b = context.layout.original.accounts[1].dataOffset;
    copyBytes(actionWire[], bytes[b .. b + actionRecordBytes]);
    copyBytes(coreWire[], bytes[a .. a + coreBytes]);
    return 0;
}

pragma(inline, false)
private ulong admitSnapshot(ubyte[] bytes, ref const WorkerContext context, ref const SnapshotView view)
@system nothrow @nogc
{
    ubyte[32] digest;
    const hashed = hashObservedSnapshot(view, context.layout.program, digest);
    if (hashed != SnapshotStatus.ok)
        return hashed;
    Instruction instruction;
    instruction.op = Op.prepare;
    instruction.slot = context.slot;
    instruction.cash = context.cash;
    const admitted = admissionIntent(view, context.state.core, digest, context.slot, instruction
            .intent);
    if (admitted != SnapshotStatus.ok)
        return admitted;
    Result!(Plan!AgentState) planned;
    agentHandler(context.state, instruction, planned);
    return planned.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) => persist(bytes, context, view, plan));
}

pragma(inline, false)
private ulong prepared(ubyte[] bytes, ref const WorkerContext context,
        ref const WorkerPolicy policy, ref const WorkerAdmission admitted) @system nothrow @nogc
{
    ubyte[32] outputHash;
    if (!jobContentHash(true, admitted.result[0 .. admitted.resultLength], outputHash))
        return WorkerStatus.result;
    ubyte[snapshotBytes] raw = void;
    compileWorkerSnapshot(context, policy, admitted, outputHash, raw);
    SnapshotView view;
    const inspected = inspectSnapshot(raw[], view);
    return inspected == SnapshotStatus.ok ? admitSnapshot(bytes, context, view) : cast(ulong) inspected;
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
    Result!(Plan!AgentState) planned;
    agentHandler(context.state, instruction, planned);
    return planned.match!((ref const SlonError error) => error.detail,
            (ref const Plan!AgentState plan) => persist(bytes, context, context.snapshot, plan));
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
