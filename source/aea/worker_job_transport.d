/// Narrow atomic kernel transport: accept signs only a readonly worker PDA;
/// submit has no signer; pay exposes a writable nonsigner treasury. No Core,
/// action, receipt, ProgramData, System executable or controller reaches a CPI.
module aea.worker_job_transport;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.hashing;
import aea.job;
import aea.job_hash;
import aea.job_record;
import aea.job_state;
import aea.loader;
import aea.slonad;
import aea.snapshot;
import aea.state : Settlement;
import aea.steps;
import aea.worker_job;
import aea.worker_job_context;
import aea.worker_job_trust;

private void protectedPrefix(ref const(ubyte)[] bytes, ref const WorkerContext context,
        size_t index, ref const ubyte[32] previous, ref ubyte[144] output)
@safe pure nothrow @nogc
{
    ref const AccountView account = context.layout.original.accounts[index];
    static foreach (i, ch; "AEA-H2-WORKKEEP1")
        output[i] = ch;
    copyBytes(previous[], output[16 .. 48]);
    copyBytes(context.layout.keys[index][], output[48 .. 80]);
    copyBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], output[80 .. 112]);
    output[112] = cast(ubyte) index;
    output[113] = cast(ubyte) account.signer;
    output[114] = cast(ubyte) account.writable;
    output[115] = cast(ubyte) account.executable;
    workerPut(output[], 120, account.dataLength);
    const amount = index == context.treasuryIndex || index == context.jobIndex
        ? 0 : workerNumber(bytes, account.lamportsOffset);
    workerPut(output[], 128, amount);
    workerPut(output[], 136, workerNumber(bytes, account.rentOffset));
}

private bool instructionHash(const(ubyte)[] bytes, ref const WorkerContext context,
        ref const ubyte[32] chain, ref ubyte[32] output) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    const instruction = HashInput(chain[], bytes[frame.instructionOffset .. frame.programOffset],
            context.layout.program[]);
    return hashParts(instruction, output);
}

pragma(inline, false)
private bool protectedHash(const(ubyte)[] bytes, ref const WorkerContext context, ref ubyte[32] output)
@system nothrow @nogc
{
    Frame refreshed;
    ubyte[32] chain;
    // One fold step. The prefix holds a copy of the chain, so the next link is
    // written over it. Job data and balances of paid roles are excluded.
    bool kept(size_t index)
    {
        ref const AccountView account = context.layout.original.accounts[index];
        ubyte[144] prefix;
        protectedPrefix(bytes, context, index, chain, prefix);
        const size_t length = index == context.jobIndex ? 0 : index == 4 ? 45 : account.dataLength;
        const parts = HashInput(prefix[], bytes[account.dataOffset .. account.dataOffset + length], null);
        return refreshed.accounts[index].dataLength == account.dataLength && hashParts(parts, chain);
    }

    return refreshFrame(bytes, context.layout, refreshed) == DecodeStatus.ok
        && workerKernelMetadata(bytes, context)
        && allIndices!kept(refreshed.count) && instructionHash(bytes, context, chain, output);
}

private void info(ubyte[] bytes, ref const AccountView account, ref SolAccountInfo output)
@system nothrow @nogc
{
    output.key = bytes.ptr + account.keyOffset;
    output.owner = bytes.ptr + account.ownerOffset;
    output.lamports = bytes.ptr + account.lamportsOffset;
    output.data = bytes.ptr + account.dataOffset;
    output.length = account.dataLength;
    output.rentEpoch = workerNumber(bytes, account.rentOffset);
    output.signer = cast(ubyte) account.signer;
    output.writable = cast(ubyte) account.writable;
    output.executable = cast(ubyte) account.executable;
}

/// The descriptors must outlive the invocation that reads the signer.
private bool derivedSigner(ref const WorkerContext context, ref SolSeed[3] descriptors,
        ref SolSigner[1] signers) @system nothrow @nogc
{
    static foreach (i; 0 .. 3)
        descriptors[i] = SolSeed(context.signer.seeds[i].ptr, context.signer.lengths[i]);
    signers[0] = SolSigner(descriptors.ptr, 3);
    ubyte[32] derived;
    return sol_create_program_address(descriptors.ptr, 3, context.layout.program.ptr, derived.ptr) == 0
        && equalBytes(derived[], context.layout.keys[context.workerIndex][]);
}

private ulong called(ubyte[] bytes, ref const Frame frame, ref const CpiRequest request,
        ref const SolSigner[1] signers) @system nothrow @nogc
{
    SolAccountMeta[2] metas;
    SolAccountInfo[3] infos;
    void forwarded(size_t index)
    {
        ref const Binding bound = request.accounts[index];
        ref const AccountView account = frame.accounts[bound.index];
        metas[index] = SolAccountMeta(bytes.ptr + account.keyOffset,
                cast(ubyte) bound.writable, cast(ubyte) bound.signer);
        info(bytes, account, infos[index]);
    }

    eachIndex!forwarded(request.count);
    info(bytes, frame.accounts[3], infos[request.count]);
    const instruction = SolInstruction(request.targetKey.ptr, metas.ptr, request.count,
            request.data.ptr, request.data.length);
    const status = sol_invoke_signed_c(&instruction, infos.ptr, request.count + 1,
            signers.ptr, request.signerCount);
    return status == 0 ? 0 : cast(ulong) CpiStatus.calleeFailed;
}

private ulong authorizedCall(ubyte[] bytes, ref const WorkerContext context,
        ref const CpiRequest request, ref const Frame frame) @system nothrow @nogc
{
    SolSeed[3] descriptors;
    SolSigner[1] signers;
    return request.signerCount == 0 || derivedSigner(context, descriptors, signers)
        ? called(bytes, frame, request, signers) : CpiStatus.derive;
}

pragma(inline, false)
private ulong invoke(ubyte[] bytes, ref const WorkerContext context, ref const CpiRequest request)
@system nothrow @nogc
{
    Frame frame;
    const checked = preflight(bytes, context.layout, request, frame);
    return checked == CpiStatus.ok ? authorizedCall(bytes, context, request, frame) : cast(ulong) checked;
}

@safe pure nothrow @nogc
{
    private void binding(ref const WorkerContext context, ubyte index, bool writable,
            ref Binding output)
    {
        const ubyte[32] unowned;
        output.index = index;
        output.key = context.layout.keys[index];
        output.writable = writable;
        output.owner = index == context.jobIndex ? context.layout.keys[3] : unowned;
    }

    private void signedWorker(ref const WorkerContext context, ref CpiRequest request)
    {
        binding(context, context.workerIndex, false, request.accounts[1]);
        request.accounts[1].signer = true;
        request.signerCount = 1;
        request.signers[0] = context.signer;
    }

    private void creditedTreasury(ref const WorkerContext context, ref CpiRequest request)
    {
        binding(context, context.treasuryIndex, true, request.accounts[1]);
    }

    /// Only accept, submit and pay have a kernel transport.
    private bool transported(JobOp operation)
    {
        switch (operation)
        {
        case JobOp.accept:
        case JobOp.submit:
        case JobOp.pay:
            return true;
        default:
            return false;
        }
    }

    /// The second account by operation. Submit forwards the job alone.
    private void counterparty(ref const WorkerContext context, JobOp operation, ref CpiRequest request)
    {
        switch (operation)
        {
        case JobOp.accept:
            return signedWorker(context, request);
        case JobOp.pay:
            return creditedTreasury(context, request);
        default:
            return;
        }
    }

    private bool expectedBalances(const(ubyte)[] bytes, ref const WorkerContext context,
            ref const JobPlan expected)
    {
        ref const Frame frame = context.layout.original;
        const job = workerNumber(bytes, frame.accounts[context.jobIndex].lamportsOffset);
        const treasury = workerNumber(bytes, frame.accounts[context.treasuryIndex].lamportsOffset);
        switch (expected.payment.kind)
        {
        case PaymentKind.none:
            return job == context.jobBalance && treasury == context.cash;
        case PaymentKind.earnedPrice:
            return expected.payment.amount == context.job.meta.price
                && equalBytes(expected.payment.destination[], context.state.core.treasury[])
                && job == expected.payment.remaining && treasury == expected.payment.credited;
        default:
            return false;
        }
    }

    private size_t resultWire(ref const JobCommand command, ref ubyte[393] wire)
    {
        const end = 46 + command.result.length;
        workerPut!2(wire[], 44, command.result.length);
        copyBytes(command.result, wire[46 .. end]);
        return end;
    }

    /// Header, revision and terms. Submit alone carries a result.
    private size_t commandWire(ref const JobCommand command, ref ubyte[393] wire)
    {
        const total = command.op == JobOp.submit ? resultWire(command, wire) : 44;
        wire[0] = cast(ubyte) command.op;
        wire[1] = 1;
        workerPut!2(wire[], 2, total - 4);
        workerPut(wire[], 4, command.revision);
        copyBytes(command.termsHash[], wire[12 .. 44]);
        return total;
    }
}

private void adoptJob(ref WorkerContext context, ref const JobState actual) @system nothrow @nogc
{
    context.job = actual;
}

private ulong acceptedJob(ref WorkerContext context, ref const JobState actual, ref const JobPlan expected)
@system nothrow @nogc
{
    const matched = actual.meta == expected.state && verifyJobHashes(actual) == JobStatus.ok;
    const ulong status = matched ? 0 : WorkerStatus.settlement;
    return whenOk!adoptJob(status, context, actual);
}

private ulong reloadedJob(const(ubyte)[] bytes, ref WorkerContext context, ref const JobPlan expected)
@system nothrow @nogc
{
    ref const AccountView account = context.layout.original.accounts[context.jobIndex];
    Result!JobState loaded;
    decodeJob(bytes[account.dataOffset .. account.dataOffset + account.dataLength], loaded);
    return loaded.match!((ref const SlonError error) => error.detail,
            (ref const JobState actual) => acceptedJob(context, actual, expected));
}

pragma(inline, false)
private ulong verifiedPoststate(const(ubyte)[] bytes, ref WorkerContext context,
        ref const JobPlan expected) @system nothrow @nogc
{
    ubyte[32] protectedDigest;
    const preserved = protectedHash(bytes, context, protectedDigest)
        && equalBytes(
                protectedDigest[], context.protectedHash[])
        && expectedBalances(bytes, context, expected);
    return preserved ? reloadedJob(bytes, context, expected) : WorkerStatus.settlement;
}

private ulong settled(ubyte[] bytes, ref WorkerContext context, ref const CpiRequest request,
        ref const JobPlan expected) @system nothrow @nogc
{
    const status = invoke(bytes, context, request);
    return status == 0 ? verifiedPoststate(bytes, context, expected) : status;
}

pragma(inline, false)
private ulong invokeExpected(ref ubyte[] bytes, ref WorkerContext context,
        ref const JobCommand command, ref const JobPlan expected) @system nothrow @nogc
{
    ubyte[393] wire;
    CpiRequest request;
    const total = commandWire(command, wire);
    const owner = context.layout.original.accounts[3].ownerOffset;
    request.targetIndex = 3;
    request.targetKey = context.layout.keys[3];
    copyBytes(bytes[owner .. owner + 32], request.targetOwner[]);
    request.count = command.op == JobOp.submit ? 1 : 2;
    binding(context, context.jobIndex, true, request.accounts[0]);
    request.data = wire[0 .. total];
    counterparty(context, command.op, request);
    return transported(command.op)
        ? settled(bytes, context, request, expected) : WorkerStatus.policy;
}

pragma(inline, false)
private ulong step(ubyte[] bytes, ref WorkerContext context, JobOp operation,
        ref const WorkerAdmission admitted) @system nothrow @nogc
{
    const ubyte[32] nobody;
    const result = operation == JobOp.submit ? admitted.result[0 .. admitted.resultLength] : null;
    const command = JobCommand(operation, context.job.meta.revision, context.job.meta.termsHash, result);
    JobObservation observation;
    observation.slot = context.slot;
    observation.balance = context.jobBalance;
    observation.currentFloor = context.rentFloor;
    observation.destinationBalance = context.cash;
    observation.resultHash = context.resultHash;
    observation.actor = operation == JobOp.accept ? context.layout.keys[context.workerIndex] : nobody;
    Result!JobPlan planned;
    planJob(context.job, command, observation, planned);
    return planned.match!((ref const SlonError error) => error.detail,
            (ref const JobPlan expected) => invokeExpected(bytes, context, command, expected));
}

private bool completion(const(ubyte)[] bytes, ref const WorkerContext context, ref WorkerPayment output)
@system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    output.slot = context.slot;
    output.jobBefore = context.jobBalance;
    output.treasuryBefore = context.cash;
    output.jobAfter = workerNumber(bytes, frame.accounts[context.jobIndex].lamportsOffset);
    output.treasuryAfter = workerNumber(bytes, frame.accounts[context.treasuryIndex].lamportsOffset);
    ubyte[152] prefix;
    static foreach (i, ch; "AEA-H2-WORKDONE1")
        prefix[i] = ch;
    copyBytes(context.state.journal.intentHash[], prefix[16 .. 48]);
    copyBytes(context.job.meta.termsHash[], prefix[48 .. 80]);
    copyBytes(context.resultHash[], prefix[80 .. 112]);
    static foreach (i, field; ["slot", "jobBefore", "jobAfter", "treasuryBefore", "treasuryAfter"])
        workerPut(prefix[], 112 + i * 8, __traits(getMember, output, field));
    ref const AccountView account = frame.accounts[context.jobIndex];
    const parts = HashInput(prefix[], bytes[account.dataOffset .. account.dataOffset + account
            .dataLength], null);
    return hashParts(parts, output.completionHash);
}

/// The result commitment and the protected preimage, fixed before any CPI.
private ulong committed(ubyte[] bytes, ref WorkerContext context, ref const WorkerAdmission admitted)
@system nothrow @nogc
{
    const bound = jobContentHash(true, admitted.result[0 .. admitted.resultLength], context
            .resultHash)
        && keyEquals(context.snapshot, SnapshotKey.output, context.resultHash[])
        && protectedHash(bytes, context, context.protectedHash);
    return bound ? 0 : WorkerStatus.result;
}

private template kernelStep(JobOp operation)
{
    ulong kernelStep(ubyte[] bytes, ref WorkerContext context, ref const WorkerAdmission admitted)
    {
        return step(bytes, context, operation, admitted);
    }
}

private void settle(const(ubyte)[] bytes, ref const WorkerContext context,
        ref const WorkerAdmission admitted, ref Result!Settlement output) @system nothrow @nogc
{
    WorkerPayment payment;
    completion(bytes, context, payment) ? settleWorkerJob(admitted, context.job, payment, output)
        : fail(
                ErrKind.badState, WorkerStatus.settlement, output);
}

/// Every failure propagates out of the enclosing harness instruction; the bank
/// must roll back all earlier kernel CPIs. No partial-success retry is permitted.
package(aea) void executeWorkerJob(ubyte[] bytes, ref WorkerContext context,
        ref const WorkerAdmission admitted, ref Result!Settlement output) @system nothrow @nogc
{
    const status = inOrder!(committed, kernelStep!(JobOp.accept), kernelStep!(JobOp.submit),
            kernelStep!(JobOp.pay))(bytes, context, admitted);
    status == 0 ? settle(bytes, context, admitted, output) : fail(ErrKind.badState, status, output);
}
