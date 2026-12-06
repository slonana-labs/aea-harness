/// Durable worker economics and exact job/output commitments in profile 3.
module aea.worker_job_snapshot;
import aea.bytes;
import aea.snapshot;
import aea.state;
import aea.worker_job;
import aea.worker_job_context;
import aea.worker_job_trust;

@safe pure nothrow @nogc:

pragma(inline, false)
private void zeroHalf(ubyte[] output)
{
    ubyte[snapshotBytes / 2] zeros;
    copyBytes(zeros[], output);
}

package(aea) void compileWorkerSnapshot(ref const WorkerContext context,
        ref const WorkerPolicy policy, ref const WorkerAdmission admitted,
        ref const ubyte[32] result, ref ubyte[snapshotBytes] output)
{
    zeroHalf(output[0 .. snapshotBytes / 2]);
    zeroHalf(output[snapshotBytes / 2 .. $]);
    static foreach (i, ch; "AEASNAP1")
        output[i] = ch;
    output[8] = 1;
    output[10] = cast(ubyte) CallProfile.workerJob;
    output[11] = 3;
    workerPut!2(output[], 12, 28);
    copyBytes(context.layout.program[], output[16 .. 48]);
    copyBytes(context.state.core.agent[], output[48 .. 80]);
    copyBytes(context.state.core.journal[], output[80 .. 112]);
    copyBytes(policy.kernel[], output[144 .. 176]);
    // Loader identity is the fixed upgradeable-loader ID established by trust.
    enum ubyte[32] loader = [
        2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43,
        0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0
    ];
    static foreach (i; 0 .. 32)
        output[176 + i] = loader[i];
    ubyte[32] code, verifier;
    trustedWorkerKernelHash(code);
    workerJobVerifier(verifier);
    copyBytes(code[], output[208 .. 240]);
    copyBytes(context.deploymentHash[], output[240 .. 272]);
    copyBytes(context.state.core.policyHash[], output[272 .. 304]);
    copyBytes(admitted.offered.job[], output[304 .. 336]);
    copyBytes(admitted.offered.termsHash[], output[336 .. 368]);
    copyBytes(verifier[], output[368 .. 400]);
    copyBytes(result[], output[400 .. 432]);
    copyBytes(admitted.offered.inputHash[], output[432 .. 464]);
    workerPut(output[], 464, context.state.core.nextSequence);
    workerPut(output[], 472, context.state.core.policyEpoch);
    workerPut(output[], 480, admitted.preparedSlot);
    workerPut(output[], 488, admitted.earliestSlot);
    workerPut(output[], 496, admitted.deadlineSlot);
    workerPut(output[], 520, admitted.offered.price);
    workerPut(output[], 528, admitted.deadlineSlot);
    copyBytes(admitted.offered.job[], output[536 .. 568]);
    copyBytes(policy.kernel[], output[568 .. 600]);
    output[600] = 1;
    copyBytes(policy.worker[], output[608 .. 640]);
    output[672] = 2;
    copyBytes(policy.treasury[], output[680 .. 712]);
    output[744] = 1;
    output[824] = 1;
    workerPut!2(output[], 826, policy.minimumMarginBps);
    workerPut(output[], 828, policy.minimumProfit);
    workerPut(output[], 836, policy.maximumCost);
    workerPut(output[], 844, policy.minimumSlack);
}

private bool workerProfile(ref const WorkerContext context)
{
    return context.snapshot.valid() && context.snapshot.profile() == CallProfile.workerJob;
}

/// Reads a view that workerProfile has already accepted.
private bool snapshotCommitments(ref const WorkerContext context)
{
    ref const SnapshotView view = context.snapshot;
    ubyte[32] expected, verifier;
    trustedWorkerKernelHash(expected);
    workerJobVerifier(verifier);
    const(ubyte)[] job, worker, treasury;
    view.accountKey(0, job);
    view.accountKey(1, worker);
    view.accountKey(2, treasury);
    return keyEquals(view, SnapshotKey.target, context.layout.keys[3][])
        && equalBytes(job, context.layout.keys[context.jobIndex][])
        && equalBytes(worker, context.layout.keys[context.workerIndex][])
        && equalBytes(treasury, context.state.core.treasury[])
        && keyEquals(view, SnapshotKey.job, context.job.meta.job[])
        && keyEquals(view, SnapshotKey.quote, context.job.meta.termsHash[])
        && keyEquals(view, SnapshotKey.dependencies, context.job.meta.inputHash[])
        && keyEquals(view, SnapshotKey.executable, expected[])
        && keyEquals(view, SnapshotKey.verifier, verifier[])
        && view.number(SnapshotNumber.minimumOutput) == context.job.meta.price;
}

package(aea) bool workerSnapshotBound(ref const WorkerContext context)
{
    return workerProfile(context) && snapshotCommitments(context);
}

/// Economics as the controller signed them at preparation.
private void offeredEconomics(ref const WorkerContext context, ref WorkerPolicy output)
{
    const wire = context.command.wire;
    output.deadline = workerNumber(wire, 28);
    output.minimumProfit = workerNumber(wire, 36);
    output.maximumCost = workerNumber(wire, 44);
    output.minimumSlack = workerNumber(wire, 52);
    output.minimumMarginBps = cast(ushort) workerNumber!2(wire, 60);
}

/// The same economics as the authenticated snapshot retained them.
private void retainedEconomics(ref const WorkerContext context, ref WorkerPolicy output)
{
    const(ubyte)[] args;
    context.snapshot.arguments(args);
    output.deadline = context.snapshot.number(SnapshotNumber.deadlineSlot);
    output.minimumMarginBps = cast(ushort) workerNumber!2(args, 2);
    output.minimumProfit = workerNumber(args, 4);
    output.maximumCost = workerNumber(args, 12);
    output.minimumSlack = workerNumber(args, 20);
}

package(aea) void workerPolicy(ref const WorkerContext context, ref WorkerPolicy output)
{
    output.kernel = context.layout.keys[3];
    output.worker = context.layout.keys[context.workerIndex];
    output.treasury = context.state.core.treasury;
    context.preparing ? offeredEconomics(context, output) : retainedEconomics(context, output);
}
