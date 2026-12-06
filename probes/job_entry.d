/// Test-only obligation transition probe. Observations are synthetic. This
/// program neither authenticates escrow nor transfers lamports; never deploy it
/// as a custody program. Public kernel interpretation is a separate boundary.
module probes.job_entry;

import aea.bytes;
import aea.job;
import aea.job_state;
import aea.job_record;
import aea.job_hash;
import aea.loader;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc;

struct JobProbeInput
{
    const(ubyte)[] record;
    const(ubyte)[] wire;
}

private ulong get64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ulong publishPlan(ref const JobPlan plan, ref const JobState previous, ubyte[] output)
@safe pure nothrow @nogc
{
    const result = plan.writeResult ? plan.result[0 .. plan.state.outputLength] : previous.payload
        .result;
    const payload = JobPayload(previous.payload.input, result);
    const status = encodeJob(plan.state, payload, output[0 .. jobBytes]);
    if (status != JobStatus.ok)
        return status;
    auto payment = output[jobBytes .. jobBytes + 64];
    payment[] = 0;
    payment[0] = plan.payment.kind;
    copyBytes(plan.payment.destination[], payment[8 .. 40]);
    put64(payment, 40, plan.payment.amount);
    put64(payment, 48, plan.payment.remaining);
    put64(payment, 56, plan.payment.credited);
    return 0;
}

pragma(inline, false)
private ulong transition(ref const JobState state, const(ubyte)[] wire, ubyte[] output)
@system nothrow @nogc
{
    const hashes = verifyJobHashes(state);
    if (hashes != JobStatus.ok)
        return hashes;
    JobCommand command;
    command.op = cast(JobOp) wire[0];
    command.revision = get64(wire, 33);
    copyBytes(wire[73 .. 105], command.termsHash[]);
    command.result = wire[105 .. $];
    JobObservation observation;
    observation.slot = get64(wire, 1);
    observation.balance = get64(wire, 9);
    observation.currentFloor = get64(wire, 17);
    observation.destinationBalance = get64(wire, 25);
    copyBytes(wire[41 .. 73], observation.actor[]);
    if (command.op == JobOp.submit && !jobContentHash(true, command.result, observation.resultHash))
        return JobStatus.hash;
    Result!JobPlan result;
    planJob(state, command, observation, result);
    return result.match!((ref const SlonError error) => error.detail,
            (ref const JobPlan plan) => publishPlan(plan, state, output));
}

/// Host-visible test ABI. Rejection leaves the complete output untouched.
ulong jobQuery(ref const JobProbeInput input, ubyte[] output) @system nothrow @nogc
{
    if (output.length != jobBytes + 64 || input.wire.length < 105)
        return JobStatus.shape;
    Result!JobState decoded;
    decodeJob(input.record, decoded);
    return decoded.match!((ref const SlonError error) => error.detail,
            (ref const JobState state) => transition(state, input.wire, output));
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto bytes = input[0 .. extent];
    Frame frame;
    const status = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    if (frame.count != 1 || frame.accounts[0].dataLength != jobBytes)
        return JobStatus.shape;
    if (!frame.accounts[0].writable)
        return JobStatus.shape;
    const at = frame.accounts[0].dataOffset;
    const query = JobProbeInput(bytes[at .. at + jobBytes], bytes[frame.instructionOffset .. frame
            .programOffset]);
    ubyte[jobBytes + 64] staged = void;
    const result = jobQuery(query, staged[]);
    if (result != 0)
        return result;
    const returned = sol_set_return_data(staged.ptr + jobBytes, 64);
    if (returned != 0)
        return returned;
    copyBytes(staged[0 .. jobBytes], bytes[at .. at + jobBytes]);
    return 0;
}
