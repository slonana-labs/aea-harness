/// Canonical fixed-size obligation records. Decode checks structure and the full
/// deterministic result, not account ownership, PDA derivation or SHA commitments.
module aea.job_record;

import aea.aggregate : aggregate, Status, maxOutputBytes;
import aea.bytes;
import aea.job_state;
import aea.slonad;

@safe pure nothrow @nogc:

struct JobPayload
{
    const(ubyte)[] input;
    const(ubyte)[] result;
}

/// Borrowed bytes must remain immutable until the plan is consumed. The runtime
/// interpreter must separately authenticate every observed account and digest.
struct JobState
{
    JobMeta meta;
    JobPayload payload;
}

private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private JobStatus metadataStatus(ref const JobState state)
{
    return validateJob(state.meta);
}

private bool payloadLengthsMatch(ref const JobState state)
{
    return state.payload.input.length == state.meta.inputLength
        && state.payload.result.length == state.meta.outputLength;
}

private void aggregateAccepted(ref const JobState state, ref Result!bool output)
{
    ubyte[maxOutputBytes] expected;
    size_t written;
    switch (aggregate(state.payload.input, expected[], written))
    {
    case Status.ok:
        const accepted = true;
        const matches = state.meta.outputLength == 0
            || equalBytes(state.payload.result, expected[0 .. written]);
        return matches ? ok(accepted, output) : fail(ErrKind.badState, JobStatus.result, output);
    default:
        return fail(ErrKind.badState, JobStatus.result, output);
    }
}

JobStatus validatePayload(ref const JobMeta meta, ref const JobPayload payload)
{
    const state = JobState(meta, payload);
    Result!bool result;
    pipeline!(validated!metadataStatus,
            require!(payloadLengthsMatch, JobStatus.shape), aggregateAccepted)(state, result);
    return result.match!((ref const SlonError error) => cast(JobStatus) error.detail,
            (ref const bool _) => JobStatus.ok);
}

private bool magicValid(const(ubyte)[] bytes)
{
    uint difference;
    static foreach (i, ch; "AEAOBL01")
        difference |= bytes[i] ^ ch;
    return difference == 0;
}

private bool schemaValid(const(ubyte)[] bytes)
{
    return bytes[8] == 1 && number!2(bytes, 12) == jobInputOffset;
}

private bool serviceValid(const(ubyte)[] bytes)
{
    return number!4(bytes, 16) == jobBytes - 64 && bytes[453] == 1;
}

private bool paddingZero(size_t first, size_t last)(const(ubyte)[] bytes)
{
    return zeroBytes(bytes[first .. last]);
}

private bool headerValid(const(ubyte)[] bytes)
{
    return allOf!(magicValid, schemaValid, serviceValid,
            paddingZero!(10, 12), paddingZero!(14, 16), paddingZero!(60, 64),
            paddingZero!(454, 480), paddingZero!(1160, 1280))(bytes);
}

private void readMeta(const(ubyte)[] bytes, ref JobMeta meta)
{
    meta.phase = cast(JobPhase) bytes[9];
    meta.revision = number!8(bytes, 20);
    copyBytes(bytes[28 .. 60], meta.job[]);
    static foreach (i, name; [
        "customer", "worker", "beneficiary", "refund", "program",
        "termsHash", "inputHash", "outputHash", "payer"
    ])
        copyBytes(bytes[64 + i * 32 .. 96 + i * 32], __traits(getMember, meta, name)[]);
    static foreach (i, name; [
        "nonce", "price", "createdSlot", "acceptBy", "deliverBy", "acceptedSlot",
        "completedSlot", "settledSlot", "storageFloor", "openingBalance", "fundingDebit",
        "settledAmount"
    ])
        __traits(getMember, meta, name) = number!8(bytes, 352 + i * 8);
    meta.inputLength = cast(ushort) number!2(bytes, 448);
    meta.outputLength = cast(ushort) number!2(bytes, 450);
    meta.reason = cast(RefundReason) bytes[452];
}

void decodeJob(const(ubyte)[] bytes, ref Result!JobState output)
{
    if (bytes.length != jobBytes)
    {
        fail(ErrKind.badState, JobStatus.shape, output);
        return;
    }
    if (!headerValid(bytes))
    {
        fail(ErrKind.badState, JobStatus.shape, output);
        return;
    }
    JobState state;
    readMeta(bytes, state.meta);
    const status = validateJob(state.meta);
    if (status != JobStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    const inputEnd = jobInputOffset + state.meta.inputLength;
    const outputEnd = jobOutputOffset + state.meta.outputLength;
    if (!zeroBytes(bytes[inputEnd .. jobOutputOffset]) || !zeroBytes(bytes[outputEnd .. 1160]))
    {
        fail(ErrKind.badState, JobStatus.shape, output);
        return;
    }
    state.payload = JobPayload(bytes[jobInputOffset .. inputEnd], bytes[jobOutputOffset .. outputEnd]);
    const content = validatePayload(state.meta, state.payload);
    if (content != JobStatus.ok)
    {
        fail(ErrKind.badState, content, output);
        return;
    }
    ok(state, output);
}

private bool overlaps(const(ubyte)[] first, const(ubyte)[] second) @trusted
{
    if (first.length == 0 || second.length == 0)
        return false;
    const a = cast(size_t) first.ptr;
    const b = cast(size_t) second.ptr;
    return a <= b ? b - a < first.length : a - b < second.length;
}

pragma(inline, false)
private void zeroChunk(ubyte[] output)
{
    ubyte[256] zeros;
    copyBytes(zeros[], output);
}

/// All validation precedes writes. A distinct staging buffer is mandatory;
/// neither borrowed payload may overlap it. Padding is always canonical zero.
JobStatus encodeJob(ref const JobMeta meta, ref const JobPayload payload, ubyte[] output)
{
    if (output.length != jobBytes)
        return JobStatus.shape;
    const status = validatePayload(meta, payload);
    if (status != JobStatus.ok)
        return status;
    if (overlaps(payload.input, output) || overlaps(payload.result, output))
        return JobStatus.shape;
    static foreach (i; 0 .. jobBytes / 256)
        zeroChunk(output[i * 256 .. (i + 1) * 256]);
    static foreach (i, ch; "AEAOBL01")
        output[i] = ch;
    output[8] = 1;
    output[9] = meta.phase;
    put!2(output, 12, jobInputOffset);
    put!4(output, 16, jobBytes - 64);
    put!8(output, 20, meta.revision);
    copyBytes(meta.job[], output[28 .. 60]);
    static foreach (i, name; [
        "customer", "worker", "beneficiary", "refund", "program",
        "termsHash", "inputHash", "outputHash", "payer"
    ])
        copyBytes(__traits(getMember, meta, name)[], output[64 + i * 32 .. 96 + i * 32]);
    static foreach (i, name; [
        "nonce", "price", "createdSlot", "acceptBy", "deliverBy", "acceptedSlot",
        "completedSlot", "settledSlot", "storageFloor", "openingBalance", "fundingDebit",
        "settledAmount"
    ])
        put!8(output, 352 + i * 8, __traits(getMember, meta, name));
    put!2(output, 448, meta.inputLength);
    put!2(output, 450, meta.outputLength);
    output[452] = meta.reason;
    output[453] = 1;
    copyBytes(payload.input, output[jobInputOffset .. jobInputOffset + meta.inputLength]);
    copyBytes(payload.result, output[jobOutputOffset .. jobOutputOffset + meta.outputLength]);
    return JobStatus.ok;
}
