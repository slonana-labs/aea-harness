/// Test-only advice/record codec. Synthetic context is not public consumption.
module probes.decision_entry;

import aea.bytes;
import aea.decision;
import aea.decision_codec;
import aea.decision_record;
import aea.loader;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc;

@safe pure nothrow @nogc
private ulong get64(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

@safe pure nothrow @nogc
private ulong encoded(ref const Decision value, ubyte[] output, ref size_t written)
{
    if (output.length < decisionBytes)
        return DecisionStatus.capacity;
    const status = encodeDecision(value, output[0 .. decisionBytes]);
    written = status == DecisionStatus.ok ? decisionBytes : 0;
    return status;
}

@safe pure nothrow @nogc
private ulong recordOutput(ref const RetainedDecision value, ubyte[] output, ref size_t written)
{
    if (output.length < decisionRecordBytes)
        return DecisionStatus.capacity;
    const status = encodeRetainedDecision(value, output[0 .. decisionRecordBytes]);
    written = status == DecisionStatus.ok ? decisionRecordBytes : 0;
    return status;
}

@safe pure nothrow @nogc
private ulong parse(const(ubyte)[] input, ubyte[] output, ref size_t written)
{
    if (input.length < 50)
        return DecisionStatus.shape;
    DecisionBinding binding;
    binding.nonce = get64(input, 2);
    binding.policyEpoch = get64(input, 10);
    copyBytes(input[18 .. 50], binding.candidates[]);
    const format = cast(DecisionFormat) input[1];
    Result!Decision parsed;
    decodeDecision(input[50 .. $], format, binding, parsed);
    if (input[0] == 0)
        return parsed.match!((ref const SlonError e) => e.detail,
                (ref const Decision value) { return encoded(value, output, written); });
    DecisionMeta meta;
    static foreach (i, name; [
        "agent", "journal", "question", "questionId", "response", "bodyHash", "policy", "profile"
    ])
        __traits(getMember, meta, name)[] = i + 1;
    meta.nonce = binding.nonce;
    meta.policyEpoch = binding.policyEpoch;
    meta.retainedSlot = 150;
    meta.fulfilledSlot = 120;
    meta.storageDebit = 80_640;
    meta.format = format;
    Result!RetainedDecision retained;
    retainDecision(meta, parsed, retained);
    return retained.match!((ref const SlonError e) => e.detail,
            (ref const RetainedDecision value) { return recordOutput(value, output, written); });
}

@safe pure nothrow @nogc
private ulong reload(const(ubyte)[] input, ubyte[] output, ref size_t written)
{
    if (input[0] == 3)
    {
        Result!Decision parsed;
        readDecision(input[1 .. $], parsed);
        return parsed.match!((ref const SlonError e) => e.detail,
                (ref const Decision value) { return encoded(value, output, written); });
    }
    Result!RetainedDecision parsed;
    readRetainedDecision(input[1 .. $], parsed);
    return parsed.match!((ref const SlonError e) => e.detail, (ref const RetainedDecision value) {
        if (input[0] == 2)
            return recordOutput(value, output, written);
        Result!Decision advice;
        retainedAdvice(value, advice);
        return advice.match!((ref const SlonError e) => e.detail,
            (ref const Decision candidate) { return encoded(candidate, output, written); });
    });
}

ulong decisionQuery(const(ubyte)[] input, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    written = 0;
    if (input.length == 0)
        return DecisionStatus.shape;
    switch (input[0])
    {
    case 0:
    case 1:
        return parse(input, output, written);
    case 2:
    case 3:
    case 4:
        return reload(input, output, written);
    default:
        return DecisionStatus.shape;
    }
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
    if (frame.count != 0)
        return DecisionStatus.shape;
    ubyte[1024] output = void;
    size_t written;
    const result = decisionQuery(bytes[frame.instructionOffset .. frame.programOffset], output[], written);
    return result == 0 ? sol_set_return_data(output.ptr, written) : result;
}
