/// Test-only bounded JSON query probe. No descriptor admission or CPI authority.
module probes.json_entry;

import aea.json;
import aea.loader;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

private void put(ulong value, ubyte[] output) @safe pure nothrow @nogc
{
    foreach (i; 0 .. output.length)
        output[i] = cast(ubyte)(value >> (8 * i));
}

private ulong summary(ref const JsonView view, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    if (output.length < 5)
        return JsonStatus.shortOutput;
    JsonNode node;
    if (!view.node(0, node))
        return JsonStatus.type;
    output[0] = node.kind;
    put(view.count, output[1 .. 3]);
    put(node.end - node.start, output[3 .. 5]);
    written = 5;
    return 0;
}

private ulong numberQuery(bool signed)(ref const JsonView view, size_t index,
        ubyte[] output, ref size_t written) @safe pure nothrow @nogc
{
    if (output.length < 8)
        return JsonStatus.shortOutput;
    ulong number;
    long signedValue;
    const status = signed ? signedNumber(view, index, signedValue) : unsignedNumber(view, index, number);
    if (status != JsonStatus.ok)
        return status;
    put(signed ? cast(ulong) signedValue : number, output[0 .. 8]);
    written = 8;
    return 0;
}

private ulong booleanQuery(ref const JsonView view, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    if (output.length < 1)
        return JsonStatus.shortOutput;
    bool flag;
    const status = booleanValue(view, 0, flag);
    if (status != JsonStatus.ok)
        return status;
    output[0] = flag ? 1 : 0;
    written = 1;
    return 0;
}

private ulong tape(ref const JsonView view, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    if (output.length < view.count * 8)
        return JsonStatus.shortOutput;
    foreach (i; 0 .. view.count)
    {
        JsonNode node;
        if (!view.node(i, node))
            return JsonStatus.type;
        const at = i * 8;
        output[at] = node.kind;
        output[at + 1] = node.parent;
        put(node.next, output[at + 2 .. at + 4]);
        put(node.start, output[at + 4 .. at + 6]);
        put(node.end, output[at + 6 .. at + 8]);
    }
    written = view.count * 8;
    return 0;
}

/// Test query modes: summary, u64, i64, string, fee member, boolean, name member,
/// full token tape. All production parsing/accessors remain pure.
ulong query(ref const JsonView view, ubyte mode, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    written = 0;
    size_t index;
    if (mode == 4 || mode == 6)
    {
        const status = mode == 4 ? member!"fee"(view, 0, index) : member!"name"(view, 0, index);
        if (status != JsonStatus.ok)
            return status;
        mode = mode == 4 ? 1 : 3;
    }
    switch (mode)
    {
    case 0:
        return summary(view, output, written);
    case 1:
        return numberQuery!false(view, index, output, written);
    case 2:
        return numberQuery!true(view, index, output, written);
    case 3:
        return stringValue(view, index, output, written);
    case 5:
        return booleanQuery(view, output, written);
    case 7:
        return tape(view, output, written);
    default:
        return JsonStatus.type;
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
    if (frame.count != 0 || frame.instructionLength == 0)
        return JsonStatus.shape;
    Result!JsonView result;
    parseJson(bytes[frame.instructionOffset + 1 .. frame.programOffset], result);
    return result.match!((SlonError error) => error.detail, (ref const JsonView view) {
        ubyte[1024] output = void;
        size_t written;
        const queried = query(view, bytes[frame.instructionOffset], output[], written);
        if (queried != 0)
            return queried;
        return sol_set_return_data(output.ptr, written);
    });
}
