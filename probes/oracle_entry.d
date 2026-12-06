/// Test-only expected-intent adapter. Wire expectations confer no production authority.
module probes.oracle_entry;

import aea.bytes;
import aea.loader;
import aea.oracle_response;
import aea.protocol;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put(ubyte[] bytes, size_t at, ulong value, size_t width) @safe pure nothrow @nogc
{
    foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

ulong oracleQuery(const(ubyte)[] bytes, ubyte[] output) @system nothrow @nogc
{
    Frame frame;
    if (decodeFrame(bytes, EnvelopeProfile.standard, frame) != DecodeStatus.ok)
        return OracleStatus.shape;
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    if (wire.length < 57 || output.length < 88)
        return OracleStatus.shape;
    OracleExpectation expected;
    expected.createdSlot = number(wire, 1);
    expected.observedSlot = number(wire, 9);
    expected.deadline = number(wire, 17);
    copyBytes(wire[25 .. 57], expected.payer[]);
    if (decodeOracle(wire[57 .. $], expected.request) != WireStatus.ok)
        return OracleStatus.request;
    Result!OracleObservation observed;
    observeOracle(bytes, wire[0], expected, observed);
    return observed.match!((SlonError error) => error.detail, (ref const OracleObservation value) {
        output[0 .. 88] = 0;
        output[0] = cast(ubyte) value.disposition;
        output[1] = value.outcome;
        put(output, 2, value.httpStatus, 2);
        put(output, 8, value.fulfilledSlot, 8);
        put(output, 16, value.received, 4);
        put(output, 20, value.total, 4);
        copyBytes(value.digest[], output[24 .. 56]);
        copyBytes(value.fulfiller[], output[56 .. 88]);
        put(output, 4, value.body.length, 4);
        return 0UL;
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    ubyte[88] output;
    const result = oracleQuery(input[0 .. extent], output[]);
    if (result != 0)
        return result;
    return sol_set_return_data(output.ptr, output.length);
}
