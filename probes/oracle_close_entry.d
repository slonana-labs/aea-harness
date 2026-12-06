/// Test-only Close adapter with synthetic expected intent and purse seeds.
module probes.oracle_close_entry;

import aea.account_layout;
import aea.bytes;
import aea.loader;
import aea.oracle_close;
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

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

ulong oracleCloseQuery(ubyte[] bytes, ubyte[] output) @system nothrow @nogc
{
    AccountLayout layout;
    if (captureLayout(bytes, EnvelopeProfile.standard, layout) != DecodeStatus.ok)
        return OracleCloseStatus.shape;
    const wire = bytes[layout.original.instructionOffset .. layout.original.programOffset];
    if (wire.length < 56 || output.length != 104)
        return OracleCloseStatus.shape;
    OracleClosePermit permit;
    permit.expected.createdSlot = number(wire, 0);
    permit.expected.observedSlot = number(wire, 8);
    permit.expected.deadline = number(wire, 16);
    copyBytes(wire[24 .. 56], permit.expected.payer[]);
    if (decodeOracle(wire[56 .. $], permit.expected.request) != WireStatus.ok)
        return OracleCloseStatus.shape;
    permit.response = 1;
    permit.payer.accountIndex = 0;
    permit.payer.count = 2;
    permit.payer.lengths[0] = 3;
    permit.payer.lengths[1] = 1;
    static foreach (i, ch; "orc")
        permit.payer.seeds[0][i] = ch;
    permit.payer.seeds[1][0] = 254;
    Result!OracleCloseReceipt result;
    closeOracle(bytes, layout, permit, result);
    return result.match!((SlonError error) => error.detail, (ref const OracleCloseReceipt receipt) {
        if (receipt.evidence.body.length != 0)
            return cast(ulong) OracleCloseStatus.postcondition;
        put!8(output, 0, receipt.refunded);
        put!8(output, 8, receipt.payerBalance);
        output[16] = cast(ubyte) receipt.evidence.disposition;
        output[17] = receipt.evidence.outcome;
        put!2(output, 18, receipt.evidence.httpStatus);
        put!4(output, 20, 0); // No body borrowed after deallocation.
        put!8(output, 24, receipt.evidence.fulfilledSlot);
        put!4(output, 32, receipt.evidence.received);
        put!4(output, 36, receipt.evidence.total);
        copyBytes(receipt.evidence.digest[], output[40 .. 72]);
        copyBytes(receipt.evidence.fulfiller[], output[72 .. 104]);
        return 0UL;
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    ubyte[104] output;
    const result = oracleCloseQuery(input[0 .. extent], output[]);
    return result == 0 ? sol_set_return_data(output.ptr, output.length) : result;
}
