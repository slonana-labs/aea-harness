/// Test-only native Request transport. Synthetic permit; not public spending authority.
module probes.oracle_request_entry;

import aea.account_layout;
import aea.loader;
import aea.oracle_request;
import aea.runtime_input;
import aea.slonad;
import aea.bytes;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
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

ulong oracleRequestQuery(ubyte[] bytes, ubyte[] output) @system nothrow @nogc
{
    AccountLayout layout;
    if (captureLayout(bytes, EnvelopeProfile.standard, layout) != DecodeStatus.ok)
        return OracleRequestStatus.shape;
    const wire = bytes[layout.original.instructionOffset .. layout.original.programOffset];
    if (wire.length < 32 || output.length < 96)
        return OracleRequestStatus.shape;
    OracleRequestPermit permit;
    permit.slot = number(wire, 0);
    permit.rentPerByte = number(wire, 8);
    permit.maximumDebit = number(wire, 16);
    permit.minimumBalance = number(wire, 24);
    permit.wire = wire[32 .. $];
    permit.registry = 1;
    permit.response = 2;
    permit.payer.accountIndex = 0;
    permit.payer.count = 2;
    permit.payer.lengths[0] = 3;
    permit.payer.lengths[1] = 1;
    static foreach (i, ch; "orc")
        permit.payer.seeds[0][i] = ch;
    permit.payer.seeds[1][0] = 254;
    Result!OracleRequestReceipt receipt;
    requestOracle(bytes, layout, permit, receipt);
    return receipt.match!((SlonError error) => error.detail, (ref const OracleRequestReceipt value) {
        copyBytes(value.response[], output[0 .. 32]);
        static foreach (i, field; [
            "nonce", "createdSlot", "expirySlot", "fee", "responseRent",
            "registryTopup", "debit", "payerRemaining"
        ])
            put64(output, 32 + i * 8, __traits(getMember, value, field));
        return 0UL;
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    ubyte[96] output;
    const result = oracleRequestQuery(input[0 .. extent], output[]);
    return result == 0 ? sol_set_return_data(output.ptr, output.length) : result;
}
