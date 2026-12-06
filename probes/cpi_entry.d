/// Test-only invocation of a fixed synthetic callee and synthetic purse.
module cpi_entry;
import aea.loader;
import aea.account_layout;
import aea.runtime_input;
import aea.cpi;

extern (C) void sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    auto decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto bytes = input[0 .. extent];
    AccountLayout layout;
    decoded = captureLayout(bytes, EnvelopeProfile.standard, layout);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    CpiRequest request;
    request.targetIndex = 1;
    request.targetKey[] = 2;
    request.targetOwner[] = 9;
    request.count = 1;
    request.accounts[0].index = 0;
    request.accounts[0].key[] = 1;
    request.accounts[0].writable = true;
    request.accounts[0].signer = true;
    request.data = bytes[layout.original.instructionOffset .. layout.original.programOffset];
    request.signerCount = 1;
    request.signers[0].accountIndex = 0;
    request.signers[0].count = 2;
    request.signers[0].lengths[0] = 3;
    request.signers[0].lengths[1] = 1;
    request.signers[0].seeds[0][0] = 11;
    request.signers[0].seeds[0][1] = 12;
    request.signers[0].seeds[0][2] = 13;
    request.signers[0].seeds[1][0] = 254;
    CpiResult result;
    const status = invoke(bytes, layout, request, result);
    if (status != CpiStatus.ok)
        return cast(ulong) status;
    ubyte[16] output;
    foreach (size_t i; 0 .. 8)
    {
        output[i] = cast(ubyte)(result.frame.accounts[0].dataLength >> (8 * i));
        output[8 + i] = cast(ubyte)(result.frame.accounts[3].dataLength >> (8 * i));
    }
    sol_set_return_data(output.ptr, output.length);
    return 0;
}
