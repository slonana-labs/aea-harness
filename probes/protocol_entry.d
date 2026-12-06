/// M0 wire probe. No CPI, signer delegation, lamport mutation or persistent agent.
module protocol_entry;
import aea.bytes;
import aea.loader;
import aea.protocol;
import aea.runtime_input;

extern (C) void sol_set_return_data(const(ubyte)* bytes, ulong length) nothrow @nogc;

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    foreach (size_t i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ulong read64(const(ubyte)[] bytes) @safe pure nothrow @nogc
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[i] << (8 * i);
    return value;
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    auto decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto bytes = input[0 .. extent];
    Frame frame;
    decoded = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto instruction = bytes[frame.instructionOffset .. frame.instructionOffset + frame
            .instructionLength];
    if (instruction.length == 1 && instruction[0] == 0)
    {
        describeAccounts(bytes, frame);
        return 0;
    }
    if (instruction.length < 4)
        return cast(ulong) WireStatus.malformed;
    if (frame.count != 1)
        return cast(ulong) DecodeStatus.binding;
    ref const AccountView scratch = frame.accounts[0];
    if (!scratch.writable || scratch.executable)
        return cast(ulong) DecodeStatus.binding;
    if (!equalBytes(bytes[scratch.ownerOffset .. scratch.ownerOffset + 32],
            bytes[frame.programOffset .. frame.programOffset + 32]))
        return cast(ulong) DecodeStatus.binding;
    const size_t offset = instruction[1] | (cast(size_t) instruction[2] << 8);
    auto body = instruction[3 .. $];
    if (offset >= body.length)
        return cast(ulong) WireStatus.invalid;
    auto output = bytes[scratch.dataOffset .. scratch.dataOffset + scratch.dataLength];
    size_t written;
    const status = roundTrip(instruction, output, written);
    if (status != WireStatus.ok)
        return cast(ulong) status;
    const size_t end = written - offset > 1024 ? offset + 1024 : written;
    sol_set_return_data(output.ptr + offset, end - offset);
    return 0;
}

private void describeAccounts(const(ubyte)[] bytes, ref const Frame frame) @system nothrow @nogc
{
    // Compact descriptor uses full keys/owners, not collision-prone hashes.
    ubyte[1 + maxAccounts * 82] summary;
    summary[0] = cast(ubyte) frame.count;
    size_t at = 1;
    foreach (size_t i; 0 .. frame.count)
    {
        ref const AccountView a = frame.accounts[i];
        summary[at] = a.canonicalIndex;
        summary[at + 1] = cast(ubyte)(a.signer | (a.writable << 1) | (a.executable << 2));
        copyBytes(bytes[a.keyOffset .. a.keyOffset + 32], summary[at + 2 .. at + 34]);
        copyBytes(bytes[a.ownerOffset .. a.ownerOffset + 32], summary[at + 34 .. at + 66]);
        put64(summary[], at + 66, a.dataLength);
        put64(summary[], at + 74, read64(bytes[a.lamportsOffset .. a.lamportsOffset + 8]));
        at += 82;
    }
    sol_set_return_data(summary.ptr, at);
}

private WireStatus roundTrip(const(ubyte)[] instruction, ubyte[] output, ref size_t written)
@safe pure nothrow @nogc
{
    const payload = instruction[3 .. $];
    WireStatus status;
    switch (instruction[0])
    {
    case 1:
        TimerRequest request;
        status = decodeTimer(payload, request);
        if (status == WireStatus.ok)
            status = encodeTimer(request, output, written);
        break;
    case 2:
        if (payload.length != 9 || payload[0] != 1)
            return WireStatus.malformed;
        status = encodeCancel(read64(payload[1 .. 9]), output, written);
        break;
    case 3:
        OracleRequest request;
        status = decodeOracle(payload, request);
        if (status == WireStatus.ok)
            status = encodeOracle(request, output, written);
        break;
    case 4:
        if (payload.length != 1 || payload[0] != 4)
            return WireStatus.malformed;
        status = encodeClose(output, written);
        break;
    default:
        return WireStatus.malformed;
    }
    return status;
}
