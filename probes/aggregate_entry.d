/// M0 zero-account SBF probe. Not the harness or obligation kernel ABI.
module aggregate_entry;
import aea.aggregate;

extern (C) void sol_set_return_data(const(ubyte)* bytes, ulong length) nothrow @nogc;

enum ulong badLoaderInput = 100;
enum ulong accountsUnsupported = 101;

private ulong readLoader64(const(ubyte)* bytes) @system nothrow @nogc
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[i] << (8 * i);
    return value;
}

/// The loader owns the pointer and guarantees serialized input memory. The
/// zero-account profile only needs num_accounts, instruction length and bytes.
/// Nonzero accounts fail before decoding their variable-length records.
extern (C) ulong entrypoint(const(ubyte)* input) @system nothrow @nogc
{
    if (input is null)
        return badLoaderInput;
    if (readLoader64(input) != 0)
        return accountsUnsupported;
    const ulong length = readLoader64(input + 8);
    if (length > maxInputBytes)
        return cast(ulong) Status.badLength;
    ubyte[maxOutputBytes] output;
    size_t written;
    const Status status = aggregate(input[16 .. 16 + cast(size_t) length], output[], written);
    if (status != Status.ok)
        return cast(ulong) status;
    sol_set_return_data(output.ptr, written);
    return 0;
}
