/// The only raw loader-memory boundary; it does not authenticate any account.
module aea.runtime_input;
import aea.loader;

private ulong raw64(const(ubyte)* p) @system pure nothrow @nogc
{
    ulong v;
    foreach (size_t i; 0 .. 8)
        v |= cast(ulong) p[i] << (8 * i);
    return v;
}

/// The real loader guarantees the full account envelope is mapped. There is no
/// length argument in the SBF entrypoint ABI. This bounded metadata walk obtains
/// the standard prefix extent; arbitrary pointers/truncated host blobs must use
/// decodeFrame with an explicit slice instead. The optional pointer tail is ignored.
DecodeStatus runtimeExtent(const(ubyte)* input, ref size_t extent) @system pure nothrow @nogc
{
    extent = 0;
    if (input is null)
        return DecodeStatus.truncated;
    const ulong count = raw64(input);
    if (count > maxAccounts)
        return DecodeStatus.limit;
    size_t at = 8;
    foreach (size_t i; 0 .. cast(size_t) count)
    {
        const ubyte marker = input[at];
        if (marker != 255)
        {
            if (marker >= i)
                return DecodeStatus.malformed;
            at += 8;
        }
        else
        {
            const ulong length = raw64(input + at + 80);
            if (length > maxAccountData)
                return DecodeStatus.limit;
            at += 96 + cast(size_t) length + reallocBytes + (8 - cast(size_t) length % 8) % 8;
        }
    }
    const ulong length = raw64(input + at);
    if (length > maxInstruction)
        return DecodeStatus.limit;
    extent = at + 8 + cast(size_t) length + 32;
    return DecodeStatus.ok;
}
