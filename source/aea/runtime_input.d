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

private bool boundedSpan(BoundsProfile bounds)(const(ubyte)* input, size_t at,
        size_t length) @system pure nothrow @nogc
{
    const address = cast(size_t) input;
    return at <= inputBytesLimit!bounds && length <= inputBytesLimit!bounds - at
        && address <= size_t.max - at && length <= size_t.max - address - at;
}

private DecodeStatus runtimeExtentWith(BoundsProfile bounds)(const(ubyte)* input,
        ref size_t extent) @system pure nothrow @nogc
{
    extent = 0;
    if (input is null)
        return DecodeStatus.truncated;
    static if (bounds != BoundsProfile.standard)
        if (!boundedSpan!bounds(input, 0, 8))
            return DecodeStatus.limit;
    const ulong count = raw64(input);
    if (count > maxAccounts)
        return DecodeStatus.limit;
    size_t at = 8;
    static if (bounds != BoundsProfile.standard)
        size_t[maxAccounts] lengths;
    foreach (size_t i; 0 .. cast(size_t) count)
    {
        static if (bounds != BoundsProfile.standard)
            if (!boundedSpan!bounds(input, at, 8))
                return DecodeStatus.limit;
        const ubyte marker = input[at];
        if (marker != 255)
        {
            if (marker >= i)
                return DecodeStatus.malformed;
            static if (bounds != BoundsProfile.standard)
            {
                if (lengths[marker] > accountDataLimit!bounds(cast(size_t) count, i))
                    return DecodeStatus.limit;
                lengths[i] = lengths[marker];
            }
            at += 8;
        }
        else
        {
            static if (bounds != BoundsProfile.standard)
                if (!boundedSpan!bounds(input, at, 88))
                    return DecodeStatus.limit;
            const ulong length = raw64(input + at + 80);
            if (length > accountDataLimit!bounds(cast(size_t) count, i))
                return DecodeStatus.limit;
            const span = 96 + cast(size_t) length + reallocBytes + (8 - cast(size_t) length % 8) % 8;
            static if (bounds != BoundsProfile.standard)
            {
                if (!boundedSpan!bounds(input, at, span))
                    return DecodeStatus.limit;
                lengths[i] = cast(size_t) length;
            }
            at += span;
        }
    }
    static if (bounds != BoundsProfile.standard)
        if (!boundedSpan!bounds(input, at, 8))
            return DecodeStatus.limit;
    const ulong length = raw64(input + at);
    if (length > maxInstruction)
        return DecodeStatus.limit;
    static if (bounds != BoundsProfile.standard)
        if (!boundedSpan!bounds(input, at, 8 + cast(size_t) length + 32))
            return DecodeStatus.limit;
    extent = at + 8 + cast(size_t) length + 32;
    return DecodeStatus.ok;
}

/// The real loader guarantees the full account envelope is mapped. There is no
/// length argument in the SBF entrypoint ABI. This bounded metadata walk obtains
/// the standard prefix extent; arbitrary pointers/truncated host blobs must use
/// decodeFrame with an explicit slice instead. The optional pointer tail is ignored.
DecodeStatus runtimeExtent(const(ubyte)* input, ref size_t extent) @system pure nothrow @nogc
{
    return runtimeExtentWith!(BoundsProfile.standard)(input, extent);
}

/// Kernel-only metadata walk. Every raw read/advance is checked against the
/// total span and address-space limits before pointer arithmetic. As with the
/// standard entry ABI, the runtime must guarantee the envelope is fully mapped.
DecodeStatus kernelRuntimeExtent(const(ubyte)* input, ref size_t extent) @system pure nothrow @nogc
{
    return runtimeExtentWith!(BoundsProfile.kernel)(input, extent);
}

/// Harness worker envelope scan. The entrypoint must select the worker adapter
/// before accepting the enlarged role; all other operations use standard bounds.
DecodeStatus workerRuntimeExtent(const(ubyte)* input, ref size_t extent) @system pure nothrow @nogc
{
    return runtimeExtentWith!(BoundsProfile.worker)(input, extent);
}
