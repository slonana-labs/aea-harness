/// Capture the immutable placement of accounts before the first CPI.
module aea.account_layout;
import aea.loader;
import aea.bytes;

@safe pure nothrow @nogc:

struct AccountLayout
{
    Frame original;
    ubyte[32][maxAccounts] keys;
    ubyte[32] program;
    EnvelopeProfile profile;
    BoundsProfile bounds;
    size_t extent;
}

private bool fits(const(ubyte)[] bytes, size_t at, size_t n)
{
    return at <= bytes.length && n <= bytes.length - at;
}

private ulong read64(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

/// Call once at entry, before any resizing or external invocation. The captured
/// layout is trusted internal state, never a serialized descriptor from a tool.
private DecodeStatus captureLayoutWith(BoundsProfile bounds)(const(ubyte)[] bytes,
        EnvelopeProfile profile, ref AccountLayout output)
{
    output = AccountLayout.init;
    Frame frame;
    static if (bounds == BoundsProfile.kernel)
        const status = decodeKernelFrame(bytes, profile, frame);
    else static if (bounds == BoundsProfile.worker)
        const status = decodeWorkerFrame(bytes, profile, frame);
    else
        const status = decodeFrame(bytes, profile, frame);
    if (status != DecodeStatus.ok)
        return status;
    output.original = frame;
    output.profile = profile;
    output.bounds = bounds;
    output.extent = bytes.length;
    copyBytes(bytes[frame.programOffset .. frame.programOffset + 32], output.program[]);
    foreach (size_t i; 0 .. frame.count)
        copyBytes(bytes[frame.accounts[i].keyOffset .. frame.accounts[i].keyOffset + 32], output.keys[i][]);
    return DecodeStatus.ok;
}

DecodeStatus captureLayout(const(ubyte)[] bytes, EnvelopeProfile profile, ref AccountLayout output)
{
    return captureLayoutWith!(BoundsProfile.standard)(bytes, profile, output);
}

/// Captures the kernel cap policy together with original offsets. Existing CPI
/// preflight/invoke retain this policy automatically through refreshFrame.
DecodeStatus captureKernelLayout(const(ubyte)[] bytes, EnvelopeProfile profile, ref AccountLayout output)
{
    return captureLayoutWith!(BoundsProfile.kernel)(bytes, profile, output);
}

/// Worker-only structural bounds survive CPI preflight/postflight refresh.
DecodeStatus captureWorkerLayout(const(ubyte)[] bytes, EnvelopeProfile profile, ref AccountLayout output)
{
    return captureLayoutWith!(BoundsProfile.worker)(bytes, profile, output);
}

private DecodeStatus validatePlacement(BoundsProfile bounds)(const(ubyte)[] bytes,
        ref const AccountView old, size_t count, size_t index)
{
    const at = old.recordOffset;
    if (old.dataLength > accountDataLimit!bounds(count, index) || !fits(bytes, at, 88))
        return DecodeStatus.malformed;
    const size_t padding = (8 - old.dataLength % 8) % 8;
    const size_t allocated = old.dataLength + reallocBytes;
    if (old.keyOffset != at + 8 || old.ownerOffset != at + 40)
        return DecodeStatus.malformed;
    if (old.lamportsOffset != at + 72)
        return DecodeStatus.malformed;
    if (old.dataOffset != at + 88 || old.rentOffset != old.dataOffset + allocated + padding)
        return DecodeStatus.malformed;
    if (!fits(bytes, old.rentOffset, 8))
        return DecodeStatus.malformed;
    return DecodeStatus.ok;
}

private DecodeStatus refreshAccount(BoundsProfile bounds)(const(ubyte)[] bytes, ref const AccountLayout layout,
        size_t index, ref AccountView output)
{
    ref const AccountView old = layout.original.accounts[index];
    const placement = validatePlacement!bounds(bytes, old, layout.original.count, index);
    if (placement != DecodeStatus.ok)
        return placement;
    const at = old.recordOffset;
    const size_t padding = (8 - old.dataLength % 8) % 8;
    const size_t allocated = old.dataLength + reallocBytes;
    if (bytes[at] != 255 || bytes[at + 1] != cast(ubyte) old.signer)
        return DecodeStatus.binding;
    if (bytes[at + 2] != cast(ubyte) old.writable || bytes[at + 3] != cast(ubyte) old.executable)
        return DecodeStatus.binding;
    if (!equalBytes(bytes[old.keyOffset .. old.keyOffset + 32], layout.keys[index][]))
        return DecodeStatus.binding;
    foreach (size_t j; 4 .. 8)
        if (bytes[at + j] != 0)
            return DecodeStatus.malformed;
    foreach (size_t j; 0 .. padding)
        if (bytes[old.rentOffset - padding + j] != 0)
            return DecodeStatus.malformed;
    const ulong length = read64(bytes, at + 80);
    if (length > accountDataLimit!bounds(layout.original.count, index) || length > allocated)
        return DecodeStatus.limit;
    if (!old.writable && length != old.dataLength)
        return DecodeStatus.binding;
    output.dataLength = cast(size_t) length;
    return DecodeStatus.ok;
}

private DecodeStatus validateEnvelope(BoundsProfile bounds)(const(ubyte)[] bytes, ref const AccountLayout layout)
{
    ref const Frame original = layout.original;
    if (original.count > maxAccounts || original.instructionLength > maxInstruction)
        return DecodeStatus.limit;
    static if (bounds != BoundsProfile.standard)
        if (bytes.length > inputBytesLimit!bounds)
            return DecodeStatus.limit;
    if (bytes.length != layout.extent || !fits(bytes, 0, 8))
        return DecodeStatus.truncated;
    if (!fits(bytes, original.programOffset, 32) || original.instructionOffset < 8)
        return DecodeStatus.truncated;
    if (!fits(bytes, original.instructionOffset - 8, 8))
        return DecodeStatus.truncated;
    if (read64(bytes, 0) != original.count)
        return DecodeStatus.binding;
    if (read64(bytes, original.instructionOffset - 8) != original.instructionLength)
        return DecodeStatus.binding;
    if (!equalBytes(bytes[original.programOffset .. original.programOffset + 32], layout.program[]))
        return DecodeStatus.binding;
    if (original.programOffset != original.instructionOffset + original.instructionLength
            || original.baseEnd != original.programOffset + 32)
        return DecodeStatus.malformed;
    return DecodeStatus.ok;
}

private DecodeStatus refreshAccounts(BoundsProfile bounds)(const(ubyte)[] bytes,
        ref const AccountLayout layout, ref Frame frame)
{
    ref const Frame original = layout.original;
    size_t at = 8;
    foreach (size_t i; 0 .. original.count)
    {
        ref const AccountView old = original.accounts[i];
        if (!fits(bytes, at, 8))
            return DecodeStatus.truncated;
        if (old.canonicalIndex != i)
        {
            if (old.canonicalIndex >= i || bytes[at] >= i)
                return DecodeStatus.aliasing;
            if (original.accounts[bytes[at]].canonicalIndex != old.canonicalIndex)
                return DecodeStatus.aliasing;
            foreach (size_t j; 1 .. 8)
                if (bytes[at + j] != 0)
                    return DecodeStatus.malformed;
            static if (bounds != BoundsProfile.standard)
                if (frame.accounts[old.canonicalIndex].dataLength > accountDataLimit!bounds(original
                        .count, i))
                    return DecodeStatus.limit;
            frame.accounts[i] = frame.accounts[old.canonicalIndex];
            at += 8;
            continue;
        }
        if (old.recordOffset != at)
            return DecodeStatus.malformed;
        const status = refreshAccount!bounds(bytes, layout, i, frame.accounts[i]);
        if (status != DecodeStatus.ok)
            return status;
        at = old.rentOffset + 8;
    }
    if (at != original.instructionOffset - 8)
        return DecodeStatus.malformed;
    return DecodeStatus.ok;
}

private DecodeStatus validateTrailer(const(ubyte)[] bytes, ref const AccountLayout layout)
{
    ref const Frame original = layout.original;
    size_t at = original.baseEnd;
    if (layout.profile > EnvelopeProfile.slonanaPointers)
        return DecodeStatus.malformed;
    final switch (layout.profile)
    {
    case EnvelopeProfile.standard:
        break;
    case EnvelopeProfile.slonanaPointers:
        const size_t padding = (8 - at % 8) % 8;
        if (!fits(bytes, at, padding + original.count * 8))
            return DecodeStatus.truncated;
        foreach (size_t i; 0 .. padding)
            if (bytes[at + i] != 0)
                return DecodeStatus.malformed;
        at += padding;
        foreach (size_t i; 0 .. original.count)
        {
            if (read64(bytes, at) != inputVmBase + original.accounts[i].recordOffset)
                return DecodeStatus.malformed;
            at += 8;
        }
        break;
    }
    if (at != bytes.length)
        return DecodeStatus.trailing;
    return DecodeStatus.ok;
}

/// Refresh mutable lengths at their ORIGINAL positions. A callee can change data
/// lengths and owners, but cannot move subsequent records or alter caller flags.
/// This validates structure/identity; application postconditions still decide
/// whether changed data, owners or balances are acceptable for this operation.
private DecodeStatus refreshFrameWith(BoundsProfile bounds)(const(ubyte)[] bytes,
        ref const AccountLayout layout, ref Frame output)
{
    output = Frame.init;
    auto status = validateEnvelope!bounds(bytes, layout);
    if (status != DecodeStatus.ok)
        return status;
    Frame frame = layout.original;
    status = refreshAccounts!bounds(bytes, layout, frame);
    if (status != DecodeStatus.ok)
        return status;
    status = validateTrailer(bytes, layout);
    if (status != DecodeStatus.ok)
        return status;
    output = frame;
    return DecodeStatus.ok;
}

DecodeStatus refreshFrame(const(ubyte)[] bytes, ref const AccountLayout layout, ref Frame output)
{
    switch (layout.bounds)
    {
    case BoundsProfile.standard:
        return refreshFrameWith!(BoundsProfile.standard)(bytes, layout, output);
    case BoundsProfile.kernel:
        return refreshFrameWith!(BoundsProfile.kernel)(bytes, layout, output);
    case BoundsProfile.worker:
        return refreshFrameWith!(BoundsProfile.worker)(bytes, layout, output);
    default:
        output = Frame.init;
        return DecodeStatus.malformed;
    }
}
