/// Bounded parsing of the SBF loader's serialized account envelope.
module aea.loader;
import aea.bytes;

@safe pure nothrow @nogc:

enum size_t maxAccounts = 9; // eight timer accounts plus runtime context
enum size_t maxAccountData = 1024 * 1024;
enum size_t maxInstruction = 8192;
enum size_t reallocBytes = 10_240;
enum ulong inputVmBase = 0x400000000UL;

/// Bounds policy is independent of the loader envelope encoding. The kernel's
/// six-role offer places immutable ProgramData at role four; identity and loader
/// linkage must still be authenticated by the offer interpreter.
enum BoundsProfile : ubyte
{
    standard,
    kernel,
    worker,
}

enum size_t maxKernelProgramData = 4 * 1024 * 1024;
private enum size_t kernelDataBound = maxAccounts * maxAccountData > 5 * maxAccountData + maxKernelProgramData
    ? maxAccounts * maxAccountData : 5 * maxAccountData + maxKernelProgramData;
private enum size_t maximumRecordOverhead = 96 + reallocBytes + 7;
private enum size_t maximumTrailer = maxInstruction + 48 + 7 + maxAccounts * 8;
enum size_t maxKernelInputBytes = kernelDataBound + maxAccounts * maximumRecordOverhead + maximumTrailer;
enum size_t maxWorkerInputBytes = 8 * maxAccountData + maxKernelProgramData
    + maxAccounts * maximumRecordOverhead + maximumTrailer;
enum size_t inputBytesLimit(BoundsProfile bounds) = bounds == BoundsProfile.worker
    ? maxWorkerInputBytes : maxKernelInputBytes;

size_t accountDataLimit(BoundsProfile bounds)(size_t count, size_t index)
{
    static if (bounds == BoundsProfile.kernel)
        return count == 6 && index == 4 ? maxKernelProgramData : maxAccountData;
    else static if (bounds == BoundsProfile.worker)
        return (count == 7 || count == 9) && index == 4 ? maxKernelProgramData : maxAccountData;
    else
        return maxAccountData;
}

enum DecodeStatus : ulong
{
    ok = 0,
    truncated = 200,
    limit = 201,
    malformed = 202,
    trailing = 203,
    binding = 204,
    aliasing = 205,
}

enum EnvelopeProfile : ubyte
{
    standard = 0,
    slonanaPointers = 1
}

struct AccountView
{
    size_t recordOffset;
    size_t keyOffset;
    size_t ownerOffset;
    size_t lamportsOffset;
    size_t dataOffset;
    size_t dataLength;
    size_t rentOffset;
    ubyte canonicalIndex;
    bool signer;
    bool writable;
    bool executable;
}

struct Frame
{
    AccountView[maxAccounts] accounts;
    size_t count;
    size_t instructionOffset;
    size_t instructionLength;
    size_t programOffset;
    size_t baseEnd;
}

struct Binding
{
    ubyte index;
    ubyte[32] key;
    ubyte[32] owner;
    bool signer;
    bool writable;
    bool executable;
}

private bool available(const(ubyte)[] b, size_t at, size_t n)
{
    return at <= b.length && n <= b.length - at;
}

private ulong read64(const(ubyte)[] b, size_t at)
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) b[at + i] << (8 * i);
    return value;
}

private bool zero(const(ubyte)[] b, size_t at, size_t n)
{
    foreach (size_t i; 0 .. n)
        if (b[at + i] != 0)
            return false;
    return true;
}

/// Decode one record into a local frame. Earlier records alone may be aliases.
private DecodeStatus decodeAccount(BoundsProfile bounds)(const(ubyte)[] bytes,
        size_t i, ref size_t at, ref Frame frame)
{
    if (!available(bytes, at, 8))
        return DecodeStatus.truncated;
    const ubyte marker = bytes[at];
    if (marker != 255)
    {
        if (marker >= i || !zero(bytes, at + 1, 7))
            return DecodeStatus.malformed;
        static if (bounds != BoundsProfile.standard)
            if (frame.accounts[marker].dataLength > accountDataLimit!bounds(frame.count, i))
                return DecodeStatus.limit;
        frame.accounts[i] = frame.accounts[marker];
        at += 8;
        return DecodeStatus.ok;
    }
    if (!available(bytes, at, 88))
        return DecodeStatus.truncated;
    foreach (size_t flag; 1 .. 4)
        if (bytes[at + flag] > 1)
            return DecodeStatus.malformed;
    if (!zero(bytes, at + 4, 4))
        return DecodeStatus.malformed;
    const ulong length = read64(bytes, at + 80);
    if (length > accountDataLimit!bounds(frame.count, i))
        return DecodeStatus.limit;
    const size_t padding = (8 - cast(size_t) length % 8) % 8;
    const size_t recordSize = 96 + cast(size_t) length + reallocBytes + padding;
    if (!available(bytes, at, recordSize))
        return DecodeStatus.truncated;
    ref AccountView account = frame.accounts[i];
    account.recordOffset = at;
    account.keyOffset = at + 8;
    account.ownerOffset = at + 40;
    account.lamportsOffset = at + 72;
    account.dataOffset = at + 88;
    account.dataLength = cast(size_t) length;
    account.rentOffset = at + recordSize - 8;
    account.canonicalIndex = cast(ubyte) i;
    account.signer = bytes[at + 1] == 1;
    account.writable = bytes[at + 2] == 1;
    account.executable = bytes[at + 3] == 1;
    if (!zero(bytes, account.rentOffset - padding, padding))
        return DecodeStatus.malformed;
    // A repeated key must use a duplicate marker, never a second authority view.
    foreach (size_t j; 0 .. i)
    {
        const size_t other = frame.accounts[j].keyOffset;
        if (equalBytes(bytes[other .. other + 32], bytes[account.keyOffset .. account.keyOffset + 32]))
            return DecodeStatus.malformed;
    }
    at += recordSize;
    return DecodeStatus.ok;
}

private DecodeStatus decodeTrailer(const(ubyte)[] bytes, EnvelopeProfile profile, ref Frame frame,
        size_t at)
{
    if (!available(bytes, at, 8))
        return DecodeStatus.truncated;
    const ulong instructionLength = read64(bytes, at);
    if (instructionLength > maxInstruction)
        return DecodeStatus.limit;
    at += 8;
    if (!available(bytes, at, cast(size_t) instructionLength + 32))
        return DecodeStatus.truncated;
    frame.instructionOffset = at;
    frame.instructionLength = cast(size_t) instructionLength;
    frame.programOffset = at + frame.instructionLength;
    frame.baseEnd = frame.programOffset + 32;
    at = frame.baseEnd;
    if (profile == EnvelopeProfile.slonanaPointers)
    {
        const size_t padding = (8 - at % 8) % 8;
        if (!available(bytes, at, padding + frame.count * 8))
            return DecodeStatus.truncated;
        if (!zero(bytes, at, padding))
            return DecodeStatus.malformed;
        at += padding;
        foreach (size_t i; 0 .. frame.count)
        {
            if (read64(bytes, at) != inputVmBase + frame.accounts[i].recordOffset)
                return DecodeStatus.malformed;
            at += 8;
        }
    }
    if (at != bytes.length)
        return DecodeStatus.trailing;
    return DecodeStatus.ok;
}

/// Output is cleared on failure. Views contain offsets, never host pointers.
/// The serialized input must remain unchanged while a validated view is used.
private DecodeStatus decodeFrameWith(BoundsProfile bounds)(const(ubyte)[] bytes,
        EnvelopeProfile profile, ref Frame output)
{
    output = Frame.init;
    if (profile != EnvelopeProfile.standard && profile != EnvelopeProfile.slonanaPointers)
        return DecodeStatus.malformed;
    static if (bounds != BoundsProfile.standard)
        if (bytes.length > inputBytesLimit!bounds)
            return DecodeStatus.limit;
    if (!available(bytes, 0, 8))
        return DecodeStatus.truncated;
    const ulong count = read64(bytes, 0);
    if (count > maxAccounts)
        return DecodeStatus.limit;
    Frame frame;
    frame.count = cast(size_t) count;
    size_t at = 8;
    foreach (size_t i; 0 .. frame.count)
    {
        const status = decodeAccount!bounds(bytes, i, at, frame);
        if (status != DecodeStatus.ok)
            return status;
    }
    const status = decodeTrailer(bytes, profile, frame, at);
    if (status != DecodeStatus.ok)
        return status;
    output = frame;
    return DecodeStatus.ok;
}

/// Default bounds remain one MiB per account for every envelope profile.
DecodeStatus decodeFrame(const(ubyte)[] bytes, EnvelopeProfile profile, ref Frame output)
{
    return decodeFrameWith!(BoundsProfile.standard)(bytes, profile, output);
}

/// Structural allowance only: role four may contain up to four MiB only in an
/// exact six-role frame. Other roles, including aliases, keep the default cap.
DecodeStatus decodeKernelFrame(const(ubyte)[] bytes, EnvelopeProfile profile, ref Frame output)
{
    return decodeFrameWith!(BoundsProfile.kernel)(bytes, profile, output);
}

/// Worker prepare/execute only: role four may hold four MiB in an exact nine-
/// or seven-role frame. The caller still authenticates the pinned kernel and
/// linked immutable ProgramData. This structural allowance grants no authority.
DecodeStatus decodeWorkerFrame(const(ubyte)[] bytes, EnvelopeProfile profile, ref Frame output)
{
    return decodeFrameWith!(BoundsProfile.worker)(bytes, profile, output);
}

/// A binding comes from trusted caller policy, never from a tool descriptor.
/// Required flags are minima; executable is exact. A CPI refresh must preserve
/// original allocation offsets rather than walking changed data-length fields.
DecodeStatus checkBinding(const(ubyte)[] bytes, ref const Frame frame, ref const Binding binding)
{
    if (frame.count > maxAccounts || binding.index >= frame.count)
        return DecodeStatus.binding;
    ref const AccountView account = frame.accounts[binding.index];
    if (!available(bytes, account.keyOffset, 32) || !available(bytes, account.ownerOffset, 32))
        return DecodeStatus.binding;
    if (!equalBytes(bytes[account.keyOffset .. account.keyOffset + 32], binding.key[]))
        return DecodeStatus.binding;
    if (!equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], binding.owner[]))
        return DecodeStatus.binding;
    if (binding.signer && !account.signer)
        return DecodeStatus.binding;
    if (binding.writable && !account.writable)
        return DecodeStatus.binding;
    if (account.executable != binding.executable)
        return DecodeStatus.binding;
    return DecodeStatus.ok;
}

DecodeStatus distinctAccounts(ref const Frame frame, const(ubyte)[] roles)
{
    if (frame.count > maxAccounts || roles.length > maxAccounts)
        return DecodeStatus.limit;
    foreach (size_t i; 0 .. roles.length)
    {
        if (roles[i] >= frame.count)
            return DecodeStatus.binding;
        foreach (size_t j; 0 .. i)
            if (frame.accounts[roles[i]].canonicalIndex == frame.accounts[roles[j]].canonicalIndex)
                return DecodeStatus.aliasing;
    }
    return DecodeStatus.ok;
}
