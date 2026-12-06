/// Account-bound incompatibility observations. Never converts invocation or hash failure into evidence.
module aea.executable_rejection;

import aea.bytes;
import aea.executable;
import aea.hashing;
import aea.loader;
import aea.slonad;
import aea.state : allZero;

enum RejectionReason : ulong
{
    none,
    notExecutable = 900,
    selfProgram,
    unsupportedLoader,
    programState,
    programDataState,
    code,
}

struct RejectionRoles
{
    ubyte[32] program;
    ubyte target, data = 255;
}

struct RejectedExecutable
{
    CodeIdentity code;
    RejectionReason reason;
}

private struct Observation
{
    RejectedExecutable rejected;
    const(ubyte)[] target, data;
    bool executable, dataExecutable;
}

@safe pure nothrow @nogc
private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (i * 8);
    return value;
}

@safe pure nothrow @nogc
private void put64(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (i * 8));
}

@safe pure nothrow @nogc
private bool readonly(ref const Frame frame, ubyte index)
{
    if (index >= frame.count)
        return false;
    ref const AccountView account = frame.accounts[index];
    return account.canonicalIndex == index && !account.signer && !account.writable;
}

@safe pure nothrow @nogc
private bool linkedData(ref const Observation view)
{
    if (!view.executable || loaderKind(view.rejected.code.loader[]) != LoaderKind.upgradeable)
        return false;
    if (view.target.length != 36 || number!4(view.target, 0) != 2)
        return false;
    const key = view.target[4 .. 36];
    return !allZero(key) && !equalBytes(key, view.rejected.code.program[]);
}

/// Frame is the enclosing interpreter's authenticated capture or refreshed layout.
@safe pure nothrow @nogc
private ulong bind(const(ubyte)[] bytes, ref const Frame frame,
        ref const RejectionRoles roles, ref Observation output)
{
    if (!readonly(frame, roles.target))
        return ExecutableStatus.binding;
    ref const AccountView target = frame.accounts[roles.target];
    ref CodeIdentity code = output.rejected.code;
    copyBytes(bytes[target.keyOffset .. target.keyOffset + 32], code.program[]);
    copyBytes(bytes[target.ownerOffset .. target.ownerOffset + 32], code.loader[]);
    if (allZero(code.program[]) || target.dataLength > 1_048_576)
        return ExecutableStatus.binding;
    code.programBytes = cast(uint) target.dataLength;
    output.target = bytes[target.dataOffset .. target.dataOffset + target.dataLength];
    output.executable = target.executable;
    if (roles.data == 255 && equalBytes(code.program[], roles.program[]))
        return 0;
    if (!linkedData(output))
        return roles.data == 255 ? 0 : ExecutableStatus.binding;
    if (!readonly(frame, roles.data) || roles.data == roles.target)
        return ExecutableStatus.binding;
    ref const AccountView data = frame.accounts[roles.data];
    const key = bytes[data.keyOffset .. data.keyOffset + 32];
    if (allZero(key) || !equalBytes(key, output.target[4 .. 36]))
        return ExecutableStatus.binding;
    if (data.dataLength > 1_048_576)
        return ExecutableStatus.binding;
    copyBytes(key, code.programData[]);
    code.dataBytes = cast(uint) data.dataLength;
    output.data = bytes[data.dataOffset .. data.dataOffset + data.dataLength];
    output.dataExecutable = data.executable;
    return 0;
}

@safe pure nothrow @nogc
private RejectionReason classify(const(ubyte)[] bytes, ref const Frame frame,
        ref const RejectionRoles roles, ref const Observation view)
{
    if (!view.executable)
        return RejectionReason.notExecutable;
    if (equalBytes(view.rejected.code.program[], roles.program[]))
        return RejectionReason.selfProgram;
    final switch (loaderKind(view.rejected.code.loader[]))
    {
    case LoaderKind.invalid:
        return RejectionReason.unsupportedLoader;
    case LoaderKind.legacy1:
    case LoaderKind.legacy2:
        return elfPrefix(view.target) ? RejectionReason.none : RejectionReason.code;
    case LoaderKind.upgradeable:
        if (!linkedData(view))
            return RejectionReason.programState;
        ref const AccountView data = frame.accounts[roles.data];
        const owner = bytes[data.ownerOffset .. data.ownerOffset + 32];
        if (view.dataExecutable || loaderKind(owner) != LoaderKind.upgradeable)
            return RejectionReason.programDataState;
        if (view.data.length < 109)
            return RejectionReason.programDataState;
        if (number!4(view.data, 0) != 3 || view.data[12] > 1)
            return RejectionReason.programDataState;
        return elfPrefix(view.data[45 .. $]) ? RejectionReason.none : RejectionReason.code;
    }
}

/// Unlike CodeIdentity's executable pin, this digest grants no executable identity.
/// Hash the complete observed bytes, keys, owners, lengths and executable flags.
private bool commitment(const(ubyte)[] bytes, ref const Frame frame,
        ref const RejectionRoles roles, ref Observation view) @system nothrow @nogc
{
    ubyte[176] prefix;
    static foreach (i, ch; "AEA-H2-REJECT1")
        prefix[i] = ch;
    ref CodeIdentity code = view.rejected.code;
    copyBytes(code.program[], prefix[16 .. 48]);
    copyBytes(code.loader[], prefix[48 .. 80]);
    copyBytes(code.programData[], prefix[80 .. 112]);
    if (roles.data != 255)
    {
        const at = frame.accounts[roles.data].ownerOffset;
        copyBytes(bytes[at .. at + 32], prefix[112 .. 144]);
    }
    put64(prefix[], 144, view.target.length);
    put64(prefix[], 152, view.data.length);
    prefix[160] = view.executable;
    prefix[161] = view.dataExecutable;
    put64(prefix[], 168, view.rejected.reason);
    const input = HashInput(prefix[], view.target, view.data);
    return hashParts(input, code.digest);
}

void observeRejectedExecutable(const(ubyte)[] bytes, ref const Frame frame,
        ref const RejectionRoles roles, ref Result!RejectedExecutable output) @system nothrow @nogc
{
    Observation view;
    const status = bind(bytes, frame, roles, view);
    if (status != 0)
    {
        fail(ErrKind.badInstruction, status, output);
        return;
    }
    view.rejected.reason = classify(bytes, frame, roles, view);
    if (view.rejected.reason == RejectionReason.none)
    {
        fail(ErrKind.badInstruction, ExecutableStatus.stale, output);
        return;
    }
    if (!commitment(bytes, frame, roles, view))
    {
        fail(ErrKind.badState, ExecutableStatus.hash, output);
        return;
    }
    ok(view.rejected, output);
}

bool validRejection(ref const CodeIdentity code, ulong reason) @safe pure nothrow @nogc
{
    if (reason < RejectionReason.notExecutable || reason > RejectionReason.code)
        return false;
    if (code.kind != LoaderKind.invalid || code.authorityPresent || code.upgradeSlot != 0)
        return false;
    if (allZero(code.program[]) || allZero(code.digest[]) || !allZero(code.authority[]))
        return false;
    if (code.programBytes > 1_048_576 || code.dataBytes > 1_048_576)
        return false;
    if (allZero(code.programData[]) && code.dataBytes != 0)
        return false;
    return rejectedShape(code, cast(RejectionReason) reason);
}

private bool rejectedShape(ref const CodeIdentity code, RejectionReason reason) @safe pure nothrow @nogc
{
    const kind = loaderKind(code.loader[]);
    const linked = !allZero(code.programData[]);
    switch (reason)
    {
    case RejectionReason.notExecutable:
        return !linked;
    case RejectionReason.selfProgram:
        return true;
    case RejectionReason.unsupportedLoader:
        return kind == LoaderKind.invalid && !linked;
    case RejectionReason.programState:
        return kind == LoaderKind.upgradeable && !linked;
    case RejectionReason.programDataState:
        return kind == LoaderKind.upgradeable && linked && code.programBytes == 36;
    case RejectionReason.code:
        return linked ? kind == LoaderKind.upgradeable && code.programBytes == 36 : kind == LoaderKind
            .legacy1 || kind == LoaderKind.legacy2;
    default:
        return false;
    }
}
