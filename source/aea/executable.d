/// Loader-account identity boundary. An account commitment is not call authority.
module aea.executable;

import aea.bytes;
import aea.hashing;
import aea.loader;
import aea.slonad;
import aea.state : allZero;

enum ExecutableStatus : ulong
{
    ok,
    shape = 800,
    binding,
    loader,
    state,
    code,
    hash,
    stale,
}

enum LoaderKind : ubyte
{
    invalid,
    legacy1,
    legacy2,
    upgradeable,
}

/// Observed account metadata plus a domain-separated commitment. None of these
/// fields proves executable safety, registry control or permission to spend.
struct CodeIdentity
{
    ubyte[32] program, loader, programData, authority, digest;
    ulong upgradeSlot;
    uint programBytes, dataBytes;
    LoaderKind kind;
    bool authorityPresent;
}

/// Opaque validated shape borrowing account bytes. Consume immediately without
/// intervening CPI or backing-buffer mutation; reinspect before each new hash.
struct ExecutableView
{
private:
    CodeIdentity identity;
    const(ubyte)[] programBytes;
    const(ubyte)[] dataBytes;
    bool valid;
}

@safe pure nothrow @nogc
{

    private enum ubyte[32] legacy1 = [
        0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0x6b, 0xbd, 0x23, 0x95,
        0x85, 0x5f, 0x64, 0x04, 0xd9, 0xb4, 0xf4, 0x56, 0xb7, 0x82, 0x1b,
        0xb0, 0x14, 0x57, 0x49, 0x42, 0x8c, 0, 0, 0, 0
    ];
    private enum ubyte[32] legacy2 = [
        0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0x6e, 0x39, 0x5a, 0xe1,
        0x28, 0x94, 0x8f, 0xfa, 0x69, 0x56, 0x93, 0x37, 0x68, 0x18, 0xdd,
        0x47, 0x43, 0x52, 0x21, 0xf3, 0xc6, 0, 0, 0, 0
    ];
    private enum ubyte[32] upgradeable = [
        0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0, 0xe2, 0x10, 0x15,
        0x3e, 0xf7, 0x63, 0xae, 0x2b, 0, 0xc2, 0xb9, 0x3d, 0x16, 0xc1,
        0x24, 0xd2, 0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80, 0, 0
    ];

    private bool ownerIs(ubyte[32] expected)(const(ubyte)[] owner)
    {
        if (owner.length != 32)
            return false;
        static foreach (i; 0 .. 32)
            if (owner[i] != expected[i])
                return false;
        return true;
    }

    package(aea) LoaderKind loaderKind(const(ubyte)[] owner)
    {
        if (ownerIs!legacy1(owner))
            return LoaderKind.legacy1;
        if (ownerIs!legacy2(owner))
            return LoaderKind.legacy2;
        if (ownerIs!upgradeable(owner))
            return LoaderKind.upgradeable;
        return LoaderKind.invalid;
    }

    private ulong readNumber(size_t width)(const(ubyte)[] bytes, size_t at)
    {
        ulong value;
        static foreach (i; 0 .. width)
            value |= cast(ulong) bytes[at + i] << (8 * i);
        return value;
    }

    private void put64(ubyte[] bytes, size_t at, ulong value)
    {
        static foreach (i; 0 .. 8)
            bytes[at + i] = cast(ubyte)(value >> (8 * i));
    }

    /// Slonana sets the executable flag on every loader-owned account it loads,
    /// ProgramData included, so the flag is not part of the ProgramData role.
    private bool readonlyRole(ref const Frame frame, ubyte index)
    {
        return index < frame.count && frame.accounts[index].canonicalIndex == index
            && !frame.accounts[index].signer && !frame.accounts[index].writable;
    }

    private bool programRole(ref const Frame frame, ubyte index)
    {
        return readonlyRole(frame, index) && frame.accounts[index].executable;
    }

    /// This only separates an ELF-shaped payload from loader headers/empty storage.
    /// Full ELF validation and actual code dispatch remain the runtime's obligation.
    package(aea) bool elfPrefix(const(ubyte)[] code)
    {
        if (code.length < 64)
            return false;
        return code[0] == 127 && code[1] == 'E' && code[2] == 'L' && code[3] == 'F';
    }

    private ExecutableStatus programData(const(ubyte)[] bytes, ref const Frame frame,
            ubyte index, ref ExecutableView view)
    {
        if (!readonlyRole(frame, index))
            return ExecutableStatus.binding;
        ref const AccountView account = frame.accounts[index];
        const key = bytes[account.keyOffset .. account.keyOffset + 32];
        if (!equalBytes(view.programBytes[4 .. 36], key))
            return ExecutableStatus.binding;
        if (allZero(key) || equalBytes(key, view.identity.program[]))
            return ExecutableStatus.binding;
        if (!ownerIs!upgradeable(bytes[account.ownerOffset .. account.ownerOffset + 32]))
            return ExecutableStatus.loader;
        const data = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
        if (data.length < 45 + 64)
            return ExecutableStatus.state;
        if (readNumber!4(data, 0) != 3 || data[12] > 1)
            return ExecutableStatus.state;
        if (!elfPrefix(data[45 .. $]))
            return ExecutableStatus.code;
        copyBytes(key, view.identity.programData[]);
        view.identity.upgradeSlot = readNumber!8(data, 4);
        view.identity.authorityPresent = data[12] == 1;
        if (view.identity.authorityPresent)
            copyBytes(data[13 .. 45], view.identity.authority[]);
        view.identity.dataBytes = cast(uint) data.length;
        view.dataBytes = data;
        return ExecutableStatus.ok;
    }

    private ExecutableStatus inspect(const(ubyte)[] bytes, ubyte target, ubyte data, ref ExecutableView view)
    {
        Frame frame;
        if (decodeFrame(bytes, EnvelopeProfile.standard, frame) != DecodeStatus.ok)
            return ExecutableStatus.shape;
        if (!programRole(frame, target))
            return ExecutableStatus.binding;
        ref const AccountView account = frame.accounts[target];
        copyBytes(bytes[account.keyOffset .. account.keyOffset + 32], view.identity.program[]);
        if (allZero(view.identity.program[]))
            return ExecutableStatus.binding;
        copyBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], view.identity.loader[]);
        view.identity.kind = loaderKind(view.identity.loader[]);
        if (view.identity.kind > LoaderKind.upgradeable)
            return ExecutableStatus.loader;
        view.identity.programBytes = cast(uint) account.dataLength;
        view.programBytes = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
        final switch (view.identity.kind)
        {
        case LoaderKind.invalid:
            return ExecutableStatus.loader;
        case LoaderKind.legacy1:
        case LoaderKind.legacy2:
            if (data != 255)
                return ExecutableStatus.binding;
            return elfPrefix(view.programBytes) ? ExecutableStatus.ok : ExecutableStatus.code;
        case LoaderKind.upgradeable:
            if (view.programBytes.length != 36)
                return ExecutableStatus.state;
            if (readNumber!4(view.programBytes, 0) != 2)
                return ExecutableStatus.state;
            return programData(bytes, frame, data, view);
        }
    }

    /// Index 255 denotes no ProgramData for a legacy loader. The caller must also
    /// bind the observed program key to its committed candidate/action target.
    void inspectExecutable(const(ubyte)[] bytes, ubyte target, ubyte data, ref Result!ExecutableView output)
    {
        ExecutableView view;
        const status = inspect(bytes, target, data, view);
        if (status != ExecutableStatus.ok)
        {
            fail(ErrKind.badInstruction, status, output);
            return;
        }
        view.valid = true;
        ok(view, output);
    }

}

/// SHA-256(domain16 || program32 || loader32 || dataKey32 || LE64(programLen)
/// || LE64(dataLen) || completeProgramBytes || completeProgramDataBytes).
/// Includes allocated trailing capacity, authority bytes and slot. A code change
/// within the same upgrade slot cannot preserve this commitment absent collision.
void pinExecutable(ref const ExecutableView view, ref Result!CodeIdentity output)
@system nothrow @nogc
{
    if (!view.valid)
    {
        fail(ErrKind.badInstruction, ExecutableStatus.shape, output);
        return;
    }
    ubyte[128] prefix;
    static foreach (i, ch; "AEA-H2-CODEPIN1")
        prefix[i] = ch;
    copyBytes(view.identity.program[], prefix[16 .. 48]);
    copyBytes(view.identity.loader[], prefix[48 .. 80]);
    copyBytes(view.identity.programData[], prefix[80 .. 112]);
    put64(prefix[], 112, view.programBytes.length);
    put64(prefix[], 120, view.dataBytes.length);
    HashInput input = HashInput(prefix[], view.programBytes, view.dataBytes);
    CodeIdentity identity = view.identity;
    if (!hashParts(input, identity.digest))
    {
        fail(ErrKind.badState, ExecutableStatus.hash, output);
        return;
    }
    ok(identity, output);
}

/// Explicit observation encoding for evidence; not an execution authorization.
ExecutableStatus encodeIdentity(ref const CodeIdentity identity, ubyte[] output)
@safe pure nothrow @nogc
{
    if (output.length != 192)
        return ExecutableStatus.shape;
    if (identity.kind == LoaderKind.invalid || identity.kind > LoaderKind.upgradeable)
        return ExecutableStatus.shape;
    ubyte[192] bytes;
    bytes[0] = identity.kind;
    bytes[1] = identity.authorityPresent;
    put64(bytes[], 8, identity.upgradeSlot);
    put64(bytes[], 16, identity.programBytes);
    put64(bytes[], 24, identity.dataBytes);
    static foreach (i, name; ["program", "loader", "programData", "authority", "digest"])
        copyBytes(__traits(getMember, identity, name)[], bytes[32 + i * 32 .. 64 + i * 32]);
    copyBytes(bytes[], output);
    return ExecutableStatus.ok;
}
