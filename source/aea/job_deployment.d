/// Admission gate for custody under an immutable upgradeable-loader kernel.
/// Only the kernel's designated ProgramData role admits the scoped larger cap.
module aea.job_deployment;

import aea.account_layout;
import aea.bytes;
import aea.executable : loaderKind, LoaderKind, elfPrefix;
import aea.loader;
import aea.job_state : zeroBytes;
import aea.slonad : allOf;

@safe pure nothrow @nogc:

private struct Deployment
{
    const(ubyte)[] program, programOwner, programBytes, dataKey, dataOwner, dataBytes;
}

private bool programRole(ref const AccountView account)
{
    return account.canonicalIndex == 3 && account.executable && !account.signer && !account.writable;
}

/// The executable flag is not checked: Slonana sets it on every loader-owned account.
private bool dataRole(ref const AccountView account)
{
    return account.canonicalIndex == 4 && !account.signer && !account.writable;
}

private bool supportedLoader(ref const Deployment value)
{
    return loaderKind(value.programOwner) == LoaderKind.upgradeable
        && equalBytes(value.programOwner, value.dataOwner);
}

private bool programShape(ref const Deployment value)
{
    return value.programBytes.length == 36 && value.programBytes[0] == 2
        && zeroBytes(value.programBytes[1 .. 4]);
}

private bool programDataBound(ref const Deployment value)
{
    return equalBytes(value.programBytes[4 .. 36], value.dataKey)
        && !equalBytes(value.program, value.dataKey);
}

private bool dataSize(ref const Deployment value)
{
    return value.dataBytes.length >= 45 + 64 && value.dataBytes.length <= maxKernelProgramData;
}

private bool immutableData(ref const Deployment value)
{
    return value.dataBytes[0] == 3 && zeroBytes(value.dataBytes[1 .. 4]) && value.dataBytes[12] == 0;
}

private bool executableData(ref const Deployment value)
{
    return elfPrefix(value.dataBytes[45 .. $]);
}

/// Call only with an already captured standard frame. Roles 3 and 4 identify
/// this executing kernel and its loader-linked ProgramData. Authority bytes after
/// the None discriminant can retain old data and are not interpreted as authority.
bool immutableJobDeployment(const(ubyte)[] bytes, ref const AccountLayout layout)
{
    ref const Frame frame = layout.original;
    if (frame.count != 6)
        return false;
    ref const AccountView program = frame.accounts[3], data = frame.accounts[4];
    if (!programRole(program) || !dataRole(data))
        return false;
    if (!equalBytes(layout.keys[3][], layout.program[]))
        return false;
    const value = Deployment(layout.program[],
            bytes[program.ownerOffset .. program.ownerOffset + 32],
            bytes[program.dataOffset .. program.dataOffset + program.dataLength],
            layout.keys[4][], bytes[data.ownerOffset .. data.ownerOffset + 32],
            bytes[data.dataOffset .. data.dataOffset + data.dataLength]);
    return allOf!(supportedLoader, programShape, programDataBound, dataSize,
            immutableData, executableData)(value);
}
