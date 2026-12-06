/// System-only CPI boundary. Only requested mutable roles and the System
/// executable are forwarded; customer state and kernel ProgramData stay private.
module aea.job_system;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.job_state : zeroBytes;
import aea.loader;

private enum ubyte[32] nativeLoader = [
    5, 135, 132, 191, 20, 139, 164, 40, 47, 176, 18, 87, 72, 136, 169, 241,
    83, 160, 125, 173, 247, 101, 192, 69, 92, 154, 151, 3, 128, 0, 0, 0
];

package(aea) bool systemRole(const(ubyte)[] bytes, ref const AccountView account)
@safe pure nothrow @nogc
{
    uint difference;
    static foreach (i; 0 .. 32)
        difference |= bytes[account.ownerOffset + i] ^ nativeLoader[i];
    return account.canonicalIndex == 5 && account.executable && !account.signer && !account
        .writable
        && zeroBytes(bytes[account.keyOffset .. account.keyOffset + 32]) && difference == 0;
}

private void info(ubyte[] bytes, ref const AccountView account, ref SolAccountInfo output)
@system nothrow @nogc
{
    output.key = bytes.ptr + account.keyOffset;
    output.lamports = bytes.ptr + account.lamportsOffset;
    output.length = account.dataLength;
    output.data = bytes.ptr + account.dataOffset;
    output.owner = bytes.ptr + account.ownerOffset;
    static foreach (i; 0 .. 8)
        output.rentEpoch |= cast(ulong) bytes[account.rentOffset + i] << (8 * i);
    output.signer = cast(ubyte) account.signer;
    output.writable = cast(ubyte) account.writable;
    output.executable = cast(ubyte) account.executable;
}

private bool restrictedRequest(ref const CpiRequest request) @safe pure nothrow @nogc
{
    if (request.targetIndex != nativeTarget || !zeroBytes(request.targetKey[]))
        return false;
    if (request.count < 1 || request.count > 2 || request.signerCount > 1)
        return false;
    foreach (i; 0 .. request.count)
        if (request.accounts[i].index != 0 && request.accounts[i].index != 2)
            return false;
    return true;
}

pragma(inline, false)
package(aea) CpiStatus invokeJobSystem(ubyte[] bytes, ref const AccountLayout layout,
        ref const CpiRequest request, ref CpiResult result) @system nothrow @nogc
{
    result = CpiResult.init;
    if (!restrictedRequest(request) || layout.original.count != 6)
        return CpiStatus.invalid;
    const admitted = preflight(bytes, layout, request, result.frame);
    if (admitted != CpiStatus.ok)
        return admitted;
    if (!systemRole(bytes, result.frame.accounts[5]))
        return CpiStatus.target;
    SolSeed[4] descriptors;
    SolSigner[1] signers;
    if (request.signerCount == 1)
    {
        ref const PdaSigner signer = request.signers[0];
        foreach (i; 0 .. signer.count)
            descriptors[i] = SolSeed(signer.seeds[i].ptr, signer.lengths[i]);
        ubyte[32] derived;
        if (sol_create_program_address(descriptors.ptr, signer.count, layout.program.ptr, derived.ptr) != 0)
            return CpiStatus.derive;
        if (!equalBytes(derived[], layout.keys[signer.accountIndex][]))
            return CpiStatus.derive;
        signers[0] = SolSigner(descriptors.ptr, signer.count);
    }
    SolAccountMeta[2] metas;
    SolAccountInfo[3] infos;
    foreach (i; 0 .. request.count)
    {
        ref const Binding bound = request.accounts[i];
        ref const AccountView account = result.frame.accounts[bound.index];
        metas[i] = SolAccountMeta(bytes.ptr + account.keyOffset,
                cast(ubyte) bound.writable, cast(ubyte) bound.signer);
        info(bytes, account, infos[i]);
    }
    info(bytes, result.frame.accounts[5], infos[request.count]);
    const instruction = SolInstruction(request.targetKey.ptr, metas.ptr, request.count,
            request.data.ptr, request.data.length);
    result.invoked = true;
    result.calleeCode = sol_invoke_signed_c(&instruction, infos.ptr, request.count + 1,
            signers.ptr, request.signerCount);
    if (result.calleeCode != 0)
        return CpiStatus.calleeFailed;
    return refreshFrame(bytes, layout, result.frame) == DecodeStatus.ok
        ? CpiStatus.ok : CpiStatus.postLayout;
}
