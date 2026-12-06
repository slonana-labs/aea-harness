/// Readonly typed CPI transport. No state transition, payment or public admission.
module aea.tool_invoke;

import aea.account_layout;
import aea.bytes;
import aea.cpi_abi;
import aea.executable;
import aea.hashing;
import aea.loader;
import aea.probe : sol_set_return_data, sol_get_return_data;
import aea.slonad;
import aea.tool_call;

struct ReadOutput
{
    ubyte[1024] data;
    ushort length;
    bool invoked;
    ulong calleeCode;
}

private struct BoundAccounts
{
    ubyte target = 255, programData = 255;
    ubyte[4] roles;
    ubyte[32][4] hashes;
    ulong targetBalance;
}

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private ubyte findKey(const(ubyte)[] bytes, ref const Frame frame, const(ubyte)[] key)
@safe pure nothrow @nogc
{
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex == i && equalBytes(bytes[account.keyOffset .. account.keyOffset + 32], key))
            return cast(ubyte) i;
    }
    return 255;
}

private bool readonlyRole(const(ubyte)[] bytes, ref const Frame frame, ubyte index, ref const ubyte[32] owner)
@safe pure nothrow @nogc
{
    if (index >= frame.count)
        return false;
    ref const AccountView account = frame.accounts[index];
    if (account.signer || account.writable)
        return false;
    return equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], owner[]);
}

private ulong bindRoles(const(ubyte)[] bytes, ref const Frame frame,
        ref const ReadCall call, ref BoundAccounts bound) @safe pure nothrow @nogc
{
    bound.target = findKey(bytes, frame, call.target[]);
    if (!readonlyRole(bytes, frame, bound.target, call.owner))
        return ToolStatus.target;
    ref const AccountView target = frame.accounts[bound.target];
    if (!target.executable)
        return ToolStatus.target;
    bound.targetBalance = number(bytes, target.lamportsOffset);
    // A valid upgradeable program has exactly this header size. The executable
    // decoder authenticates its tag, loader and ProgramData relationship below.
    if (target.dataLength == 36)
        bound.programData = findKey(bytes, frame, bytes[target.dataOffset + 4 .. target.dataOffset + 36]);
    foreach (i; 0 .. call.count)
    {
        bound.roles[i] = findKey(bytes, frame, call.keys[i][]);
        if (!readonlyRole(bytes, frame, bound.roles[i], call.owners[i]))
            return ToolStatus.accounts;
        if (bound.roles[i] == bound.programData)
            return ToolStatus.permissions;
    }
    return 0;
}

private ulong codeMatches(const(ubyte)[] bytes, ref const ReadCall call, ref const BoundAccounts bound)
@system nothrow @nogc
{
    Result!ExecutableView view;
    inspectExecutable(bytes, bound.target, bound.programData, view);
    return view.match!((SlonError e) => e.detail, (ref const ExecutableView executable) {
        Result!CodeIdentity result;
        pinExecutable(executable, result);
        return result.match!((SlonError e) => e.detail, (ref const CodeIdentity identity) {
            return equalBytes(identity.digest[], call.code[]) ? 0UL : cast(ulong) ToolStatus.identity;
        });
    });
}

private bool accountHash(const(ubyte)[] bytes, ref const AccountView account, ref ubyte[32] output)
@system nothrow @nogc
{
    const input = HashInput(bytes[account.lamportsOffset .. account.lamportsOffset + 8],
            bytes[account.dataOffset .. account.dataOffset + account.dataLength], null);
    return hashParts(input, output);
}

private void info(ubyte[] bytes, ref const AccountView account, ref SolAccountInfo output)
@system nothrow @nogc
{
    output = SolAccountInfo.init;
    output.key = bytes.ptr + account.keyOffset;
    output.owner = bytes.ptr + account.ownerOffset;
    output.data = bytes.ptr + account.dataOffset;
    output.length = account.dataLength;
    output.lamports = bytes.ptr + account.lamportsOffset;
    output.rentEpoch = number(bytes, account.rentOffset);
    output.executable = account.executable;
}

private ulong invoke(ubyte[] bytes, ref const Frame frame, ref const ReadCall call,
        ref const BoundAccounts bound) @system nothrow @nogc
{
    SolAccountInfo[5] infos;
    SolAccountMeta[4] metas;
    foreach (i; 0 .. call.count)
    {
        info(bytes, frame.accounts[bound.roles[i]], infos[i]);
        metas[i].key = call.keys[i].ptr;
    }
    info(bytes, frame.accounts[bound.target], infos[call.count]);
    SolInstruction instruction;
    instruction.program = call.target.ptr;
    instruction.accounts = call.count ? metas.ptr : null;
    instruction.count = call.count;
    instruction.data = call.wire.ptr;
    instruction.length = call.length;
    return sol_invoke_signed_c(&instruction, infos.ptr, call.count + 1, null, 0);
}

private ulong preserved(const(ubyte)[] bytes, ref const Frame frame,
        ref const ReadCall call, ref const BoundAccounts before) @system nothrow @nogc
{
    BoundAccounts after;
    const status = bindRoles(bytes, frame, call, after);
    if (status != 0 || before.targetBalance != after.targetBalance)
        return ToolStatus.postcondition;
    foreach (i; 0 .. call.count)
    {
        ubyte[32] digest;
        if (!accountHash(bytes, frame.accounts[after.roles[i]], digest))
            return ToolStatus.postcondition;
        if (!equalBytes(digest[], before.hashes[i][]))
            return ToolStatus.postcondition;
    }
    return codeMatches(bytes, call, after);
}

private ulong capture(ref const ReadCall call, ref ReadOutput output) @system nothrow @nogc
{
    ubyte[1024] staged = void;
    ubyte[32] producer;
    const length = sol_get_return_data(staged.ptr, staged.length, producer.ptr);
    if (length != call.outputLength)
        return ToolStatus.returned;
    if (length != 0 && !equalBytes(producer[], call.target[]))
        return ToolStatus.producer;
    const reply = staged[0 .. cast(size_t) length];
    const valid = validateToolReturn(call, reply);
    if (valid != ToolStatus.ok)
        return valid;
    copyBytes(reply, output.data[]);
    output.length = cast(ushort) length;
    return 0;
}

/// Exact fixed-width result and readonly transport evidence are not a semantic
/// verifier. The enclosing action must authenticate admission, check its result
/// predicate and protected state, and atomically persist completion after success.
ulong interpretReadCall(ubyte[] bytes, ref const AccountLayout layout,
        ref const ReadCall call, ref ReadOutput output) @system nothrow @nogc
{
    output.length = 0;
    output.invoked = false;
    output.calleeCode = 0;
    if (!validReadCall(call) || !equalBytes(call.harness[], layout.program[]))
        return ToolStatus.shape;
    Frame frame;
    if (refreshFrame(bytes, layout, frame) != DecodeStatus.ok)
        return CpiStatus.layout;
    BoundAccounts bound;
    auto status = bindRoles(bytes, frame, call, bound);
    if (status != 0)
        return status;
    status = codeMatches(bytes, call, bound);
    if (status != 0)
        return status;
    foreach (i; 0 .. call.count)
        if (!accountHash(bytes, frame.accounts[bound.roles[i]], bound.hashes[i]))
            return ToolStatus.postcondition;
    if (sol_set_return_data(null, 0) != 0)
        return ToolStatus.clear;
    output.invoked = true;
    output.calleeCode = invoke(bytes, frame, call, bound);
    if (output.calleeCode != 0)
        return CpiStatus.calleeFailed;
    if (refreshFrame(bytes, layout, frame) != DecodeStatus.ok)
        return CpiStatus.postLayout;
    status = preserved(bytes, frame, call, bound);
    return status == 0 ? capture(call, output) : status;
}
