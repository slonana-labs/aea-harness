/// Provision a fresh probe PDA with an explicit payer and exact postconditions.
module aea.probe_funding;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.loader;
import aea.probe_state;
import aea.state : allZero;

struct ProbeFunding
{
    PdaSigner signer;
    ubyte[32] program;
    ulong debit, balance, payerBalance;
}

private ulong read64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private bool verified(const(ubyte)[] bytes, ref const Frame frame, ref const ProbeFunding funding,
        ubyte step) @safe pure nothrow @nogc
{
    ref const AccountView target = frame.accounts[2], payer = frame.accounts[4];
    if (read64(bytes, target.lamportsOffset) != funding.balance + funding.debit)
        return false;
    if (read64(bytes, payer.lamportsOffset) != funding.payerBalance - funding.debit)
        return false;
    if (payer.dataLength != 0 || !allZero(bytes[payer.ownerOffset .. payer.ownerOffset + 32]))
        return false;
    if (target.dataLength != (step == 0 ? 0 : attemptBytes))
        return false;
    const owner = bytes[target.ownerOffset .. target.ownerOffset + 32];
    if (step == 2 ? !equalBytes(owner, funding.program[]) : !allZero(owner))
        return false;
    return allZero(bytes[target.dataOffset .. target.dataOffset + target.dataLength]);
}

private ulong step(ubyte[] bytes, ref const AccountLayout layout, ref const ProbeFunding funding, ubyte operation)
@system nothrow @nogc
{
    CpiRequest request;
    ubyte[36] wire;
    const target = operation == 0 ? 1 : 0;
    request.count = cast(ubyte)(target + 1);
    request.accounts[target].index = 2;
    request.accounts[target].key = layout.keys[2];
    request.accounts[target].writable = true;
    switch (operation)
    {
    case 0:
        wire[0] = 2;
        put64(wire[], 4, funding.debit);
        request.data = wire[0 .. 12];
        request.accounts[0].index = 4;
        request.accounts[0].key = layout.keys[4];
        request.accounts[0].writable = true;
        request.accounts[0].signer = true;
        break;
    case 1:
        wire[0] = 8;
        put64(wire[], 4, attemptBytes);
        request.data = wire[0 .. 12];
        break;
    case 2:
        wire[0] = 1;
        copyBytes(layout.program[], wire[4 .. 36]);
        request.data = wire[];
        break;
    default:
        return AttemptStatus.shape;
    }
    if (operation != 0)
    {
        request.accounts[target].signer = true;
        request.signerCount = 1;
        request.signers[0] = funding.signer;
    }
    CpiResult result;
    const status = invoke(bytes, layout, request, result);
    if (status != CpiStatus.ok)
        return cast(ulong) status;
    return verified(bytes, result.frame, funding, operation) ? 0 : AttemptStatus.postcondition;
}

ulong fundProbe(ubyte[] bytes, ref const AccountLayout layout, ref const ProbeFunding funding)
@system nothrow @nogc
{
    if (funding.debit > funding.payerBalance || funding.debit > ulong.max - funding.balance)
        return AttemptStatus.budget;
    if (funding.signer.accountIndex != 2)
        return AttemptStatus.binding;
    if (!equalBytes(funding.program[], layout.program[]))
        return AttemptStatus.binding;
    foreach (ubyte operation; 0 .. 3)
    {
        if (operation == 0 && funding.debit == 0)
            continue;
        const status = step(bytes, layout, funding, operation);
        if (status != 0)
            return status;
    }
    return 0;
}
