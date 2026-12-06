/// Exact System provisioning for a retained question funded by its treasury PDA.
module aea.oracle_funding;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.loader;
import aea.oracle_intent : oracleIntentBytes;
import aea.state : allZero;

enum OracleFundingStatus : ulong
{
    ok,
    binding = 1060,
    budget,
    postcondition,
}

struct OracleFunding
{
    PdaSigner question, treasury;
    ulong debit, questionBalance, treasuryBalance, questionRentEpoch, treasuryRentEpoch;
}

@safe pure nothrow @nogc
private ulong read64(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

@safe pure nothrow @nogc
private void put64(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

@safe pure nothrow @nogc
private bool postcondition(size_t index, size_t size)(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleFunding funding, ubyte operation)
{
    ref const AccountView question = frame.accounts[index], treasury = frame.accounts[3];
    if (read64(bytes, question.lamportsOffset) != funding.questionBalance + funding.debit)
        return false;
    if (read64(bytes, treasury.lamportsOffset) != funding.treasuryBalance - funding.debit)
        return false;
    if (treasury.dataLength != 0 || !allZero(bytes[treasury.ownerOffset .. treasury.ownerOffset + 32]))
        return false;
    if (question.dataLength != (operation == 0 ? 0 : size))
        return false;
    if (read64(bytes, question.rentOffset) != funding.questionRentEpoch
            || read64(bytes, treasury.rentOffset) != funding.treasuryRentEpoch)
        return false;
    return allZero(bytes[question.dataOffset .. question.dataOffset + question.dataLength]);
}

private ulong step(size_t index, size_t size)(ubyte[] bytes, ref const AccountLayout layout,
        ref const OracleFunding funding, ubyte operation) @system nothrow @nogc
{
    CpiRequest request;
    request.signerCount = 1;
    ubyte[36] wire;
    const target = operation == 0 ? 1 : 0;
    request.count = cast(ubyte)(target + 1);
    request.accounts[target].index = index;
    request.accounts[target].key = layout.keys[index];
    request.accounts[target].writable = true;
    switch (operation)
    {
    case 0:
        wire[0] = 2;
        put64(wire[], 4, funding.debit);
        request.data = wire[0 .. 12];
        request.accounts[0].index = 3;
        request.accounts[0].key = layout.keys[3];
        request.accounts[0].signer = request.accounts[0].writable = true;
        request.signers[0] = funding.treasury;
        break;
    case 1:
        wire[0] = 8;
        put64(wire[], 4, size);
        request.data = wire[0 .. 12];
        request.accounts[0].signer = true;
        request.signers[0] = funding.question;
        break;
    case 2:
        wire[0] = 1;
        copyBytes(layout.program[], wire[4 .. 36]);
        request.data = wire[];
        request.accounts[0].signer = true;
        request.signers[0] = funding.question;
        break;
    default:
        return OracleFundingStatus.binding;
    }
    CpiResult result;
    const invoked = invoke(bytes, layout, request, result);
    if (invoked != CpiStatus.ok)
        return cast(ulong) invoked;
    ref const AccountView question = result.frame.accounts[index];
    const owner = bytes[question.ownerOffset .. question.ownerOffset + 32];
    if (operation == 2 ? !equalBytes(owner, layout.program[]) : !allZero(owner))
        return OracleFundingStatus.postcondition;
    return postcondition!(index, size)(bytes, result.frame, funding, operation) ? 0 : OracleFundingStatus
        .postcondition;
}

/// Internal permission from canonical address/role validation and pure admission.
/// Post-CPI errors require transaction rollback by the runtime.
ulong fundOracleQuestion(ubyte[] bytes, ref const AccountLayout layout,
        ref const OracleFunding funding) @system nothrow @nogc
{
    return fundOracleRecord!(2, oracleIntentBytes)(bytes, layout, funding);
}

/// The caller authenticates the fresh canonical record and its committed budget.
ulong fundOracleRecord(size_t index, size_t size)(ubyte[] bytes, ref const AccountLayout layout,
        ref const OracleFunding funding) @system nothrow @nogc
{
    if (funding.question.accountIndex != index || funding.treasury.accountIndex != 3)
        return OracleFundingStatus.binding;
    if (funding.debit > funding.treasuryBalance || funding.debit > ulong.max - funding
            .questionBalance)
        return OracleFundingStatus.budget;
    foreach (ubyte operation; 0 .. 3)
    {
        if (operation == 0 && funding.debit == 0)
            continue;
        const status = step!(index, size)(bytes, layout, funding, operation);
        if (status != 0)
            return status;
    }
    return 0;
}
