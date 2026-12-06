/// Restricted System provisioning for one admitted fixed-price job. This module
/// consumes staged bytes and checks each CPI before permitting the next effect.
module aea.job_offer_effects;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.hashing;
import aea.job_state;
import aea.job_deployment;
import aea.job_system;
import aea.loader;

package(aea) struct JobProvision
{
    AccountLayout layout;
    PdaSigner signer;
    ubyte[32] protectedHash;
    ulong opening, payerBalance;
}

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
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

/// Materialize metadata locally instead of hashing a virtual envelope range:
/// Agave can map account data and headers in separate memory regions. Reallocation
/// reserve is not account data and must never be read before allocation.
private void protectedMetadata(ref const(ubyte)[] bytes, ref const JobProvision context,
        size_t index, ref const ubyte[32] previous, ref ubyte[144] prefix)
@safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    ref const AccountView account = frame.accounts[index];
    static foreach (i, ch; "AEA-K1-PROTECT1")
        prefix[i] = ch;
    copyBytes(previous[], prefix[16 .. 48]);
    copyBytes(context.layout.keys[index][], prefix[48 .. 80]);
    if (index != 0)
        copyBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], prefix[80 .. 112]);
    prefix[112] = cast(ubyte) index;
    prefix[113] = cast(ubyte) account.signer;
    prefix[114] = cast(ubyte) account.writable;
    prefix[115] = cast(ubyte) account.executable;
    put64(prefix[], 120, index == 0 ? 0 : account.dataLength);
    const bool mutableBalance = index == 0 || index == frame.accounts[2].canonicalIndex;
    put64(prefix[], 128, mutableBalance ? 0 : number(bytes, account.lamportsOffset));
    put64(prefix[], 136, number(bytes, account.rentOffset));
}

/// Commit protected real data and explicit metadata per canonical account. Job
/// owner/size/balance are verified against each effect's expected postimage;
/// ProgramData contributes only immutable loader metadata and is never forwarded.
package(aea) bool jobOfferProtectedHash(const(ubyte)[] bytes, ref const JobProvision context,
        ref ubyte[32] output) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    ubyte[32] previous;
    foreach (size_t index; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[index];
        if (account.canonicalIndex != index)
            continue;
        ubyte[144] prefix;
        protectedMetadata(bytes, context, index, previous, prefix);
        const size_t length = index == 0 ? 0 : index == 4 ? 45 : account.dataLength;
        const parts = HashInput(prefix[], bytes[account.dataOffset .. account.dataOffset + length], null);
        ubyte[32] next;
        if (!hashParts(parts, next))
            return false;
        previous = next;
    }
    const instruction = HashInput(previous[],
            bytes[frame.instructionOffset .. frame.programOffset], context.layout.program[]);
    return hashParts(instruction, output);
}

private struct Progress
{
    ulong jobBalance, payerBalance;
    size_t size;
    bool assigned;
}

private bool balancesMatch(const(ubyte)[] bytes, ref const Frame frame, ref const Progress progress)
@safe pure nothrow @nogc
{
    return number(bytes, frame.accounts[0].lamportsOffset) == progress.jobBalance
        && number(bytes, frame.accounts[2].lamportsOffset) == progress.payerBalance;
}

private bool jobMatches(const(ubyte)[] bytes, ref const Frame frame,
        ref const JobProvision context, ref const Progress progress) @safe pure nothrow @nogc
{
    ref const AccountView job = frame.accounts[0];
    const owner = bytes[job.ownerOffset .. job.ownerOffset + 32];
    const ownerMatches = progress.assigned ? equalBytes(owner, context.layout.program[]) : zeroBytes(
            owner);
    return ownerMatches && job.dataLength == progress.size
        && zeroBytes(bytes[job.dataOffset .. job.dataOffset + job.dataLength]);
}

private ulong postcondition(const(ubyte)[] bytes, ref const JobProvision context,
        ref const Progress progress, ref const Frame frame) @system nothrow @nogc
{
    ubyte[32] digest;
    const accountsMatch = balancesMatch(bytes, frame, progress) && jobMatches(bytes, frame, context, progress);
    return accountsMatch && immutableJobDeployment(bytes, context.layout)
        && jobOfferProtectedHash(
                bytes, context, digest)
        && equalBytes(digest[], context.protectedHash[]) ? 0 : cast(ulong) JobStatus.state;
}

private enum Operation : ubyte
{
    fund,
    allocate,
    assign,
}

private void account(ubyte index)(ref const JobProvision context, bool signer,
        ref Binding output) @safe pure nothrow @nogc
{
    output.index = index;
    output.key = context.layout.keys[index];
    output.writable = true;
    output.signer = signer;
}

private void signedJob(ref const JobProvision context, ref CpiRequest request)
@safe pure nothrow @nogc
{
    request.count = 1;
    account!0(context, true, request.accounts[0]);
    request.signerCount = 1;
    request.signers[0] = context.signer;
}

pragma(inline, false)
private ulong systemEffect(Operation operation, ref ubyte[] bytes, ref const JobProvision context,
        ref const FundingPlan funding, ref const Progress expected) @system nothrow @nogc
{
    CpiRequest request;
    ubyte[36] wire;
    switch (operation)
    {
    case Operation.fund:
        wire[0] = 2;
        put64(wire[], 4, funding.debit);
        request.count = 2;
        account!2(context, true, request.accounts[0]);
        account!0(context, false, request.accounts[1]);
        request.data = wire[0 .. 12];
        break;
    case Operation.allocate:
        wire[0] = 8;
        put64(wire[], 4, jobBytes);
        signedJob(context, request);
        request.data = wire[0 .. 12];
        break;
    case Operation.assign:
        wire[0] = 1;
        copyBytes(context.layout.program[], wire[4 .. 36]);
        signedJob(context, request);
        request.data = wire[];
        break;
    default:
        return JobStatus.state;
    }
    CpiResult observed;
    const status = invokeJobSystem(bytes, context.layout, request, observed);
    return status == CpiStatus.ok ? postcondition(bytes, context, expected, observed.frame) : cast(ulong) status;
}

private ulong fund(ubyte[] bytes, ref const JobProvision context, ref const FundingPlan funding)
@system nothrow @nogc
{
    const expected = Progress(funding.jobBalance, funding.payerBalance, 0, false);
    return funding.debit == 0 ? 0 : systemEffect(Operation.fund, bytes, context, funding, expected);
}

private ulong allocate(ubyte[] bytes, ref const JobProvision context, ref const FundingPlan funding)
@system nothrow @nogc
{
    const expected = Progress(funding.jobBalance, funding.payerBalance, jobBytes, false);
    return systemEffect(Operation.allocate, bytes, context, funding, expected);
}

private ulong assign(ubyte[] bytes, ref const JobProvision context, ref const FundingPlan funding)
@system nothrow @nogc
{
    const expected = Progress(funding.jobBalance, funding.payerBalance, jobBytes, true);
    return systemEffect(Operation.assign, bytes, context, funding, expected);
}

/// Propagate any failure to the entrypoint for bank rollback. Native mocks are
/// intentionally not a substitute for transaction rollback semantics.
private ulong provisionSteps(steps...)(ubyte[] bytes, ref const JobProvision context,
        ref const FundingPlan funding) @system nothrow @nogc
{
    const status = steps[0](bytes, context, funding);
    static if (steps.length == 1)
        return status;
    else
        return status == 0 ? provisionSteps!(steps[1 .. $])(bytes, context, funding) : status;
}

package(aea) ulong provisionJob(ubyte[] bytes, ref const JobProvision context,
        ref const FundingPlan funding, ref const ubyte[jobBytes] staged) @system nothrow @nogc
{
    const status = provisionSteps!(fund, allocate, assign)(bytes, context, funding);
    if (status != 0)
        return status;
    const at = context.layout.original.accounts[0].dataOffset;
    copyBytes(staged[], bytes[at .. at + jobBytes]);
    return 0;
}
