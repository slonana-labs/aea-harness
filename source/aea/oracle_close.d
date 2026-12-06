/// Authenticated native oracle Close. Refunds are returned capital, never revenue.
module aea.oracle_close;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.hashing;
import aea.loader;
import aea.oracle_request : oracleProgramKey;
import aea.oracle_response;
import aea.slonad;
import aea.state : allZero;

enum OracleCloseStatus : ulong
{
    ok,
    shape = 1000,
    binding,
    unfinished,
    overflow,
    hash,
    postcondition,
}

/// Supplied by the durable lifecycle after authenticating its expected intent.
struct OracleClosePermit
{
    OracleExpectation expected;
    PdaSigner payer;
    ubyte response;
}

/// Owned evidence survives response deallocation. evidence.body is always null;
/// parse and retain any admitted decision before closing its source account.
struct OracleCloseReceipt
{
    OracleObservation evidence;
    ulong refunded, payerBalance;
}

private struct Context
{
    Frame frame;
    OracleCloseReceipt receipt;
    ubyte[32] instructionHash;
    ubyte[32][maxAccounts] protectedHashes;
}

@safe pure nothrow @nogc
private ulong number(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

@safe pure nothrow @nogc
private bool participant(size_t index, ref const OracleClosePermit permit)
{
    return index == permit.payer.accountIndex || index == permit.response;
}

@safe pure nothrow @nogc
private bool writableRole(ref const Frame frame, ubyte index)
{
    if (index >= frame.count)
        return false;
    ref const AccountView account = frame.accounts[index];
    return account.canonicalIndex == index && account.writable && !account.signer && !account
        .executable;
}

@safe pure nothrow @nogc
private OracleCloseStatus roles(const(ubyte)[] bytes, ref const AccountLayout layout,
        ref const OracleClosePermit permit, ref Context context)
{
    if (refreshFrame(bytes, layout, context.frame) != DecodeStatus.ok)
        return OracleCloseStatus.shape;
    if (!writableRole(context.frame, permit.payer.accountIndex)
            || !writableRole(context.frame, permit.response))
        return OracleCloseStatus.binding;
    if (permit.payer.accountIndex == permit.response)
        return OracleCloseStatus.binding;
    if (!equalBytes(layout.keys[permit.payer.accountIndex][], permit.expected.payer[]))
        return OracleCloseStatus.binding;
    ref const AccountView payer = context.frame.accounts[permit.payer.accountIndex];
    if (payer.dataLength != 0 || !allZero(bytes[payer.ownerOffset .. payer.ownerOffset + 32]))
        return OracleCloseStatus.binding;
    return OracleCloseStatus.ok;
}

@safe pure nothrow @nogc
private bool terminal(OracleDisposition disposition)
{
    if (disposition > OracleDisposition.stale)
        return false;
    final switch (disposition)
    {
    case OracleDisposition.pending:
    case OracleDisposition.needsExpiry:
        return false;
    case OracleDisposition.ready:
    case OracleDisposition.failed:
    case OracleDisposition.expired:
    case OracleDisposition.stale:
        return true;
    }
}

private ulong observe(const(ubyte)[] bytes, ref const OracleClosePermit permit, ref Context context)
@system nothrow @nogc
{
    const role = OracleResponseRole(permit.expected, permit.response);
    Result!OracleObservation result;
    observeOracleFrame(bytes, context.frame, role, result);
    return result.match!((SlonError error) => error.detail, (ref const OracleObservation observation) {
        if (!terminal(observation.disposition))
            return cast(ulong) OracleCloseStatus.unfinished;
        context.receipt.evidence = observation;
        context.receipt.evidence.body = null;
        const balance = number(bytes, context.frame.accounts[permit.payer.accountIndex]
            .lamportsOffset);
        const refund = number(bytes, context.frame.accounts[permit.response].lamportsOffset);
        if (refund > ulong.max - balance)
            return cast(ulong) OracleCloseStatus.overflow;
        context.receipt.refunded = refund;
        context.receipt.payerBalance = balance + refund;
        return 0UL;
    });
}

private bool digestAccount(const(ubyte)[] bytes, ref const AccountView account,
        ref ubyte[32] output) @system nothrow @nogc
{
    const input = HashInput(bytes[account.recordOffset .. account.dataOffset],
            bytes[account.dataOffset .. account.dataOffset + account.dataLength], null);
    return hashParts(input, output);
}

private bool digestInstruction(const(ubyte)[] bytes, ref const Frame frame,
        ref ubyte[32] output) @system nothrow @nogc
{
    const input = HashInput(null, bytes[frame.instructionOffset .. frame.programOffset], null);
    return hashParts(input, output);
}

private OracleCloseStatus capture(const(ubyte)[] bytes, ref const OracleClosePermit permit,
        ref Context context) @system nothrow @nogc
{
    if (!digestInstruction(bytes, context.frame, context.instructionHash))
        return OracleCloseStatus.hash;
    foreach (i; 0 .. context.frame.count)
    {
        if (context.frame.accounts[i].canonicalIndex != i || participant(i, permit))
            continue;
        if (!digestAccount(bytes, context.frame.accounts[i], context.protectedHashes[i]))
            return OracleCloseStatus.hash;
    }
    return OracleCloseStatus.ok;
}

private OracleCloseStatus preserved(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleClosePermit permit, ref const Context context) @system nothrow @nogc
{
    ubyte[32] digest;
    if (!digestInstruction(bytes, frame, digest) || !equalBytes(digest[], context.instructionHash[]))
        return OracleCloseStatus.postcondition;
    foreach (i; 0 .. frame.count)
    {
        if (frame.accounts[i].canonicalIndex != i || participant(i, permit))
            continue;
        if (!digestAccount(bytes, frame.accounts[i], digest)
                || !equalBytes(digest[], context.protectedHashes[i][]))
            return OracleCloseStatus.postcondition;
    }
    return OracleCloseStatus.ok;
}

@safe pure nothrow @nogc
private OracleCloseStatus refunded(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleClosePermit permit, ref const OracleCloseReceipt receipt)
{
    ref const AccountView payer = frame.accounts[permit.payer.accountIndex];
    ref const AccountView response = frame.accounts[permit.response];
    if (payer.dataLength != 0 || response.dataLength != 0)
        return OracleCloseStatus.postcondition;
    if (!allZero(bytes[payer.ownerOffset .. payer.ownerOffset + 32]))
        return OracleCloseStatus.postcondition;
    ubyte[32] owner;
    oracleProgramKey(owner);
    // Native Close clears data/balance but retains owner until bank reclamation.
    if (!equalBytes(bytes[response.ownerOffset .. response.ownerOffset + 32], owner[]))
        return OracleCloseStatus.postcondition;
    if (number(bytes, response.lamportsOffset) != 0)
        return OracleCloseStatus.postcondition;
    return number(bytes, payer.lamportsOffset) == receipt.payerBalance
        ? OracleCloseStatus.ok
        : OracleCloseStatus.postcondition;
}

private ulong execute(ubyte[] bytes, ref const AccountLayout layout,
        ref const OracleClosePermit permit, ref const Context context) @system nothrow @nogc
{
    CpiRequest request;
    oracleProgramKey(request.targetKey);
    const ubyte[1] wire = [4];
    request.data = wire[];
    request.count = 2;
    request.signerCount = 1;
    request.signers[0] = permit.payer;
    const ubyte[2] indices = [permit.payer.accountIndex, permit.response];
    foreach (i, index; indices)
    {
        request.accounts[i].index = index;
        request.accounts[i].key = layout.keys[index];
        request.accounts[i].writable = true;
        request.accounts[i].signer = i == 0;
        ref const AccountView account = context.frame.accounts[index];
        copyBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], request.accounts[i].owner[]);
    }
    CpiResult result;
    const invoked = invoke(bytes, layout, request, result);
    if (invoked != CpiStatus.ok)
        return cast(ulong) invoked;
    const unchanged = preserved(bytes, result.frame, permit, context);
    if (unchanged != OracleCloseStatus.ok)
        return cast(ulong) unchanged;
    return cast(ulong) refunded(bytes, result.frame, permit, context.receipt);
}

/// The caller must propagate errors, including post-CPI failures, for rollback.
/// This releases response storage only; it does not drain the purse, prove fee
/// refunds from prior Expire, persist a decision, or release Core reservation.
void closeOracle(ubyte[] bytes, ref const AccountLayout layout,
        ref const OracleClosePermit permit, ref Result!OracleCloseReceipt output) @system nothrow @nogc
{
    // Each successful stage initializes every field read by the next stage.
    // This avoids an unsupported aggregate memset larger than one KiB in SBF.
    Context context = void;
    auto status = cast(ulong) roles(bytes, layout, permit, context);
    if (status == 0)
        status = observe(bytes, permit, context);
    if (status == 0)
        status = capture(bytes, permit, context);
    if (status == 0)
        status = execute(bytes, layout, permit, context);
    if (status != 0)
        fail(ErrKind.badState, status, output);
    else
        ok(context.receipt, output);
}
