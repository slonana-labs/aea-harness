/// Capped native oracle Request transport. Authorization comes from committed intent.
module aea.oracle_request;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.hashing;
import aea.loader;
import aea.oracle_response;
import aea.protocol;
import aea.slonad;
import aea.state : allZero;
public import aea.oracle_keys;

enum OracleRequestStatus : ulong
{
    ok,
    shape = 980,
    binding,
    capacity,
    rent,
    budget,
    hash,
    postcondition,
}

/// Trusted internal permission; never decode this directly from a public caller.
/// The owner must reserve fee/rent and bind wire, nonce, policy and Clock first.
struct OracleRequestPermit
{
    const(ubyte)[] wire;
    PdaSigner payer;
    ubyte registry, response;
    ulong slot, rentPerByte, maximumDebit, minimumBalance;

private:
    ubyte[32] registryProof;

public:
    /// Reuse only the quote's opaque absence proof. All pricing and roles are
    /// still checked against current accounts at execution.
    void useQuote(ref const OracleRequestQuote quote) @safe pure nothrow @nogc
    {
        registryProof = quote.registryProof;
    }
}

struct OracleRequestReceipt
{
    ubyte[32] response;
    ulong nonce, createdSlot, expirySlot, fee, responseRent, registryTopup, debit;
    ulong payerRemaining;
}

/// Readonly quote for exact purse funding before native Request. No authority.
struct OracleRequestQuote
{
    OracleRequestReceipt receipt;
    ulong openingBalance, funding;

private:
    ubyte[32] registryProof;
}

private struct Context
{
    OracleResponseRole role;
    OracleRequestReceipt receipt;
    Frame before;
    ulong payerBalance, registryBalance;
    size_t responseBytes, registryBytes;
    ubyte[32] wireHash, registryHash;
    ubyte[32][maxAccounts] protectedHashes;
}

@safe pure nothrow @nogc
private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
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
private bool owned(const(ubyte)[] bytes, ref const AccountView account, ref const ubyte[32] owner)
{
    return equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], owner[]);
}

@safe pure nothrow @nogc
private bool role(ref const Frame frame, ubyte index)
{
    if (index >= frame.count)
        return false;
    ref const AccountView account = frame.accounts[index];
    return account.canonicalIndex == index && account.writable && !account.signer && !account
        .executable;
}

@safe pure nothrow @nogc
private OracleRequestStatus roles(const(ubyte)[] bytes, ref const AccountLayout layout,
        ref const OracleRequestPermit permit, ref Context context)
{
    if (refreshFrame(bytes, layout, context.before) != DecodeStatus.ok)
        return OracleRequestStatus.shape;
    ref const Frame frame = context.before;
    if (!role(frame, permit.payer.accountIndex) || !role(frame, permit.registry) || !role(frame, permit
            .response))
        return OracleRequestStatus.binding;
    if (permit.payer.accountIndex == permit.registry || permit.payer.accountIndex == permit.response)
        return OracleRequestStatus.binding;
    if (permit.registry == permit.response)
        return OracleRequestStatus.binding;
    ref const AccountView payer = frame.accounts[permit.payer.accountIndex], response = frame
        .accounts[permit.response];
    ubyte[32] system;
    if (!owned(bytes, payer, system) || payer.dataLength != 0)
        return OracleRequestStatus.binding;
    if (!owned(bytes, response, system) || response.dataLength != 0)
        return OracleRequestStatus.binding;
    if (number!8(bytes, response.lamportsOffset) != 0)
        return OracleRequestStatus.binding;
    ubyte[32] registry;
    oracleRegistryKey(registry);
    if (!equalBytes(registry[], layout.keys[permit.registry][]))
        return OracleRequestStatus.binding;
    context.payerBalance = number!8(bytes, payer.lamportsOffset);
    context.registryBalance = number!8(bytes, frame.accounts[permit.registry].lamportsOffset);
    context.role.expected.payer = layout.keys[permit.payer.accountIndex];
    context.role.index = permit.response;
    return OracleRequestStatus.ok;
}

@safe pure nothrow @nogc
private OracleRequestStatus registry(const(ubyte)[] bytes, ref const OracleRequestPermit permit,
        ref Context context, bool scan = true)
{
    ref const AccountView account = context.before.accounts[permit.registry];
    ubyte[32] owner;
    if (account.dataLength == 0 && context.registryBalance == 0)
    {
        context.registryBytes = 4;
        return owned(bytes, account, owner) ? OracleRequestStatus.ok : OracleRequestStatus.binding;
    }
    oracleProgramKey(owner);
    if (!owned(bytes, account, owner) || account.dataLength < 4)
        return OracleRequestStatus.binding;
    const data = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
    const count = number!4(data, 0);
    if (count >= 1024)
        return OracleRequestStatus.capacity;
    if (data.length != 4 + count * 32)
        return OracleRequestStatus.shape;
    context.registryBytes = data.length;
    if (!scan)
        return OracleRequestStatus.ok;
    // Bound CPU even for adversarial arrays of long shared address prefixes.
    // A full scan of unrelated keys needs at most 1023 comparisons. Capacity
    // rejection remains before any CPI; a partial scan never proves absence.
    size_t comparisons;
    foreach (size_t i; 0 .. count)
    {
        const common = registryPrefix(data[4 + i * 32 .. 36 + i * 32], context.receipt.response);
        if (common == 32)
            return OracleRequestStatus.binding;
        comparisons += common + 1;
        if (comparisons > 1280)
            return OracleRequestStatus.capacity;
    }
    return OracleRequestStatus.ok;
}

/// Registry keys are public. Stop on the first mismatch rather than doing a
/// constant-time comparison of every byte of each unrelated address.
@safe pure nothrow @nogc
private size_t registryPrefix(const(ubyte)[] key, ref const ubyte[32] response)
{
    static foreach (i; 0 .. 32)
        if (key[i] != response[i])
            return i;
    return 32;
}

/// Mirrors the supported 2.0 rent threshold with exactly representable operands.
@safe pure nothrow @nogc
private bool rent(size_t size, ulong rate, ref ulong output)
{
    if (size > 32_772 || rate == 0 || rate > (1UL << 53) / (128 + size))
        return false;
    output = (128 + size) * rate * 2;
    return true;
}

@safe pure nothrow @nogc
private OracleRequestStatus quote(ref const OracleRequestPermit permit, ref Context context)
{
    ref OracleExpectation expected = context.role.expected;
    if (decodeOracle(permit.wire, expected.request) != WireStatus.ok || !allZero(expected.request
            .callback[]))
        return OracleRequestStatus.shape;
    if (permit.slot > ulong.max - expected.request.expirySlots)
        return OracleRequestStatus.shape;
    expected.createdSlot = permit.slot;
    expected.observedSlot = permit.slot;
    expected.deadline = permit.slot + expected.request.expirySlots;
    context.responseBytes = 184 + expected.request.url.length + expected.request.post.length
        + expected.request.path.length + expected.request.maxResponse;
    if (context.responseBytes > reallocBytes)
        return OracleRequestStatus.capacity;
    ref OracleRequestReceipt receipt = context.receipt;
    receipt.nonce = expected.request.nonce;
    receipt.createdSlot = permit.slot;
    receipt.expirySlot = expected.deadline;
    receipt.fee = expected.request.fee;
    return rent(context.responseBytes, permit.rentPerByte, receipt.responseRent)
        ? OracleRequestStatus.ok : OracleRequestStatus.rent;
}

@safe pure nothrow @nogc
private OracleRequestStatus priced(ref const OracleRequestPermit permit, ref Context context)
{
    ulong registryRent;
    if (!rent(context.registryBytes + 32, permit.rentPerByte, registryRent))
        return OracleRequestStatus.rent;
    ref OracleRequestReceipt receipt = context.receipt;
    receipt.registryTopup = context.registryBalance < registryRent ? registryRent - context
        .registryBalance : 0;
    if (receipt.fee > ulong.max - receipt.responseRent)
        return OracleRequestStatus.budget;
    const responseFunding = receipt.fee + receipt.responseRent;
    if (receipt.registryTopup > ulong.max - responseFunding)
        return OracleRequestStatus.budget;
    receipt.debit = responseFunding + receipt.registryTopup;
    return receipt.debit <= permit.maximumDebit ? OracleRequestStatus.ok : OracleRequestStatus.budget;
}

@safe pure nothrow @nogc
private OracleRequestStatus affordable(ref const OracleRequestPermit permit, ref Context context)
{
    const price = priced(permit, context);
    if (price != OracleRequestStatus.ok)
        return price;
    ulong purseRent;
    if (!rent(0, permit.rentPerByte, purseRent))
        return OracleRequestStatus.rent;
    ref OracleRequestReceipt receipt = context.receipt;
    if (receipt.debit > context.payerBalance)
        return OracleRequestStatus.budget;
    receipt.payerRemaining = context.payerBalance - receipt.debit;
    const floor = permit.minimumBalance > purseRent ? permit.minimumBalance : purseRent;
    return receipt.payerRemaining >= floor ? OracleRequestStatus.ok : OracleRequestStatus.budget;
}

private ulong inspect(const(ubyte)[] bytes, ref const AccountLayout layout,
        ref const OracleRequestPermit permit, ref Context context) @system nothrow @nogc
{
    auto status = cast(ulong) roles(bytes, layout, permit, context);
    if (status == 0)
        status = quote(permit, context);
    if (status == 0 && !oracleAddress(context.role.expected, context.receipt.response))
        status = OracleRequestStatus.hash;
    if (status == 0 && !equalBytes(context.receipt.response[], layout.keys[permit.response][]))
        status = OracleRequestStatus.binding;
    return status;
}

private bool registryProof(const(ubyte)[] bytes, ref const OracleRequestPermit permit,
        ref const Context context, ref ubyte[32] output) @system nothrow @nogc
{
    ref const AccountView account = context.before.accounts[permit.registry];
    const input = HashInput(context.receipt.response[],
            bytes[account.keyOffset .. account.keyOffset + 32],
            bytes[account.dataOffset .. account.dataOffset + account.dataLength]);
    return hashParts(input, output);
}

private ulong provenRegistry(const(ubyte)[] bytes, ref const OracleRequestPermit permit,
        ref Context context) @system nothrow @nogc
{
    if (allZero(permit.registryProof[]))
        return cast(ulong) registry(bytes, permit, context);
    const status = registry(bytes, permit, context, false);
    if (status != OracleRequestStatus.ok)
        return cast(ulong) status;
    ubyte[32] proof;
    if (!registryProof(bytes, permit, context, proof))
        return OracleRequestStatus.hash;
    return equalBytes(proof[], permit.registryProof[]) ? 0UL : cast(ulong) OracleRequestStatus
        .binding;
}

/// Validates current account roles and request shape without spending. The
/// enclosing pure admission must check debit, lock and total funding limits.
void quoteOracleRequest(const(ubyte)[] bytes, ref const AccountLayout layout,
        ref const OracleRequestPermit permit, ref Result!OracleRequestQuote output) @system nothrow @nogc
{
    Context context = void;
    auto status = inspect(bytes, layout, permit, context);
    if (status == 0)
        status = registry(bytes, permit, context);
    if (status == 0)
        status = priced(permit, context);
    ulong purseRent;
    if (status == 0 && !rent(0, permit.rentPerByte, purseRent))
        status = OracleRequestStatus.rent;
    const floor = permit.minimumBalance > purseRent ? permit.minimumBalance : purseRent;
    if (status != 0)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (floor > ulong.max - context.receipt.debit)
    {
        fail(ErrKind.badState, OracleRequestStatus.budget, output);
        return;
    }
    const required = floor + context.receipt.debit;
    OracleRequestQuote next;
    if (!registryProof(bytes, permit, context, next.registryProof))
    {
        fail(ErrKind.badState, OracleRequestStatus.hash, output);
        return;
    }
    next.funding = context.payerBalance < required ? required - context.payerBalance : 0;
    next.openingBalance = context.payerBalance + next.funding;
    context.receipt.payerRemaining = next.openingBalance - context.receipt.debit;
    next.receipt = context.receipt;
    ok(next, output);
}

private bool digest(const(ubyte)[] bytes, ref ubyte[32] output) @system nothrow @nogc
{
    const input = HashInput(null, bytes, null);
    return hashParts(input, output);
}

private bool protectedDigest(const(ubyte)[] bytes, ref const AccountView account,
        ref ubyte[32] output) @system nothrow @nogc
{
    // The full immutable metadata prefix includes key, owner, lamports, flags and length.
    const input = HashInput(bytes[account.recordOffset .. account.dataOffset],
            bytes[account.dataOffset .. account.dataOffset + account.dataLength], null);
    return hashParts(input, output);
}

@safe pure nothrow @nogc
private bool participates(size_t index, ref const OracleRequestPermit permit)
{
    return index == permit.payer.accountIndex || index == permit.registry || index == permit.response;
}

private OracleRequestStatus capture(const(ubyte)[] bytes, ref const OracleRequestPermit permit,
        ref Context context) @system nothrow @nogc
{
    if (!digest(permit.wire, context.wireHash))
        return OracleRequestStatus.hash;
    ref const AccountView registry = context.before.accounts[permit.registry];
    const oldKeys = registry.dataLength == 0 ? null
        : bytes[registry.dataOffset + 4 .. registry.dataOffset + registry.dataLength];
    if (!digest(oldKeys, context.registryHash))
        return OracleRequestStatus.hash;
    foreach (i; 0 .. context.before.count)
    {
        if (context.before.accounts[i].canonicalIndex != i || participates(i, permit))
            continue;
        if (!protectedDigest(bytes, context.before.accounts[i], context.protectedHashes[i]))
            return OracleRequestStatus.hash;
    }
    return OracleRequestStatus.ok;
}

private OracleRequestStatus unchanged(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleRequestPermit permit, ref const Context context) @system nothrow @nogc
{
    ubyte[32] hash;
    if (!digest(permit.wire, hash) || !equalBytes(hash[], context.wireHash[]))
        return OracleRequestStatus.postcondition;
    foreach (i; 0 .. frame.count)
    {
        if (frame.accounts[i].canonicalIndex != i || participates(i, permit))
            continue;
        if (!protectedDigest(bytes, frame.accounts[i], hash)
                || !equalBytes(hash[], context.protectedHashes[i][]))
            return OracleRequestStatus.postcondition;
    }
    return OracleRequestStatus.ok;
}

private OracleRequestStatus balances(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleRequestPermit permit, ref const Context context) @safe pure nothrow @nogc
{
    ref const AccountView payer = frame.accounts[permit.payer.accountIndex],
    response = frame.accounts[permit.response], registry = frame.accounts[permit.registry];
    ubyte[32] owner;
    if (!owned(bytes, payer, owner) || payer.dataLength != 0)
        return OracleRequestStatus.postcondition;
    if (number!8(bytes, payer.lamportsOffset) != context.receipt.payerRemaining)
        return OracleRequestStatus.postcondition;
    oracleProgramKey(owner);
    if (!owned(bytes, response, owner) || !owned(bytes, registry, owner))
        return OracleRequestStatus.postcondition;
    if (number!8(bytes, response.lamportsOffset) != context.receipt.responseRent + context.receipt
            .fee)
        return OracleRequestStatus.postcondition;
    if (number!8(bytes, registry.lamportsOffset) != context.registryBalance + context.receipt
            .registryTopup)
        return OracleRequestStatus.postcondition;
    return response.dataLength == context.responseBytes && registry.dataLength == context
        .registryBytes + 32
        ? OracleRequestStatus.ok : OracleRequestStatus.postcondition;
}

private OracleRequestStatus appended(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleRequestPermit permit, ref const Context context) @system nothrow @nogc
{
    const at = frame.accounts[permit.registry].dataOffset;
    const size = context.registryBytes;
    if (number!4(bytes, at) != (size - 4) / 32 + 1)
        return OracleRequestStatus.postcondition;
    if (!equalBytes(bytes[at + size .. at + size + 32], context.receipt.response[]))
        return OracleRequestStatus.postcondition;
    ubyte[32] hash;
    if (!digest(bytes[at + 4 .. at + size], hash))
        return OracleRequestStatus.postcondition;
    return equalBytes(hash[], context.registryHash[]) ? OracleRequestStatus.ok : OracleRequestStatus
        .postcondition;
}

private ulong execute(ubyte[] bytes, ref const AccountLayout layout, ref const OracleRequestPermit permit,
        ref const Context context) @system nothrow @nogc
{
    CpiRequest request;
    oracleProgramKey(request.targetKey);
    request.data = permit.wire;
    request.count = 3;
    request.signerCount = 1;
    request.signers[0] = permit.payer;
    const ubyte[3] indices = [permit.payer.accountIndex, permit.registry, permit.response];
    foreach (i, index; indices)
    {
        request.accounts[i].index = index;
        request.accounts[i].key = layout.keys[index];
        request.accounts[i].writable = true;
        request.accounts[i].signer = i == 0;
        const account = context.before.accounts[index];
        copyBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], request.accounts[i].owner[]);
    }
    CpiResult result;
    const invoked = invoke(bytes, layout, request, result);
    if (invoked != CpiStatus.ok)
        return cast(ulong) invoked;
    const kept = unchanged(bytes, result.frame, permit, context);
    if (kept != OracleRequestStatus.ok)
        return cast(ulong) kept;
    const balanced = balances(bytes, result.frame, permit, context);
    if (balanced != OracleRequestStatus.ok)
        return cast(ulong) balanced;
    const listed = appended(bytes, result.frame, permit, context);
    if (listed != OracleRequestStatus.ok)
        return cast(ulong) listed;
    Result!OracleObservation observed;
    observeOracleFrame(bytes, result.frame, context.role, observed);
    return observed.match!((SlonError _) => cast(ulong) OracleRequestStatus.postcondition,
            (ref const OracleObservation value) {
        const fresh = value.disposition == OracleDisposition.pending && value.received == 0 && value
            .total == 0;
        return fresh ? 0UL : cast(ulong) OracleRequestStatus.postcondition;
    });
}

/// Caller must propagate failure from the transaction, including failures after
/// successful CPI. A successful result describes exact observed funding, not revenue.
void requestOracle(ubyte[] bytes, ref const AccountLayout layout, ref const OracleRequestPermit permit,
        ref Result!OracleRequestReceipt output) @system nothrow @nogc
{
    // Each observation stage fills its fields before a successful next stage.
    // Avoid an unsupported SBF aggregate memset above 1 KiB.
    Context context = void;
    auto status = inspect(bytes, layout, permit, context);
    if (status == 0)
        status = provenRegistry(bytes, permit, context);
    if (status == 0)
        status = affordable(permit, context);
    if (status == 0)
        status = capture(bytes, permit, context);
    if (status == 0)
        status = execute(bytes, layout, permit, context);
    if (status != 0)
        fail(ErrKind.badState, status, output);
    else
        ok(context.receipt, output);
}
