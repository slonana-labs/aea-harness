/// Authenticated, polled HTTP-oracle observations. Advice never grants authority.
module aea.oracle_response;

import aea.bytes;
import aea.hashing;
import aea.loader;
import aea.protocol;
import aea.slonad;
import aea.state : allZero;

enum OracleStatus : ulong
{
    ok,
    shape = 960,
    binding,
    request,
    chronology,
    hash,
    commitment,
}

enum OracleDisposition : ubyte
{
    pending,
    needsExpiry,
    ready,
    failed,
    expired,
    stale,
}

/// Must come from authenticated committed intent and the current Clock, never
/// from the response account or caller-selected instruction fields alone.
struct OracleExpectation
{
    OracleRequest request;
    ubyte[32] payer;
    ulong createdSlot, observedSlot, deadline;
}

/// A role within an authenticated initial or post-CPI refreshed frame.
struct OracleResponseRole
{
    OracleExpectation expected;
    ubyte index;
}

/// body borrows the input and is exposed only for ready. Consume without CPI or
/// backing-buffer mutation. Other outcomes retain evidence but no planning input.
struct OracleObservation
{
    OracleDisposition disposition;
    ubyte outcome;
    ushort httpStatus;
    ulong fulfilledSlot;
    uint received, total;
    ubyte[32] digest, fulfiller;
    const(ubyte)[] body;
}

private struct Record
{
    OracleRequest request;
    ubyte state;
    ubyte[32] payer;
    ulong createdSlot, expirySlot;
    OracleObservation observation;
    const(ubyte)[] body;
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
private bool oracleOwner(const(ubyte)[] bytes)
{
    static foreach (i, ch; "HttpOracle")
        if (bytes[i] != ch)
            return false;
    foreach (i; 10 .. 32)
        if (bytes[i] != 0x33)
            return false;
    return true;
}

@safe pure nothrow @nogc
private bool stringField(const(ubyte)[] bytes, ref size_t at, size_t limit, ref const(ubyte)[] output)
{
    if (at > bytes.length || bytes.length - at < 2)
        return false;
    const length = cast(size_t) number!2(bytes, at);
    at += 2;
    if (length > limit || length > bytes.length - at)
        return false;
    output = bytes[at .. at + length];
    at += length;
    return true;
}

@safe pure nothrow @nogc
private OracleStatus parse(const(ubyte)[] bytes, ref Record result)
{
    if (bytes.length < 184 || bytes[0] != 1)
        return OracleStatus.shape;
    Record next;
    next.state = bytes[1];
    next.request.method = bytes[2];
    next.observation.outcome = bytes[3];
    next.observation.httpStatus = cast(ushort) number!2(bytes, 4);
    copyBytes(bytes[6 .. 38], next.payer[]);
    copyBytes(bytes[38 .. 70], next.request.callback[]);
    copyBytes(bytes[70 .. 102], next.observation.fulfiller[]);
    next.createdSlot = number!8(bytes, 102);
    next.expirySlot = number!8(bytes, 110);
    next.observation.fulfilledSlot = number!8(bytes, 118);
    next.request.fee = number!8(bytes, 126);
    next.request.maxResponse = cast(uint) number!4(bytes, 134);
    next.observation.received = cast(uint) number!4(bytes, 138);
    next.observation.total = cast(uint) number!4(bytes, 142);
    copyBytes(bytes[146 .. 178], next.observation.digest[]);
    if (next.state < 1 || next.state > 4 || next.observation.outcome > 6)
        return OracleStatus.shape;
    if (next.expirySlot < next.createdSlot)
        return OracleStatus.chronology;
    next.request.expirySlots = next.expirySlot - next.createdSlot;
    size_t at = 178;
    if (!stringField(bytes, at, 512, next.request.url))
        return OracleStatus.shape;
    if (!stringField(bytes, at, 4096, next.request.post))
        return OracleStatus.shape;
    if (!stringField(bytes, at, 64, next.request.path))
        return OracleStatus.shape;
    if (validateOracle(next.request) != WireStatus.ok)
        return OracleStatus.shape;
    if (next.observation.received > next.observation.total || next.observation.total > next.request
            .maxResponse)
        return OracleStatus.shape;
    if (bytes.length - at != next.request.maxResponse)
        return OracleStatus.shape;
    const

    

    body = bytes[at .. $];
    if (!allZero(body[next.observation.received .. $]))
        return OracleStatus.shape;
    next.body = body[0 .. next.observation.received];
    result = next;
    return OracleStatus.ok;
}

@safe pure nothrow @nogc
private bool sameRequest(ref const Record record, ref const OracleExpectation expected)
{
    ref const OracleRequest a = record.request, b = expected.request;
    if (!equalBytes(record.payer[], expected.payer[]))
        return false;
    if (a.method != b.method || a.maxResponse != b.maxResponse || a.fee != b.fee)
        return false;
    if (a.expirySlots != b.expirySlots || record.createdSlot != expected.createdSlot)
        return false;
    if (!allZero(a.callback[]) || !allZero(b.callback[]))
        return false;
    return equalBytes(a.url, b.url) && equalBytes(a.post, b.post) && equalBytes(a.path, b.path);
}

@safe pure nothrow @nogc
private OracleStatus unfinished(ref const Record record)
{
    ref const OracleObservation o = record.observation;
    if (o.fulfilledSlot != 0)
        return OracleStatus.chronology;
    if (o.received != 0)
        return o.received < o.total && !allZero(o.fulfiller[]) ? OracleStatus.ok : OracleStatus.shape;
    if (o.total != 0 || o.outcome != 0 || o.httpStatus != 0)
        return OracleStatus.shape;
    return allZero(o.fulfiller[]) && allZero(o.digest[]) ? OracleStatus.ok : OracleStatus.shape;
}

@safe pure nothrow @nogc
private OracleStatus disposition(ref const Record record, ref const OracleExpectation expected,
        ref OracleObservation result)
{
    OracleObservation next = record.observation;
    switch (record.state)
    {
    case 1:
    case 4:
        const status = unfinished(record);
        if (status != OracleStatus.ok)
            return status;
        if (record.state == 4 && expected.observedSlot <= record.expirySlot)
            return OracleStatus.chronology;
        next.disposition = record.state == 4 ? OracleDisposition.expired
            : expected.observedSlot > record.expirySlot ? OracleDisposition.needsExpiry : OracleDisposition
                .pending;
        break;
    case 2:
        if (next.received != next.total || allZero(next.fulfiller[]))
            return OracleStatus.shape;
        if (next.fulfilledSlot < record.createdSlot || next.fulfilledSlot > record.expirySlot)
            return OracleStatus.chronology;
        if (next.fulfilledSlot > expected.observedSlot)
            return OracleStatus.chronology;
        next.disposition = expected.observedSlot > expected.deadline ? OracleDisposition.stale
            : next.outcome != 0 || next.httpStatus < 200 || next.httpStatus >= 300
            ? OracleDisposition.failed : OracleDisposition.ready;
        if (next.disposition == OracleDisposition.ready)
            next.body = record.body;
        break;
    case 3:
    default:
        // Delivered requires a callback, which this polling profile forbids.
        return OracleStatus.shape;
    }
    result = next;
    return OracleStatus.ok;
}

package(aea) bool oracleAddress(ref const OracleExpectation expected, ref ubyte[32] output)
@system nothrow @nogc
{
    ubyte["slonana-http-oracle-v1".length] domain;
    static foreach (i, ch; "slonana-http-oracle-v1")
        domain[i] = ch;
    ubyte[8] nonce;
    static foreach (i; 0 .. 8)
        nonce[i] = cast(ubyte)(expected.request.nonce >> (8 * i));
    const input = HashInput(domain[], expected.payer[], nonce[]);
    return hashParts(input, output);
}

private OracleStatus expectationStatus(ref const OracleExpectation expected) @safe pure nothrow @nogc
{
    if (validateOracle(expected.request) != WireStatus.ok || allZero(expected.payer[]))
        return OracleStatus.request;
    if (!allZero(expected.request.callback[]))
        return OracleStatus.request;
    if (expected.createdSlot > ulong.max - expected.request.expirySlots)
        return OracleStatus.chronology;
    if (expected.deadline < expected.createdSlot || expected.observedSlot < expected.createdSlot)
        return OracleStatus.chronology;
    return OracleStatus.ok;
}

private OracleStatus boundRecord(const(ubyte)[] bytes, ref const Frame frame, ref const OracleResponseRole role,
        ref Record record) @system nothrow @nogc
{
    const index = role.index;
    ref const OracleExpectation expected = role.expected;
    if (index >= frame.count)
        return OracleStatus.binding;
    ref const AccountView account = frame.accounts[index];
    if (account.canonicalIndex != index || account.executable || account.signer)
        return OracleStatus.binding;
    if (!oracleOwner(bytes[account.ownerOffset .. account.ownerOffset + 32]))
        return OracleStatus.binding;
    ubyte[32] key;
    if (!oracleAddress(expected, key))
        return OracleStatus.hash;
    if (!equalBytes(key[], bytes[account.keyOffset .. account.keyOffset + 32]))
        return OracleStatus.binding;
    const parsed = parse(bytes[account.dataOffset .. account.dataOffset + account.dataLength], record);
    if (parsed != OracleStatus.ok)
        return parsed;
    if (!sameRequest(record, expected))
        return OracleStatus.request;
    return OracleStatus.ok;
}

private OracleStatus inspect(const(ubyte)[] bytes, ref const Frame frame, ref const OracleResponseRole role,
        ref OracleObservation output) @system nothrow @nogc
{
    ref const OracleExpectation expected = role.expected;
    const admitted = expectationStatus(expected);
    if (admitted != OracleStatus.ok)
        return admitted;
    Record record;
    const bound = boundRecord(bytes, frame, role, record);
    if (bound != OracleStatus.ok)
        return bound;
    const status = disposition(record, expected, output);
    if (status != OracleStatus.ok)
        return status;
    if (record.state != 2)
        return OracleStatus.ok;
    const input = HashInput(null, record.body, null);
    ubyte[32] digest;
    if (!hashParts(input, digest))
        return OracleStatus.hash;
    return equalBytes(digest[], record.observation.digest[]) ? OracleStatus.ok : OracleStatus
        .commitment;
}

void observeOracle(const(ubyte)[] bytes, ubyte index, ref const OracleExpectation expected,
        ref Result!OracleObservation output) @system nothrow @nogc
{
    Frame frame;
    if (decodeFrame(bytes, EnvelopeProfile.standard, frame) != DecodeStatus.ok)
    {
        fail(ErrKind.badState, OracleStatus.shape, output);
        return;
    }
    const role = OracleResponseRole(expected, index);
    observeOracleFrame(bytes, frame, role, output);
}

/// The enclosing interpreter owns frame capture/refresh. Never re-decode a
/// resized loader envelope or accept a serialized caller-constructed frame.
package(aea) void observeOracleFrame(const(ubyte)[] bytes, ref const Frame frame,
        ref const OracleResponseRole role, ref Result!OracleObservation output) @system nothrow @nogc
{
    OracleObservation observation;
    const status = inspect(bytes, frame, role, observation);
    if (status != OracleStatus.ok)
        fail(ErrKind.badState, status, output);
    else
        ok(observation, output);
}
