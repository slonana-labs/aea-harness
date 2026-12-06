/// Canonical retained oracle intent: 576-byte metadata and bounded request wire.
module aea.oracle_intent_record;

import aea.bytes;
import aea.oracle_intent;
import aea.oracle_response : OracleDisposition;
import aea.state : allZero;
import aea.decision_format;

@safe pure nothrow @nogc:

private enum string[] keys = [
    "journal", "purse", "response", "policy", "profile",
    "candidates", "requestHash", "intentHash", "id", "bodyHash", "fulfiller"
];
private enum string[] numbers = [
    "sequence", "policyEpoch", "preparedSlot", "earliestSlot",
    "deadlineSlot", "requestedSlot", "closedSlot", "fulfilledSlot", "storageDebit",
    "responseRent", "registryTopup", "requestDebit", "closeRefund", "purseOpeningBalance",
    "purseClosingBalance", "purseFunding"
];

private ulong get(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

package(aea) void oracleIntentHeaderBytes(ref const OracleIntent state, ref ubyte[oracleIntentHeader] output)
{
    output[] = 0;
    static foreach (i, ch; "AEAHARN2")
        output[i] = ch;
    output[8] = 3;
    output[10] = 9;
    output[12] = 64;
    put!4(output[], 16, oracleIntentBytes - 64);
    put!8(output[], 20, state.revision);
    copyBytes(state.agent[], output[28 .. 60]);
    static foreach (i, name; keys)
        copyBytes(__traits(getMember, state, name)[], output[64 + i * 32 .. 96 + i * 32]);
    static foreach (i, name; numbers)
        put!8(output[], 416 + i * 8, __traits(getMember, state, name));
    output[544] = state.phase;
    output[545] = state.disposition;
    output[546] = state.outcome;
    output[547] = state.decisionFormat;
    put!2(output[], 548, state.httpStatus);
    put!2(output[], 550, state.requestLength);
    put!4(output[], 552, state.received);
    put!4(output[], 556, state.total);
    put!8(output[], 560, state.maximumDecisionDebit);
    output[568] = state.decisionPermission;
}

private bool overlaps(const(ubyte)[] a, const(ubyte)[] b) @trusted
{
    if (a.length == 0 || b.length == 0)
        return false;
    const x = cast(size_t) a.ptr, y = cast(size_t) b.ptr;
    return x <= y ? y - x < a.length : x - y < b.length;
}

pragma(inline, false)
private void zeroChunk(ubyte[] bytes)
{
    ubyte[512] zero;
    copyBytes(zero[], bytes);
}

/// Large borrowed wire cannot be staged in a single SBF stack frame. Reject
/// source/output overlap before writing; encoding uses separate scratch/account storage.
OracleIntentStatus encodeOracleIntent(ref const OracleIntent state, const(ubyte)[] wire, ubyte[] output)
{
    if (output.length != oracleIntentBytes)
        return OracleIntentStatus.shape;
    const status = validateOracleIntent(state, wire);
    if (status != OracleIntentStatus.ok)
        return status;
    if (overlaps(wire, output))
        return OracleIntentStatus.overlap;
    ubyte[oracleIntentHeader] header;
    oracleIntentHeaderBytes(state, header);
    foreach (i; 0 .. oracleIntentBytes / 512)
        zeroChunk(output[i * 512 .. (i + 1) * 512]);
    copyBytes(header[], output[0 .. oracleIntentHeader]);
    copyBytes(wire, output[oracleIntentHeader .. oracleIntentHeader + wire.length]);
    return OracleIntentStatus.ok;
}

/// Structural validation only; the separate authenticator checks commitments.
OracleIntentStatus decodeOracleIntent(const(ubyte)[] bytes, ref OracleIntentView output)
{
    output = OracleIntentView.init;
    if (bytes.length != oracleIntentBytes)
        return OracleIntentStatus.shape;
    OracleIntent state;
    state.revision = get!8(bytes, 20);
    copyBytes(bytes[28 .. 60], state.agent[]);
    static foreach (i, name; keys)
        copyBytes(bytes[64 + i * 32 .. 96 + i * 32], __traits(getMember, state, name)[]);
    static foreach (i, name; numbers)
        __traits(getMember, state, name) = get!8(bytes, 416 + i * 8);
    state.phase = cast(OracleIntentPhase) bytes[544];
    state.disposition = cast(OracleDisposition) bytes[545];
    state.outcome = bytes[546];
    state.decisionFormat = cast(DecisionFormat) bytes[547];
    state.httpStatus = cast(ushort) get!2(bytes, 548);
    state.requestLength = cast(ushort) get!2(bytes, 550);
    state.received = cast(uint) get!4(bytes, 552);
    state.total = cast(uint) get!4(bytes, 556);
    state.maximumDecisionDebit = get!8(bytes, 560);
    state.decisionPermission = cast(DecisionPermission) bytes[568];
    if (state.requestLength > oracleWireLimit)
        return OracleIntentStatus.shape;
    const wire = bytes[oracleIntentHeader .. oracleIntentHeader + state.requestLength];
    const status = validateOracleIntent(state, wire);
    if (status != OracleIntentStatus.ok)
        return status;
    ubyte[oracleIntentHeader] canonical;
    oracleIntentHeaderBytes(state, canonical);
    if (!equalBytes(bytes[0 .. oracleIntentHeader], canonical[]))
        return OracleIntentStatus.shape;
    if (!allZero(bytes[oracleIntentHeader + state.requestLength .. $]))
        return OracleIntentStatus.shape;
    output.state = state;
    output.wire = wire;
    return OracleIntentStatus.ok;
}

private bool legalTransition(ref const OracleIntent before, ref const OracleIntent next)
{
    if (before.phase > OracleIntentPhase.abandoned || next.revision != before.revision + 1)
        return false;
    final switch (before.phase)
    {
    case OracleIntentPhase.invalid:
    case OracleIntentPhase.closed:
    case OracleIntentPhase.abandoned:
        return false;
    case OracleIntentPhase.prepared:
        return next.phase == OracleIntentPhase.pending || next.phase == OracleIntentPhase.abandoned;
    case OracleIntentPhase.pending:
        return next.phase == OracleIntentPhase.closed;
    }
}

private bool immutableHeader(const(ubyte)[] before, const(ubyte)[] next)
{
    if (before[568] != next[568])
        return false;
    if (before[547] != next[547] || !equalBytes(before[560 .. 568], next[560 .. 568]))
        return false;
    if (!equalBytes(before[28 .. 352], next[28 .. 352]))
        return false;
    if (!equalBytes(before[416 .. 456], next[416 .. 456]))
        return false;
    if (!equalBytes(before[480 .. 488], next[480 .. 488])
            || !equalBytes(before[550 .. 552], next[550 .. 552]))
        return false;
    if (before[544] != OracleIntentPhase.pending)
        return true;
    // Closing cannot rewrite the previously committed Request or funding facts.
    static foreach (range; [[456, 464], [488, 512], [520, 528], [536, 544]])
        if (!equalBytes(before[range[0] .. range[1]], next[range[0] .. range[1]]))
            return false;
    return true;
}

/// Update an existing account without copying its large request onto the stack.
/// The caller owns its authentication boundary; reauthenticate after any CPI.
/// All checks precede the single header write. Payload and zero tail are preserved.
OracleIntentStatus rewriteOracleIntent(ref const OracleIntentView before,
        ref const OracleIntent next, ubyte[] record)
{
    const valid = validateOracleIntent(before.state, before.wire);
    if (valid != OracleIntentStatus.ok || record.length != oracleIntentBytes)
        return OracleIntentStatus.shape;
    if (!legalTransition(before.state, next))
        return OracleIntentStatus.phase;
    const checked = validateOracleIntent(next, before.wire);
    if (checked != OracleIntentStatus.ok)
        return checked;
    ubyte[oracleIntentHeader] oldHeader, newHeader;
    oracleIntentHeaderBytes(before.state, oldHeader);
    oracleIntentHeaderBytes(next, newHeader);
    if (!equalBytes(record[0 .. oracleIntentHeader], oldHeader[]))
        return OracleIntentStatus.binding;
    if (!immutableHeader(oldHeader[], newHeader[]))
        return OracleIntentStatus.commitment;
    const end = oracleIntentHeader + before.wire.length;
    if (!equalBytes(before.wire, record[oracleIntentHeader .. end]) || !allZero(record[end .. $]))
        return OracleIntentStatus.commitment;
    copyBytes(newHeader[], record[0 .. oracleIntentHeader]);
    return OracleIntentStatus.ok;
}
