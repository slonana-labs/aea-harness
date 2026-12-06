/// Canonical retained probe account: 512-byte header plus bounded original reply.
module aea.probe_record;

import aea.bytes;
import aea.executable;
import aea.probe_state;
import aea.state : allZero;

@safe pure nothrow @nogc:

private ulong get(size_t width)(const(ubyte)[] bytes, size_t offset)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private void put(size_t width)(ubyte[] bytes, size_t offset, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[offset + i] = cast(ubyte)(value >> (8 * i));
}

private void header(ref const ProbeAttempt state, ref ubyte[512] bytes)
{
    bytes[] = 0;
    static foreach (i, ch; "AEAHARN2")
        bytes[i] = ch;
    bytes[8] = 1;
    bytes[10] = 7;
    bytes[12] = 64;
    put!4(bytes[], 16, attemptBytes - 64);
    put!8(bytes[], 20, state.revision);
    copyBytes(state.agent[], bytes[28 .. 60]);
    static foreach (i, name; ["program", "loader", "programData", "authority", "digest"])
        copyBytes(__traits(getMember, state.code, name)[], bytes[64 + i * 32 .. 96 + i * 32]);
    copyBytes(state.policyHash[], bytes[224 .. 256]);
    copyBytes(state.page[], bytes[256 .. 288]);
    copyBytes(state.responseHash[], bytes[288 .. 320]);
    copyBytes(state.parentHash[], bytes[320 .. 352]);
    static foreach (i, name; [
        "nonce", "policyEpoch", "coreRevision", "discoveryRevision", "generation",
        "preparedSlot", "deadline", "finishedSlot", "debit"
    ])
        put!8(bytes[], 352 + i * 8, __traits(getMember, state, name));
    put!8(bytes[], 424, state.code.upgradeSlot);
    put!4(bytes[], 432, state.code.programBytes);
    put!4(bytes[], 436, state.code.dataBytes);
    put!4(bytes[], 440, state.position);
    put!2(bytes[], 444, state.responseLength);
    bytes[446] = state.code.kind;
    bytes[447] = state.code.authorityPresent;
    bytes[448] = state.phase;
    put!8(bytes[], 456, state.transportCode);
    copyBytes(state.payer[], bytes[464 .. 496]);
    bytes[496] = state.method;
    bytes[497] = state.opcode;
    bytes[498] = state.ordinal;
}

/// Supports overlapping reply/output by staging the reply before any write.
AttemptStatus encodeAttempt(ref const ProbeAttempt state, const(ubyte)[] reply, ubyte[] output)
{
    if (output.length != attemptBytes || reply.length != state.responseLength)
        return AttemptStatus.shape;
    const status = validateAttempt(state);
    if (status != AttemptStatus.ok)
        return status;
    ubyte[512] encoded;
    header(state, encoded);
    ubyte[1024] staged = void;
    copyBytes(reply, staged[]);
    copyBytes(encoded[], output[0 .. 512]);
    output[512 .. 1536] = 0;
    copyBytes(staged[0 .. reply.length], output[512 .. $]);
    return AttemptStatus.ok;
}

/// Structural/canonical validation. The enclosing interpreter authenticates
/// owner/PDA identity and verifies responseHash before treating bytes as evidence.
AttemptStatus decodeAttempt(const(ubyte)[] bytes, ref ProbeAttempt output)
{
    output = ProbeAttempt.init;
    if (bytes.length != attemptBytes || bytes[447] > 1)
        return AttemptStatus.shape;
    ProbeAttempt state;
    state.revision = get!8(bytes, 20);
    copyBytes(bytes[28 .. 60], state.agent[]);
    static foreach (i, name; ["program", "loader", "programData", "authority", "digest"])
        copyBytes(bytes[64 + i * 32 .. 96 + i * 32], __traits(getMember, state.code, name)[]);
    copyBytes(bytes[224 .. 256], state.policyHash[]);
    copyBytes(bytes[256 .. 288], state.page[]);
    copyBytes(bytes[288 .. 320], state.responseHash[]);
    copyBytes(bytes[320 .. 352], state.parentHash[]);
    static foreach (i, name; [
        "nonce", "policyEpoch", "coreRevision", "discoveryRevision", "generation",
        "preparedSlot", "deadline", "finishedSlot", "debit"
    ])
        __traits(getMember, state, name) = get!8(bytes, 352 + i * 8);
    state.code.upgradeSlot = get!8(bytes, 424);
    state.code.programBytes = cast(uint) get!4(bytes, 432);
    state.code.dataBytes = cast(uint) get!4(bytes, 436);
    state.position = cast(uint) get!4(bytes, 440);
    state.responseLength = cast(ushort) get!2(bytes, 444);
    state.code.kind = cast(LoaderKind) bytes[446];
    state.code.authorityPresent = bytes[447] != 0;
    state.phase = cast(AttemptPhase) bytes[448];
    state.transportCode = get!8(bytes, 456);
    copyBytes(bytes[464 .. 496], state.payer[]);
    state.method = bytes[496];
    state.opcode = bytes[497];
    state.ordinal = bytes[498];
    const status = validateAttempt(state);
    if (status != AttemptStatus.ok)
        return status;
    ubyte[512] canonical;
    header(state, canonical);
    if (!equalBytes(bytes[0 .. 512], canonical[]))
        return AttemptStatus.shape;
    if (!allZero(bytes[512 + state.responseLength .. 1536]))
        return AttemptStatus.shape;
    output = state;
    return AttemptStatus.ok;
}
