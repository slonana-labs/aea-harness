/// Canonical capability account: authenticated metadata and owned typed claim bytes.
module aea.capability_record;

import aea.bytes;
import aea.capability;
import aea.descriptor;
import aea.slonad;

@safe pure nothrow @nogc:

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ulong get(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private enum string[] keys = [
    "target", "code", "policy", "listHash", "detailHash",
    "listAccount", "detailAccount", "payer", "id", "page"
];
private enum string[] numbers = [
    "nonce", "policyEpoch", "coreRevision", "admittedSlot", "expiry", "debit"
];

private void header(ref const CapabilityMeta state, ref ubyte[512] output)
{
    output[] = 0;
    static foreach (i, ch; "AEAHARN2")
        output[i] = ch;
    output[8] = 1;
    output[10] = 8;
    output[12] = 64;
    put!4(output[], 16, capabilityBytes - 64);
    put!8(output[], 20, state.revision);
    copyBytes(state.agent[], output[28 .. 60]);
    static foreach (i, name; keys)
        copyBytes(__traits(getMember, state, name)[], output[64 + 32 * i .. 96 + 32 * i]);
    static foreach (i, name; numbers)
        put!8(output[], 384 + i * 8, __traits(getMember, state, name));
    output[432] = state.assessment.access;
    put!2(output[], 434, state.assessment.requirements);
    put!2(output[], 436, state.assessment.argumentBytes);
    put!2(output[], 438, state.assessment.returnBytes);
    copyBytes(state.schema[], output[464 .. 496]);
}

private bool matchesAssessment(ref const ToolClaim claim, ref const ClaimAssessment expected)
{
    DetailReference reference;
    reference.length = cast(ubyte) claim.nameSize;
    reference.opcode = claim.walletOpcode;
    claim.name(reference.name[]);
    Result!ClaimAssessment result;
    assessClaim(reference, claim, result);
    return result.match!((SlonError _) => false,
            (ref const ClaimAssessment actual) => actual == expected);
}

CapabilityStatus encodeCapability(ref const CapabilityMeta state, ref const ToolClaim claim, ubyte[] output)
{
    if (output.length != capabilityBytes || validateCapability(state) != CapabilityStatus.ok)
        return CapabilityStatus.shape;
    if (!matchesAssessment(claim, state.assessment))
        return CapabilityStatus.shape;
    ubyte[1024] schema = void;
    if (encodeToolClaim(claim, schema[]) != DescriptorStatus.ok)
        return CapabilityStatus.shape;
    ubyte[512] encoded;
    header(state, encoded);
    copyBytes(encoded[], output[0 .. 512]);
    copyBytes(schema[], output[512 .. $]);
    return CapabilityStatus.ok;
}

/// Structural decoding; owner/PDA and schema/identity hashes are runtime checks.
CapabilityStatus decodeCapability(const(ubyte)[] bytes, ref CapabilityMeta output, ref ToolClaim claim)
{
    output = CapabilityMeta.init;
    claim = ToolClaim.init;
    if (bytes.length != capabilityBytes)
        return CapabilityStatus.shape;
    CapabilityMeta state;
    state.revision = get!8(bytes, 20);
    copyBytes(bytes[28 .. 60], state.agent[]);
    static foreach (i, name; keys)
        copyBytes(bytes[64 + 32 * i .. 96 + 32 * i], __traits(getMember, state, name)[]);
    static foreach (i, name; numbers)
        __traits(getMember, state, name) = get!8(bytes, 384 + i * 8);
    state.assessment.access = cast(CapabilityAccess) bytes[432];
    state.assessment.requirements = cast(ushort) get!2(bytes, 434);
    state.assessment.argumentBytes = cast(ushort) get!2(bytes, 436);
    state.assessment.returnBytes = cast(ushort) get!2(bytes, 438);
    copyBytes(bytes[464 .. 496], state.schema[]);
    if (validateCapability(state) != CapabilityStatus.ok)
        return CapabilityStatus.shape;
    ubyte[512] canonical;
    header(state, canonical);
    if (!equalBytes(canonical[], bytes[0 .. 512]))
        return CapabilityStatus.shape;
    ToolClaim parsed;
    if (decodeToolClaim(bytes[512 .. $], parsed) != DescriptorStatus.ok)
        return CapabilityStatus.shape;
    if (!matchesAssessment(parsed, state.assessment))
        return CapabilityStatus.shape;
    output = state;
    claim = parsed;
    return CapabilityStatus.ok;
}
