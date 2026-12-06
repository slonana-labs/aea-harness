/// Schema and instance-scoped capability identity commitments.
module aea.capability_hash;

import aea.bytes;
import aea.capability;
import aea.descriptor;
import aea.hashing;

bool claimDigest(ref const ToolClaim claim, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[1024] encoded = void;
    if (encodeToolClaim(claim, encoded[]) != DescriptorStatus.ok)
        return false;
    ubyte[16] domain;
    static foreach (i, ch; "AEA-H2-SCHEMA1")
        domain[i] = ch;
    const input = HashInput(domain[], encoded[], null);
    return hashParts(input, output);
}

struct CapabilityIdentity
{
    ubyte[32] agent, target, code, schema;
}

bool capabilityDigest(ref const CapabilityIdentity identity, ref const ToolClaim claim,
        ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[112] prefix;
    static foreach (i, ch; "AEA-H2-CAP1")
        prefix[i] = ch;
    copyBytes(identity.agent[], prefix[16 .. 48]);
    copyBytes(identity.target[], prefix[48 .. 80]);
    copyBytes(identity.code[], prefix[80 .. 112]);
    ubyte[16] name;
    if (!claim.name(name[]) || claim.nameSize == 0 || claim.nameSize > 16)
        return false;
    const input = HashInput(prefix[], identity.schema[], name[0 .. claim.nameSize]);
    return hashParts(input, output);
}

bool verifyCapabilityHashes(ref const CapabilityMeta state, ref const ToolClaim claim) @system nothrow @nogc
{
    ubyte[32] schema, identityHash;
    if (!claimDigest(claim, schema) || !equalBytes(schema[], state.schema[]))
        return false;
    const fields = CapabilityIdentity(state.agent, state.target, state.code, schema);
    return capabilityDigest(fields, claim, identityHash) && equalBytes(identityHash[], state.id[]);
}
