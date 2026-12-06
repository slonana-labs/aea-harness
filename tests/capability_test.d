module capability_test;

import aea.capability;
import aea.capability_hash;
import aea.capability_record;
import aea.descriptor;
import aea.hashing;
import aea.json;
import aea.probe_record;
import aea.probe_state;
import aea.slonad;
import aea.state;
import host.capability_fixtures;
import host.descriptor_fixtures;
import host.probe_lifecycle_fixtures : probeRent;
import std.digest.sha : SHA256;
import std.stdio : writeln;

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    SHA256 hash;
    hash.start();
    foreach (i; 0 .. count)
        hash.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    const digest = hash.finish();
    output[0 .. 32] = digest[];
    return 0;
}

private size_t claimChecks()
{
    size_t checks;
    foreach (test; descriptorCases())
    {
        if (test.status != 0)
            continue;
        Result!JsonView parsed;
        parseJson(test.input, parsed);
        parsed.match!((SlonError _) { assert(false); }, (ref const JsonView view) {
            Result!ToolClaim normalized;
            normalizeTool(view, test.ordinal, normalized);
            normalized.match!((SlonError _) { assert(false); }, (ref const ToolClaim claim) {
                ubyte[1024] bytes;
                assert(encodeToolClaim(claim, bytes[]) == DescriptorStatus.ok);
                assert(bytes[] == canonicalClaim(test.output));
                ToolClaim restored;
                assert(decodeToolClaim(bytes[], restored) == DescriptorStatus.ok);
                ubyte[1024] encoded;
                assert(encodeToolClaim(restored, encoded[]) == DescriptorStatus.ok && encoded[] == bytes[]);
                ++checks;
            });
        });
    }
    const schema = capabilitySamples()[0].schema;
    foreach (size_t length; 0 .. 1024)
    {
        ToolClaim restored;
        assert(decodeToolClaim(schema[0 .. length], restored) == DescriptorStatus.shape);
        assert(restored.nameSize == 0);
        ++checks;
    }
    foreach (at; [0, 8, 9, 12, 15, 16, 18, 19, 22, 23, 32, 1023])
    {
        auto changed = schema.dup;
        changed[at] ^= 128;
        ToolClaim restored;
        assert(decodeToolClaim(changed, restored) != DescriptorStatus.ok);
        assert(restored.nameSize == 0);
        ++checks;
    }
    return checks;
}

private size_t recordChecks()
{
    size_t checks;
    foreach (sample; capabilitySamples())
    {
        auto f = capabilityFixture(sample.json);
        const expected = capabilityRecord(f, sample);
        CapabilityMeta meta;
        ToolClaim claim;
        assert(decodeCapability(expected, meta, claim) == CapabilityStatus.ok);
        assert(verifyCapabilityHashes(meta, claim));
        ubyte[1536] encoded;
        assert(encodeCapability(meta, claim, encoded[]) == CapabilityStatus.ok);
        assert(encoded[] == expected);
        Core core;
        ProbeAttempt parent, detail;
        assert(decodeCore(f.bytes[f.offsets[0] .. f.offsets[0] + 352], core) == StateStatus.ok);
        assert(decodeAttempt(f.bytes[f.offsets[1] .. f.offsets[1] + 1536], parent) == AttemptStatus
                .ok);
        assert(decodeAttempt(f.bytes[f.offsets[3] .. f.offsets[3] + 1536], detail) == AttemptStatus
                .ok);
        AdmissionInput observed;
        observed.listAccount = meta.listAccount;
        observed.detailAccount = meta.detailAccount;
        observed.payer = meta.payer;
        observed.id = meta.id;
        observed.schema = meta.schema;
        observed.assessment = meta.assessment;
        observed.slot = 110;
        observed.rent = probeRent;
        observed.payerBalance = 2_000_000;
        observed.maximumDebit = 200_000;
        Result!(Plan!CapabilityMeta) result;
        admitCapability(core, parent, detail, observed, result);
        result.match!((SlonError _) { assert(false); }, (ref const Plan!CapabilityMeta plan) {
            assert(plan.state == meta && plan.effectCount == 2);
            assert(plan.effects[0] == Fx(FxTag.provisionAccount, 2, probeRent));
            assert(plan.effects[1] == Fx(FxTag.persistCapability, 1, 0));
        });
        meta.schema[0] ^= 1;
        assert(!verifyCapabilityHashes(meta, claim));
        ++checks;
    }
    const sample = capabilitySamples()[0];
    const f = capabilityFixture(sample.json);
    const bytes = capabilityRecord(f, sample);
    foreach (size_t length; 0 .. 1536)
    {
        CapabilityMeta meta;
        ToolClaim claim;
        assert(decodeCapability(bytes[0 .. length], meta, claim) == CapabilityStatus.shape);
        assert(meta == CapabilityMeta.init && claim.nameSize == 0);
        ++checks;
    }
    foreach (at; [0, 9, 10, 60, 432, 433, 434, 436, 438, 440, 463, 496, 511, 512, 1535])
    {
        auto changed = bytes.dup;
        changed[at] ^= 128;
        CapabilityMeta meta;
        ToolClaim claim;
        assert(decodeCapability(changed, meta, claim) != CapabilityStatus.ok);
        assert(meta == CapabilityMeta.init && claim.nameSize == 0);
        ++checks;
    }
    return checks;
}

int main()
{
    writeln("PASS ", claimChecks() + recordChecks(), " canonical claim and capability admission checks");
    return 0;
}
