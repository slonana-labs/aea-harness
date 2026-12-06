module executable_rejection_test;

import aea.discovery;
import aea.detail_state;
import aea.executable;
import aea.executable_rejection;
import aea.hashing;
import aea.loader;
import aea.probe_record;
import aea.probe_state;
import aea.slonad;
import aea.state;
import host.elf : readLE;
import host.probe_lifecycle_fixtures;
import host.rejection_fixtures;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private bool failHash;
extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 hash;
    hash.start();
    foreach (i; 0 .. count)
        if (slices[i].length)
            hash.put(slices[i].data[0 .. slices[i].length]);
    output[0 .. 32] = hash.finish()[];
    return 0;
}

private RejectionRoles roles(ref const ProbeFixture f)
{
    RejectionRoles result;
    result.program[] = f.bytes[$ - 32 .. $];
    result.target = 3;
    result.data = f.count == 6 ? 5 : 255;
    return result;
}

int main()
{
    size_t checks;
    foreach (test; rejectionCases())
    {
        if (test.status != 0)
            continue;
        const before = test.input.bytes.dup;
        Frame frame;
        assert(decodeFrame(test.input.bytes, EnvelopeProfile.standard, frame) == DecodeStatus.ok);
        auto binding = roles(test.input);
        Result!RejectedExecutable rejected;
        observeRejectedExecutable(test.input.bytes, frame, binding, rejected);
        rejected.match!((SlonError _) { assert(false, test.name); }, (ref const RejectedExecutable observation) {
            assert(observation.reason == readLE(test.expected, test.input.offsets[2] + 456, 8));
            assert(validRejection(observation.code, observation.reason));
            Core core;
            DiscoveryState discovery;
            const c = test.input.offsets[0], d = test.input.offsets[1];
            assert(decodeCore(test.input.bytes[c .. c + 352], core) == StateStatus.ok);
            assert(decodeDiscovery(test.input.bytes[d .. d + 512], discovery) == DiscoveryStatus.ok);
            const old = discovery;
            BeginProbe begin;
            begin.code = observation.code;
            begin.rejection = observation.reason;
            begin.slot = 106;
            begin.rent = probeRent;
            begin.balance = test.input.prefunding;
            begin.payerBalance = 2_000_000;
            begin.maximumDebit = 200_000;
            begin.payer[] = 44;
            Result!(Plan!ProbeAttempt) result;
            beginProbe(core, discovery, begin, result);
            result.match!((SlonError _) { assert(false, test.name); }, (ref const Plan!ProbeAttempt plan) {
                assert(plan.effectCount == 3 && plan.effects[1] == Fx(FxTag.persistProbe, 1, 0));
                assert(plan.state.phase == AttemptPhase.incompatible);
                const expected = rejectionRecord(test.input, observation.reason);
                ubyte[1536] encoded;
                assert(encodeAttempt(plan.state, null, encoded[]) == AttemptStatus.ok);
                assert(encoded[] == expected);
                ProbeAttempt loaded;
                assert(decodeAttempt(encoded[], loaded) == AttemptStatus.ok && loaded == plan.state);
                DiscoveryState next;
                assert(probeDiscovery(discovery, loaded, next) == AttemptStatus.ok);
                ubyte[512] queue;
                assert(encodeDiscovery(next, queue[]) == DiscoveryStatus.ok);
                assert(queue[] == test.expected[d .. d + 512]);
                assert(canRunProbe(core, next, loaded, 107) == AttemptStatus.shape);
                BeginDetail detail;
                detail.funding = begin;
                Result!(Plan!ProbeAttempt) child;
                beginDetail(core, loaded, detail, child);
                assert(child.match!((SlonError e) => e.detail == 820,
                (ref const Plan!ProbeAttempt _) => false));
                DiscoveryState replay;
                assert(probeDiscovery(next, loaded, replay) != AttemptStatus.ok);
                foreach (size_t length; 0 .. 1536)
                {
                    assert(decodeAttempt(encoded[0 .. length], loaded) == AttemptStatus.shape);
                    assert(loaded == ProbeAttempt.init);
                    ++checks;
                }
                foreach (at; [20, 424, 446, 447, 449, 496, 511, 512, 1535])
                {
                    auto changed = encoded;
                    changed[at] ^= 128;
                    assert(decodeAttempt(changed[], loaded) == AttemptStatus.shape);
                    ++checks;
                }
            });
            assert(discovery == old);
        });
        failHash = true;
        observeRejectedExecutable(test.input.bytes, frame, binding, rejected);
        assert(rejected.match!((SlonError e) => e.detail == 805, (ref const RejectedExecutable _) => false));
        failHash = false;
        assert(test.input.bytes == before);
        ++checks;
    }
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        auto f = probeFixture(0, kind);
        Frame frame;
        assert(decodeFrame(f.bytes, EnvelopeProfile.standard, frame) == DecodeStatus.ok);
        auto binding = roles(f);
        Result!RejectedExecutable rejected;
        observeRejectedExecutable(f.bytes, frame, binding, rejected);
        assert(rejected.match!((SlonError e) => e.detail == 806, (ref const RejectedExecutable _) => false));
        ++checks;
    }
    writeln("PASS ", checks, " executable rejection observations, immutable plans and retained queue dispositions");
    return 0;
}
