module probe_lifecycle_test;

import aea.discovery;
import aea.executable;
import aea.probe_record;
import aea.probe_state;
import aea.slonad;
import aea.state;
import host.probe_lifecycle_fixtures;
import std.stdio : writeln;

int main()
{
    size_t checks;
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        auto fixture = probeFixture(1, kind);
        const record = preparedRecord(kind);
        ProbeAttempt attempt;
        assert(decodeAttempt(record, attempt) == AttemptStatus.ok);
        ubyte[1536] output;
        assert(encodeAttempt(attempt, null, output[]) == AttemptStatus.ok && output[] == record);
        Core core;
        DiscoveryState discovery;
        assert(decodeCore(fixture.bytes[fixture.offsets[0] .. fixture.offsets[0] + 352], core) == StateStatus
                .ok);
        const discoveryBytes = fixture.bytes[fixture.offsets[1] .. fixture.offsets[1] + 512];
        assert(decodeDiscovery(discoveryBytes, discovery) == DiscoveryStatus.ok);
        assert(canRunProbe(core, discovery, attempt, 106) == AttemptStatus.deadline);
        assert(canRunProbe(core, discovery, attempt, 107) == AttemptStatus.ok);
        assert(canRunProbe(core, discovery, attempt, 1001) == AttemptStatus.deadline);
        ProbeObservation observed;
        observed.slot = 1001;
        observed.timeout = true;
        Result!(Plan!ProbeAttempt) result;
        finishProbe(core, discovery, attempt, observed, result);
        result.match!((SlonError _) { assert(false); }, (ref const Plan!ProbeAttempt plan) {
            assert(plan.state.phase == AttemptPhase.unresolved && plan.state.revision == 2);
            assert(plan.effectCount == 2);
        });
        foreach (size_t length; 0 .. 1536)
        {
            ProbeAttempt invalid;
            assert(decodeAttempt(record[0 .. length], invalid) == AttemptStatus.shape);
            assert(invalid == ProbeAttempt.init);
            ++checks;
        }
        foreach (index; [0, 8, 10, 60, 320, 351, 449, 455, 496, 511, 512, 1535])
        {
            auto changed = record.dup;
            changed[index] ^= 128;
            ProbeAttempt invalid;
            assert(decodeAttempt(changed, invalid) == AttemptStatus.shape);
            ++checks;
        }
        ++checks;
    }
    writeln("PASS ", checks, " durable probe state/record checks");
    return 0;
}
