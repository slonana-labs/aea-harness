module discovery_test;

import aea.discovery;
import aea.registry;
import aea.slonad;
import aea.state;
import host.discovery_fixtures;
import host.elf : readLE;
import std.stdio : writeln;

int main()
{
    size_t checks;
    auto fixture = discoveryFixture();
    const at = fixture.offsets[1];
    auto canonical = fixture.bytes[at .. at + 512].dup;
    DiscoveryState state;
    assert(decodeDiscovery(canonical, state) == DiscoveryStatus.ok);
    ubyte[512] encoded;
    assert(encodeDiscovery(state, encoded[]) == DiscoveryStatus.ok);
    assert(encoded[] == canonical);
    ++checks;
    foreach (size_t length; 0 .. 512)
    {
        DiscoveryState decoded = state;
        assert(decodeDiscovery(canonical[0 .. length], decoded) == DiscoveryStatus.shape);
        assert(decoded == DiscoveryState.init);
        encoded[] = 165;
        assert(encodeDiscovery(state, encoded[0 .. length]) == DiscoveryStatus.shape);
        foreach (value; encoded)
            assert(value == 165);
        ++checks;
    }
    foreach (offset; [
        0UL, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 60, 63, 146, 151, 168, 175, 212, 495, 496, 511
    ])
    {
        auto corrupted = canonical.dup;
        corrupted[offset] ^= 128;
        DiscoveryState decoded = state;
        assert(decodeDiscovery(corrupted, decoded) == DiscoveryStatus.shape);
        assert(decoded == DiscoveryState.init);
        ++checks;
    }
    foreach (tag; 1 .. 256)
    {
        auto corrupted = canonical.dup;
        corrupted[144] = cast(ubyte) tag;
        DiscoveryState decoded;
        assert(decodeDiscovery(corrupted, decoded) == DiscoveryStatus.shape);
        ++checks;
    }
    Core core;
    assert(decodeCore(fixture.bytes[fixture.offsets[0] .. fixture.offsets[0] + 352], core) == StateStatus
            .ok);
    DiscoveryObservation observed;
    const page = fixture.offsets[2];
    observed.page.key[] = fixture.bytes[page - 80 .. page - 48];
    observed.page.owner[] = fixture.bytes[page - 48 .. page - 16];
    observed.page.data = fixture.bytes[page .. page + cast(size_t) readLE(fixture.bytes, page - 8, 8)];
    observed.slot = 105;
    Result!(Plan!DiscoveryState) result;
    const before = state;
    discoveryHandler(core, state, observed, result);
    result.match!((SlonError _) { assert(false, "discovery rejected"); }, (ref const Plan!DiscoveryState plan) {
        assert(plan.effectCount == 1 && plan.effects[0].tag == FxTag.persistDiscovery);
        assert(encodeDiscovery(plan.state, encoded[]) == DiscoveryStatus.ok);
        const expected = scannedExpected(fixture);
        assert(encoded[] == expected[at .. at + 512]);
        state = plan.state;
    });
    assert(before.revision == 1 && before.queued == 0);
    ++checks;
    foreach (tag; 2 .. 256)
    {
        observed.op = cast(DiscoveryOp) tag;
        discoveryHandler(core, before, observed, result);
        assert(result.match!((SlonError error) => error.detail == DiscoveryStatus.shape,
                (ref const Plan!DiscoveryState _) => false));
        ++checks;
    }
    observed.op = DiscoveryOp.scan;
    observed.slot = 125;
    const pending = state;
    discoveryHandler(core, state, observed, result);
    assert(result.match!((SlonError error) => error.detail == DiscoveryStatus.busy,
            (ref const Plan!DiscoveryState _) => false));
    assert(state == pending);
    ++checks;
    writeln("PASS ", checks, " durable discovery codec and pure-handler checks");
    return 0;
}
