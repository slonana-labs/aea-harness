module oracle_test;

import aea.hashing;
import aea.loader;
import aea.oracle_response;
import aea.protocol;
import aea.slonad;
import host.oracle_fixtures;
import host.elf : readLE;
import probes.oracle_entry : oracleQuery;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private size_t hashes, failAt;
extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    return 0;
}

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    ++hashes;
    if (hashes == failAt)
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

int main()
{
    size_t checks;
    foreach (test; oracleCases())
    {
        hashes = 0;
        failAt = test.failAt;
        auto before = test.input.dup;
        ubyte[88] output;
        output[] = 77;
        const status = oracleQuery(test.input, output[]);
        assert(status == test.status, test.name);
        assert(hashes == test.hashes, test.name);
        if (status == 0)
            assert(output[] == test.output, test.name);
        else
            foreach (b; output)
                assert(b == 77);
        assert(test.input == before);
        ++checks;
    }
    failAt = 0;
    auto fixture = oracleFixture(16_384, 16_384, true);
    OracleExpectation expected;
    assert(decodeOracle(fixture.request, expected.request) == WireStatus.ok);
    expected.payer[] = 8;
    expected.createdSlot = 100;
    expected.observedSlot = 150;
    expected.deadline = 200;
    Result!OracleObservation result;
    auto valid = oracleEnvelope(fixture);
    observeOracle(valid, 0, expected, result);
    assert(result.match!((SlonError _) => false, (ref const OracleObservation value) {
            return value.disposition == OracleDisposition.ready && value.body == fixture.record[$ - 16_384 .. $];
        }));
    foreach (length; 0 .. fixture.record.length)
    {
        auto shorter = fixture;
        shorter.record = fixture.record[0 .. length];
        auto bytes = oracleEnvelope(shorter);
        observeOracle(bytes, 0, expected, result);
        assert(result.match!((SlonError e) => e.detail == 960, (ref const OracleObservation _) => false));
        ++checks;
    }
    writeln("PASS ", checks, " oracle response authentication, outcomes, hashes and truncations");
    return 0;
}
