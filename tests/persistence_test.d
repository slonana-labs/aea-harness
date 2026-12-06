module persistence_test;

import aea.persistence;
import aea.hashing;
import host.persistence_fixtures;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private ulong slot;
private size_t hashes, failHash;
private bool failClock;

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc
{
    output[0 .. 40] = 0;
    foreach (size_t i; 0 .. 8)
        output[i] = cast(ubyte)(slot >> (8 * i));
    return failClock ? 1 : 0;
}

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    ++hashes;
    if (hashes == failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 digest;
    digest.start();
    foreach (size_t i; 0 .. cast(size_t) count)
        digest.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    const result = digest.finish();
    output[0 .. 32] = result[];
    return 0;
}

int main()
{
    auto cases = persistenceCases();
    foreach (test; cases)
    {
        auto input = test.input.dup;
        slot = test.slot;
        hashes = 0;
        failHash = test.hashFailure;
        failClock = test.clockFailure;
        assert(runPersistedInstruction(input) == test.status, test.name);
        assert(input == test.expected, test.name ~ " full account postimage");
    }
    writeln("PASS ", cases.length,
            " account persistence cases; authority, revisions, clock, receipts and no writes on error");
    return 0;
}
