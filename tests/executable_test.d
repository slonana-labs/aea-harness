module executable_test;

import aea.executable;
import aea.hashing;
import aea.slonad;
import host.executable_fixtures;
import probes.executable_entry : executableQuery;
import std.digest.sha : SHA256;
import std.stdio : writeln;
import std.conv : to;

private size_t hashes;
private bool failHash;

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    ++hashes;
    if (failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 hash;
    hash.start();
    foreach (i; 0 .. 3)
        hash.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    const digest = hash.finish();
    output[0 .. 32] = digest[];
    return 0;
}

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "native identity tests do not publish");
}

private size_t resultReplacement()
{
    auto fixture = codeFixture();
    auto bytes = codeEnvelope(fixture);
    Result!ExecutableView parsed;
    Result!CodeIdentity pin;
    inspectExecutable(bytes, 0, 1, parsed);
    parsed.match!((SlonError e) { assert(false, to!string(e.detail)); }, (ref const ExecutableView view) {
        pinExecutable(view, pin);
    });
    assert(pin.match!((SlonError e) => false, (ref const CodeIdentity c) => c.program[0] == 8));
    ExecutableView empty;
    pinExecutable(empty, pin);
    assert(pin.match!((SlonError e) => e.detail == 800, (ref const CodeIdentity c) => false));
    inspectExecutable(bytes, 255, 1, parsed);
    assert(parsed.match!((SlonError e) => e.detail == 801, (ref const ExecutableView v) => false));
    return 3;
}

int main()
{
    size_t checks;
    foreach (test; executableCases())
    {
        hashes = 0;
        failHash = test.hashFailure;
        const before = test.input.dup;
        ubyte[194] output;
        output[] = 165;
        const status = executableQuery(test.input, output[1 .. 193]);
        assert(status == test.status, test.name ~ ": " ~ to!string(status));
        assert(hashes == test.hashes, test.name ~ ": hash count");
        if (status == 0)
            assert(output[1 .. 193] == test.output, test.name ~ ": commitment");
        else
            foreach (ch; output)
                assert(ch == 165, test.name ~ ": failure preservation");
        assert(output[0] == 165 && output[193] == 165);
        assert(test.input == before);
        ++checks;
    }
    failHash = false;
    checks += resultReplacement();
    writeln("PASS ", checks, " executable identity checks; content commitments confer no authority");
    return 0;
}
