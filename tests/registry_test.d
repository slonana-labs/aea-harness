module aea.registry_test;

import aea.registry;
import aea.registry_input;
import host.registry_fixtures;
import std.stdio : writeln;
import std.conv : to;

void main()
{
    const cases = registryCases();
    foreach (test; cases)
    {
        auto before = test.input.dup;
        ubyte[registryOutputBytes] output;
        output[] = 165;
        size_t length = 99;
        const status = readRegistryEnvelope(test.input, output, length);
        assert(status == test.status, test.name ~ ": " ~ to!string(status));
        assert(length == test.output.length && output[0 .. length] == test.output, test.name);
        foreach (value; output[length .. $])
            assert(value == 0, "unused output must be cleared");
        assert(test.input == before, "read-only boundary");
    }
    RegistryAccount account;
    account.key[] = 71;
    account.owner = registryKey;
    RegistryEntry entry;
    account.data = null;
    assert(decodeRegistryEntry(account, entry) == RegistryStatus.shape);
    account.data = registryListing();
    assert(decodeRegistryEntry(account, entry) == RegistryStatus.ok);
    account.data = null;
    assert(decodeRegistryEntry(account, entry) == RegistryStatus.shape);
    assert(entry == RegistryEntry.init, "no stale listing after failure");
    writeln("PASS ", cases.length, " registry envelope cases and cleared-entry failure checks");
}
