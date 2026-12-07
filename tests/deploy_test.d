module deploy_test;

import host.deploy;
import std.stdio : writeln;

void main()
{
    // Slonana's observed schedule: 70 lamports for each byte plus a 128-byte account header.
    ulong delegate(ulong) rent = bytes => (bytes + 128) * 70;
    const kernel = Artifact("kernel", "aa", 1_194_000, 1_194_000);
    assert(accountBytes(kernel) == [1_194_037, 1_194_045, 36, 256]);
    assert(signatures(kernel) == 1327 + 4);
    assert(signatures(Artifact("one", "", 900, 900)) == 5);
    assert(signatures(Artifact("two", "", 901, 901)) == 6);

    const cost = artifactCost(kernel, rent, 50);
    // These three match live getMinimumBalanceForRentExemption answers for the same sizes.
    assert(cost["uploadBufferRent"].get!ulong == 83_591_550);
    assert(cost["programDataRent"].get!ulong == 83_592_110);
    assert(cost["programRent"].get!ulong == 11_480);
    assert(cost["registryEntryRent"].get!ulong == 26_880);
    assert(cost["fees"].get!ulong == 1331 * 50);
    const each = 83_591_550UL + 83_592_110 + 11_480 + 26_880 + 1331 * 50;
    assert(cost["lamports"].get!ulong == each);

    const harness = Artifact("harness", "bb", 4_982_344, 2 * 4_982_344);
    const both = [kernel, harness];
    const short_ = fundingPlan(both.dup, rent, 50, 1000);
    const need = short_["requiredLamports"].get!ulong;
    assert(need == each + artifactCost(harness, rent, 50)["lamports"].get!ulong);
    assert(!short_["funded"].boolean && short_["shortfallLamports"].get!ulong == need - 1000);
    const exact = fundingPlan(both.dup, rent, 50, need);
    assert(exact["funded"].boolean && exact["shortfallLamports"].get!ulong == 0);
    assert(!fundingPlan(both.dup, rent, 50, need - 1)["funded"].boolean);
    writeln("PASS deployment funding: account sizes, signatures, rent and the exact funding boundary");
}
