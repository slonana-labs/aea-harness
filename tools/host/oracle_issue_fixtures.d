/// Independent public Request envelopes, native effects and Pending postimages.
module host.oracle_issue_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.mcp_fixtures : agentEnvelope;
import host.oracle_prepare_fixtures;
import host.oracle_fixtures : oracleFixture, oracleOwner;

struct OracleIssueFixture
{
    ubyte[] bytes, funded, requested, expected, request;
    size_t[8] offsets;
    size_t instruction;
    ulong slot = 106, debit, funding, opening, responseRent, topup;
}

private void account(ref OracleIssueFixture f, size_t role, const(ubyte)[] identity,
        const(ubyte)[] owner, const(ubyte)[] data, ubyte flags, ulong balance, ulong rentEpoch)
{
    const at = f.bytes.length;
    f.offsets[role] = at + 88;
    f.bytes.length += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    f.bytes[at] = 255;
    f.bytes[at + 1] = flags & 1;
    f.bytes[at + 2] = (flags >> 1) & 1;
    f.bytes[at + 8 .. at + 40] = identity;
    f.bytes[at + 40 .. at + 72] = owner;
    writeLE(f.bytes, at + 72, balance, 8);
    writeLE(f.bytes, at + 80, data.length, 8);
    f.bytes[at + 88 .. at + 88 + data.length] = data;
    const end = f.bytes.length;
    assert(end >= 8);
    writeLE(f.bytes, end - 8, rentEpoch, 8);
}

private void savedAccount(ref OracleIssueFixture f, size_t role, const(ubyte)[] saved,
        size_t at, size_t oldLength)
{
    const length = cast(size_t) readLE(saved, at - 8, 8);
    const rent = at + oldLength + 10_240 + (8 - oldLength % 8) % 8;
    const flags = cast(ubyte)(role >= 2 && role != 5 ? 2 : 0);
    account(f, role, saved[at - 80 .. at - 48], saved[at - 48 .. at - 16],
            saved[at .. at + length], flags, readLE(saved, at - 16, 8), readLE(saved, rent, 8));
}

private void command(ref OracleIssueFixture f, bool agent)
{
    const core = readLE(f.bytes, f.offsets[0] + 20, 8);
    const journal = readLE(f.bytes, f.offsets[1] + 84, 8);
    const question = readLE(f.bytes, f.offsets[2] + 20, 8);
    auto wire = [cast(ubyte) 0x3d, cast(ubyte) 1] ~ little(24, 2)
        ~ little(core) ~ little(journal) ~ little(question);
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ key(42);
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
}

private void expected(ref OracleIssueFixture f, size_t pending)
{
    auto source = oracleFixture(f.request.length > 1000 ? 4096 : 64, 0, f.request.length > 1000);
    auto response = source.record.dup;
    response[1] = 1;
    response[3 .. 6] = 0;
    response[6 .. 38] = oraclePda(4);
    response[70 .. 102] = 0;
    writeLE(response, 102, f.slot, 8);
    writeLE(response, 110, f.slot + 300, 8);
    response[118 .. 126] = 0;
    response[138 .. 178] = 0;
    const q = f.offsets[2], t = f.offsets[3], p = f.offsets[4], r = f.offsets[6], a = f.offsets[7];
    const oldLength = cast(size_t) readLE(f.bytes, r - 8, 8);
    const oldRegistry = oldLength == 0 ? null : f.bytes[r + 4 .. r + oldLength];
    const nextRegistry = little(pending + 1, 4) ~ oldRegistry ~ f.bytes[a - 80 .. a - 48];
    const registryRent = (128 + nextRegistry.length) * 70;
    const registryBalance = readLE(f.bytes, r - 16, 8);
    f.responseRent = (128 + response.length) * 70;
    f.topup = registryRent > registryBalance ? registryRent - registryBalance : 0;
    f.debit = 100_000 + f.responseRent + f.topup;
    const purse = readLE(f.bytes, p - 16, 8);
    const required = f.debit + 8960;
    f.funding = purse < required ? required - purse : 0;
    f.opening = purse + f.funding;
    f.funded = f.bytes.dup;
    writeLE(f.funded, p - 16, f.opening, 8);
    writeLE(f.funded, t - 16, readLE(f.bytes, t - 16, 8) - f.funding, 8);
    f.requested = f.funded.dup;
    writeLE(f.requested, p - 16, f.opening - f.debit, 8);
    writeLE(f.requested, r - 16, registryBalance + f.topup, 8);
    writeLE(f.requested, r - 8, nextRegistry.length, 8);
    f.requested[r - 48 .. r - 16] = oracleOwner();
    f.requested[r .. r + nextRegistry.length] = nextRegistry;
    writeLE(f.requested, a - 16, f.responseRent + 100_000, 8);
    writeLE(f.requested, a - 8, response.length, 8);
    f.requested[a - 48 .. a - 16] = oracleOwner();
    f.requested[a .. a + response.length] = response;
    f.expected = f.requested.dup;
    writeLE(f.expected, q + 20, 2, 8);
    f.expected[q + 544] = 2;
    foreach (pair; [
            [456UL, f.slot], [488UL, f.responseRent], [496UL, f.topup],
            [504UL, f.debit], [520UL, f.opening], [536UL, f.funding]
        ])
        writeLE(f.expected, q + cast(size_t) pair[0], pair[1], 8);
}

OracleIssueFixture oracleIssueFixture(ref const OraclePrepareFixture prepared,
        const(ubyte)[] saved, bool agent = false, size_t pending = 2, ulong purse = 1234,
        bool fresh = false, ulong slot = 106, ulong registryBalance = 10_000)
{
    OracleIssueFixture f;
    f.bytes = little(8);
    f.request = prepared.request.dup;
    f.slot = slot;
    foreach (i; 0 .. 8)
    {
        if (i == 6)
        {
            auto registryKey = key(0x44);
            registryKey[0 .. 13] = cast(const(ubyte)[]) "HttpOracleReg";
            ubyte[] registry;
            if (!fresh)
            {
                registry = little(pending, 4);
                foreach (j; 0 .. pending)
                    registry ~= key(cast(ubyte)(20 + j % 100));
            }
            account(f, i, registryKey, fresh ? key(0) : oracleOwner(), registry, 2, fresh ? 0 : registryBalance, 0);
        }
        else
        {
            const at = prepared.offsets[i];
            const oldLength = cast(size_t) readLE(prepared.bytes, at - 8, 8);
            savedAccount(f, i, saved, at, oldLength);
        }
    }
    writeLE(f.bytes, f.offsets[4] - 16, purse, 8);
    command(f, agent);
    expected(f, pending);
    return f;
}

/// A fresh loader envelope and fresh CAS revisions from actual successful bytes.
OracleIssueFixture reloadOracleIssue(ref const OracleIssueFixture before, const(ubyte)[] saved, bool agent)
{
    OracleIssueFixture f;
    f.bytes = little(8);
    f.slot = before.slot;
    f.request = before.request.dup;
    foreach (i; 0 .. 8)
    {
        const at = before.offsets[i];
        savedAccount(f, i, saved, at, cast(size_t) readLE(before.bytes, at - 8, 8));
    }
    command(f, agent);
    f.expected = f.bytes.dup;
    return f;
}

/// A 1023-entry registry with exactly 1280 or 1281 compared address bytes.
/// These are valid key arrays even though their chosen prefixes are adversarial.
OracleIssueFixture oraclePrefixFixture(OracleIssueFixture f, bool excessive)
{
    f.bytes = f.bytes.dup;
    f.funded = f.funded.dup;
    f.requested = f.requested.dup;
    f.expected = f.expected.dup;
    const response = f.bytes[f.offsets[7] - 80 .. f.offsets[7] - 48];
    foreach (bytes; [f.bytes, f.funded, f.requested, f.expected])
        foreach (size_t i; 0 .. 1023)
        {
            const at = f.offsets[6] + 4 + i * 32;
            auto key = bytes[at .. at + 32];
            key[] = 0;
            key[0] = response[0] ^ 1;
            const size_t prefix = i < 32 ? 8 : i == 32 ? (excessive ? 2 : 1) : 0;
            key[0 .. prefix] = response[0 .. prefix];
            key[prefix] = response[prefix] ^ 1;
        }
    return f;
}
