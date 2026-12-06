/// Independent recovery and archival envelopes from saved preparation bytes.
module host.oracle_abandon_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.mcp_fixtures : agentEnvelope;
import host.oracle_prepare_fixtures;
import host.oracle_intent_fixtures : questionTerminalHash;
import std.digest.sha : sha256Of;

struct OracleRecoveryFixture
{
    ubyte[] bytes, expected;
    size_t[5] offsets;
    size_t instruction;
    ulong slot = 451;
    ulong rejection;
}

private void account(ref OracleRecoveryFixture f, size_t role, const(ubyte)[] source,
        size_t at, ubyte flags, size_t originalLength)
{
    const size_t length = cast(size_t) readLE(source, at - 8, 8);
    const begin = f.bytes.length;
    f.offsets[role] = begin + 88;
    f.bytes.length += 96 + length + 10_240 + (8 - length % 8) % 8;
    f.bytes[begin .. begin + 88] = source[at - 88 .. at];
    f.bytes[begin + 1] = flags & 1;
    f.bytes[begin + 2] = (flags >> 1) & 1;
    f.bytes[begin + 88 .. begin + 88 + length] = source[at .. at + length];
    const rent = at + originalLength + 10_240 + (8 - originalLength % 8) % 8;
    f.bytes[$ - 8 .. $] = source[rent .. rent + 8];
}

private void wire(ref OracleRecoveryFixture f, ubyte opcode, bool agent)
{
    const core = readLE(f.bytes, f.offsets[0] + 20, 8);
    const journal = readLE(f.bytes, f.offsets[1] + 84, 8);
    auto command = [opcode, cast(ubyte) 1] ~ little(opcode == 14 ? 24 : 16, 2)
        ~ little(core) ~ little(journal);
    if (opcode == 14)
        command ~= little(readLE(f.bytes, f.offsets[2] + 20, 8));
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(command.length) ~ command ~ key(42);
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
}

private void expected(ref OracleRecoveryFixture f, bool expired)
{
    f.expected = f.bytes.dup;
    const c = f.offsets[0], a = f.offsets[1], j = a + 64, q = f.offsets[2];
    const advance = expired ? 1 : 2;
    const cost = readLE(f.bytes, q + 480, 8);
    writeLE(f.expected, c + 20, readLE(f.bytes, c + 20, 8) + advance, 8);
    foreach (at; [a + 20, j + 20])
        writeLE(f.expected, at, readLE(f.bytes, at, 8) + advance, 8);
    f.expected[c + 210] = 2;
    f.expected[j + 64] = 2;
    writeLE(f.expected, c + 240, cost, 8);
    const window = f.slot >= 105 ? 105 + ((f.slot - 105) / 20) * 20 : 105;
    writeLE(f.expected, c + 248, window, 8);
    writeLE(f.expected, c + 280, 0, 8);
    writeLE(f.expected, c + 336, cost, 8);
    writeLE(f.expected, j + 128, cost, 8);
    f.expected[j + 272] = 3;
    writeLE(f.expected, j + 280, f.slot, 8);
    writeLE(f.expected, q + 20, 2, 8);
    writeLE(f.expected, q + 464, f.slot, 8);
    f.expected[q + 544] = 4;
    f.expected[j + 240 .. j + 272] = questionTerminalHash(f.expected[q .. q + 6144]);
}

OracleRecoveryFixture oracleAbandonFixture(ref const OraclePrepareFixture prepared,
        const(ubyte)[] saved, bool expired = false, ubyte mode = 1, bool agent = false, ulong slot = 451)
{
    OracleRecoveryFixture f;
    f.bytes = little(5);
    f.slot = slot;
    foreach (i, role; [0, 1, 2, 5, 3])
    {
        const at = prepared.offsets[role];
        const originalLength = cast(size_t) readLE(prepared.bytes, at - 8, 8);
        account(f, i, saved, at, cast(ubyte)(i < 3 ? 2 : 0), originalLength);
    }
    const c = f.offsets[0], a = f.offsets[1], j = a + 64;
    if (mode != 1)
    {
        f.bytes[c + 208] = mode;
        writeLE(f.bytes, c + 20, 3, 8);
    }
    if (expired)
    {
        writeLE(f.bytes, c + 20, readLE(f.bytes, c + 20, 8) + 1, 8);
        writeLE(f.bytes, a + 20, 3, 8);
        writeLE(f.bytes, j + 20, 3, 8);
        f.bytes[c + 210] = 2;
        f.bytes[j + 64] = 2;
        f.bytes[j + 272] = 2;
        writeLE(f.bytes, j + 280, 451, 8);
    }
    wire(f, 14, agent);
    expected(f, expired);
    return f;
}

/// Serialize a new invocation from actual saved data and fresh revision fields.
OracleRecoveryFixture reloadOracleRecovery(ref const OracleRecoveryFixture before,
        const(ubyte)[] saved, bool agent)
{
    OracleRecoveryFixture f;
    f.bytes = little(5);
    f.slot = before.slot;
    foreach (i; 0 .. 5)
    {
        const at = before.offsets[i];
        account(f, i, saved, at, cast(ubyte)(i < 3 ? 2 : 0), cast(size_t) readLE(before.bytes, at - 8, 8));
    }
    wire(f, 14, agent);
    f.expected = f.bytes.dup;
    return f;
}

private OracleRecoveryFixture maintenance(ref const OracleRecoveryFixture before,
        const(ubyte)[] saved, ubyte opcode, bool agent)
{
    OracleRecoveryFixture f;
    f.bytes = little(4);
    f.slot = before.slot;
    foreach (i, role; [0, 1, 3, 4])
    {
        const at = before.offsets[role];
        account(f, i, saved, at, cast(ubyte)(i < 3 ? 2 : 0), cast(size_t) readLE(before.bytes, at - 8, 8));
    }
    wire(f, opcode, agent);
    f.expected = f.bytes.dup;
    return f;
}

OracleRecoveryFixture expireOracleFixture(ref const OracleRecoveryFixture before, bool agent)
{
    auto f = maintenance(before, before.bytes, 7, agent);
    const c = f.offsets[0], a = f.offsets[1], j = a + 64;
    foreach (at; [c + 20, a + 20, j + 20])
        writeLE(f.expected, at, readLE(f.bytes, at, 8) + 1, 8);
    f.expected[c + 210] = 2;
    f.expected[j + 64] = 2;
    f.expected[j + 272] = 2;
    writeLE(f.expected, j + 280, f.slot, 8);
    return f;
}

OracleRecoveryFixture resumeOracleExpired(ref const OracleRecoveryFixture before,
        ref const OracleRecoveryFixture expired, const(ubyte)[] saved, bool agent)
{
    auto merged = before.bytes.dup;
    foreach (i, length; [352, 1440])
        merged[before.offsets[i] .. before.offsets[i] + length]
            = saved[expired.offsets[i] .. expired.offsets[i] + length];
    auto f = reloadOracleRecovery(before, merged, agent);
    expected(f, true);
    return f;
}

/// Public archive consumes the reconciled action and retains its exact snapshot.
OracleRecoveryFixture archiveOracleFixture(ref const OracleRecoveryFixture before,
        const(ubyte)[] saved, bool agent)
{
    auto f = maintenance(before, saved, 15, agent);
    const c = f.offsets[0], a = f.offsets[1], j = a + 64, p = f.offsets[2];
    const count = cast(size_t) readLE(f.bytes, p + 64, 8);
    auto receipt = f.bytes[a .. a + 1440] ~ f.bytes[p + 80 .. p + 112];
    auto prefix = new ubyte[88];
    prefix[0 .. 15] = cast(const(ubyte)[]) "AEA-H2-RECEIPT2";
    prefix[16 .. 48] = key(42);
    prefix[48 .. 80] = f.bytes[p - 80 .. p - 48];
    writeLE(prefix, 80, count, 8);
    const digest = sha256Of(prefix ~ receipt);
    receipt ~= digest[];
    const at = p + 112 + count * 1504;
    f.expected[at .. at + 1504] = receipt;
    writeLE(f.expected, p + 20, count + 2, 8);
    writeLE(f.expected, p + 64, count + 1, 8);
    writeLE(f.expected, p + 72, count + 1, 8);
    f.expected[p + 80 .. p + 112] = digest[];
    writeLE(f.expected, c + 20, readLE(f.bytes, c + 20, 8) + 1, 8);
    f.expected[c + 210] = 0;
    writeLE(f.expected, c + 288, 0, 8);
    writeLE(f.expected, c + 296, readLE(f.bytes, c + 288, 8), 8);
    writeLE(f.expected, a + 20, readLE(f.bytes, a + 20, 8) + 1, 8);
    writeLE(f.expected, j + 20, readLE(f.bytes, j + 20, 8) + 1, 8);
    f.expected[j + 64 .. a + 1440] = 0;
    return f;
}
