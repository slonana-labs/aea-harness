/// Independent account/wire oracle. This module imports no production codecs,
/// transitions, handlers, receipt layouts or persistence implementation.
module host.persistence_fixtures;

import host.elf : little, readLE, writeLE;
import std.digest.sha : sha256Of;

struct AccountFixture
{
    ubyte[] bytes;
    size_t[5] offsets;
    size_t instructionOffset;
}

struct PersistenceCase
{
    string name;
    ubyte[] input;
    ubyte[] expected;
    ulong status;
    ulong slot = 105;
    size_t hashFailure;
    bool clockFailure;
}

private ubyte[] header(size_t length, ubyte kind, ulong revision = 1)
{
    auto bytes = new ubyte[length];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = kind;
    bytes[12] = 64;
    writeLE(bytes, 16, length - 64, 4);
    writeLE(bytes, 20, revision, 8);
    bytes[28 .. 60] = 1;
    return bytes;
}

private ubyte[] record(ubyte key, ubyte owner, ubyte flags, const(ubyte)[] data)
{
    auto bytes = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, 200, 8);
    writeLE(bytes, 80, data.length, 8);
    bytes[88 .. 88 + data.length] = data;
    return bytes;
}

/// phase: 0 idle, 1 prepared, 2 verified success, 3 expired with reservation,
/// 4 expired after separately verified recovery. No fixture claims live creation.
AccountFixture accountFixture(ubyte phase, ubyte opcode, const(ubyte)[] arguments = null,
        bool admin = true)
{
    auto core = header(352, 1);
    core[64 .. 96] = 2;
    core[96 .. 128] = 3;
    core[128 .. 160] = 4;
    core[160 .. 192] = 5;
    core[304 .. 336] = 6;
    core[209] = 1;
    core[211] = 16;
    foreach (pair; [
            [192UL, 1UL], [200UL, 1UL], [216UL, 100UL], [224UL, 80UL],
            [232UL, 120UL], [248UL, 100UL], [256UL, 20UL], [264UL, 1000UL], [272UL, 1100UL]
        ])
        writeLE(core, cast(size_t) pair[0], pair[1], 8);
    auto journal = header(288, 2);
    ulong coreRevision = 1, journalRevision = 1;
    if (phase != 0)
    {
        coreRevision = phase == 1 ? 3 : phase == 4 ? 5 : 4;
        journalRevision = coreRevision - 1;
        core[208] = 1;
        core[210] = phase == 1 ? 1 : 2;
        core[211] = 15;
        writeLE(core, 200, 2, 8);
        writeLE(core, 280, phase == 1 || phase == 3 ? 50 : 0, 8);
        writeLE(core, 288, 1, 8);
        journal[64] = core[210];
        foreach (pair; [
                [72UL, 1UL], [80UL, 1UL], [88UL, 105UL], [96UL, 105UL],
                [104UL, 110UL], [112UL, 30UL], [120UL, 20UL]
            ])
            writeLE(journal, cast(size_t) pair[0], pair[1], 8);
        journal[144 .. 176] = 7;
        journal[176 .. 208] = 6;
        journal[208 .. 240] = 8;
        if (phase == 2)
        {
            writeLE(core, 240, 25, 8);
            writeLE(core, 336, 25, 8);
            writeLE(core, 344, 40, 8);
            writeLE(journal, 128, 25, 8);
            writeLE(journal, 136, 40, 8);
            writeLE(journal, 280, 107, 8);
            journal[240 .. 272] = 9;
            journal[272] = 1;
        }
        if (phase >= 3)
        {
            journal[272] = 2;
            writeLE(journal, 280, 111, 8);
        }
    }
    writeLE(core, 20, coreRevision, 8);
    writeLE(journal, 20, journalRevision, 8);
    auto page = header(5744, 3);
    AccountFixture fixture;
    fixture.bytes = little(admin ? 5 : 4);
    const ubyte[5] keys = [1, 4, 5, 3, 2];
    const ubyte[5] owners = [42, 42, 42, 0, 0];
    const ubyte[5] flags = [2, 2, 2, 0, 1];
    ubyte[][] data = [core, journal, page, [], []];
    foreach (size_t i; 0 .. (admin ? 5 : 4))
    {
        fixture.offsets[i] = fixture.bytes.length + 88;
        fixture.bytes ~= record(keys[i], owners[i], flags[i], data[i]);
    }
    auto payload = little(coreRevision) ~ little(journalRevision) ~ arguments;
    auto instruction = [opcode, cast(ubyte) 1] ~ little(payload.length, 2) ~ payload;
    fixture.instructionOffset = fixture.bytes.length + 8;
    fixture.bytes ~= little(instruction.length) ~ instruction ~ new ubyte[32];
    fixture.bytes[$ - 32 .. $] = 42;
    return fixture;
}

/// Independently apply exactly one archive to an expected postimage.
void archiveExpected(ref AccountFixture fixture, ulong sequence = 1)
{
    const c = fixture.offsets[0], j = fixture.offsets[1], p = fixture.offsets[2];
    auto bytes = fixture.bytes;
    const size_t index = cast(size_t) sequence - 1;
    auto receipt = bytes[j .. j + 288].dup ~ bytes[p + 80 .. p + 112].dup ~ new ubyte[32];
    auto prefix = new ubyte[88];
    prefix[0 .. 15] = cast(const(ubyte)[]) "AEA-H2-RECEIPT1";
    prefix[16 .. 48] = 42;
    prefix[48 .. 80] = 5;
    writeLE(prefix, 80, index, 8);
    const hash = sha256Of(prefix ~ receipt[0 .. 320]);
    receipt[320 .. 352] = hash[];
    bytes[p + 112 + index * 352 .. p + 112 + (index + 1) * 352] = receipt;
    writeLE(bytes, p + 20, sequence + 1, 8);
    writeLE(bytes, p + 64, sequence, 8);
    writeLE(bytes, p + 72, sequence, 8);
    bytes[p + 80 .. p + 112] = hash[];
    const ulong revision = readLE(bytes, j + 20, 8) + 1;
    bytes[j .. j + 288] = header(288, 2, revision);
    writeLE(bytes, c + 20, readLE(bytes, c + 20, 8) + 1, 8);
    bytes[c + 210] = 0;
    writeLE(bytes, c + 288, 0, 8);
    writeLE(bytes, c + 296, sequence, 8);
}

PersistenceCase[] persistenceCases()
{
    PersistenceCase[] cases;
    void reject(string name, AccountFixture fixture, ulong status,
            ulong slot = 105, size_t hashFailure = 0, bool clockFailure = false)
    {
        cases ~= PersistenceCase(name, fixture.bytes, fixture.bytes.dup, status, slot,
                hashFailure, clockFailure);
    }

    auto resume = accountFixture(0, 0x0b, [cast(ubyte) 0]);
    auto expected = resume.bytes.dup;
    expected[resume.offsets[0] + 20] = 2;
    expected[resume.offsets[0] + 208] = 1;
    cases ~= PersistenceCase("authorized resume", resume.bytes, expected, 0);
    auto noAdmin = accountFixture(0, 0x0b, [cast(ubyte) 0], false);
    reject("missing authority", noAdmin, 601);
    auto bad = accountFixture(0, 0x0b, [cast(ubyte) 0]);
    bad.bytes[bad.offsets[4] - 87] = 0;
    reject("unsigned authority", bad, 601);
    bad = accountFixture(0, 0x0b, [cast(ubyte) 0]);
    bad.bytes[bad.offsets[4] - 80] = 9;
    reject("wrong authority", bad, 601);
    foreach (role; 0 .. 4)
    {
        bad = accountFixture(0, 0x02);
        bad.bytes[bad.offsets[role] - 48] ^= 1;
        reject("wrong role owner", bad, 602);
        bad = accountFixture(0, 0x02);
        bad.bytes[bad.offsets[role] - 80] ^= 64;
        reject("wrong role key", bad, 602);
    }
    bad = accountFixture(0, 0x02);
    bad.bytes[bad.offsets[0] - 86] = 0;
    reject("readonly core", bad, 602);
    bad = accountFixture(0, 0x02);
    bad.bytes[bad.offsets[1] - 85] = 1;
    reject("executable state", bad, 602);
    bad = accountFixture(0, 0x02);
    bad.bytes[bad.offsets[1] - 80 .. bad.offsets[1] - 48] = 1;
    reject("duplicate role key", bad, 202);
    reject("clock failure", accountFixture(0, 0x02), 603, 105, 0, true);
    foreach (opcode; 0 .. 256)
    {
        switch (opcode)
        {
        case 0x00: // Creation has a separate account and instruction profile.
        case 0x01:
        case 0x02:
        case 0x07:
        case 0x0b:
        case 0x0f:
            break;
        default:
            reject("unsupported command", accountFixture(0, cast(ubyte) opcode), 606);
            break;
        }
    }
    bad = accountFixture(0, 0x02);
    bad.bytes[$ - 48] = 2;
    reject("stale core revision", bad, 605);
    bad = accountFixture(0, 0x02);
    bad.bytes[$ - 40] = 2;
    reject("stale journal revision", bad, 605);
    reject("unexpected arguments", accountFixture(0, 0x02, [cast(ubyte) 0]), 600);
    reject("invalid pause flag", accountFixture(0, 0x0b, [cast(ubyte) 2]), 600);
    auto coordinate = accountFixture(0, 0x02, null, false);
    writeLE(coordinate.bytes, coordinate.offsets[3] - 16, 90, 8);
    expected = coordinate.bytes.dup;
    expected[coordinate.offsets[0] + 20] = 2;
    expected[coordinate.offsets[0] + 209] = 3;
    cases ~= PersistenceCase("runtime cash preserves pause", coordinate.bytes, expected, 0);
    auto expire = accountFixture(1, 0x07, null, false);
    auto expired = accountFixture(3, 0x07, null, false);
    expected = expire.bytes.dup;
    foreach (role; 0 .. 2)
    {
        const size_t length = role == 0 ? 352 : 288;
        const size_t offset = expire.offsets[role];
        expected[offset .. offset + length] = expired.bytes[offset .. offset + length];
    }
    cases ~= PersistenceCase("clock-qualified expiry", expire.bytes, expected, 0, 111);
    reject("deadline inclusive", accountFixture(1, 0x07), 507, 110);
    reject("unrecovered reservation", accountFixture(3, 0x0f), 505, 111);
    foreach (phase; [cast(ubyte) 2, cast(ubyte) 4])
    {
        auto archive = accountFixture(phase, 0x0f, null, false);
        auto post = archive;
        post.bytes = archive.bytes.dup;
        archiveExpected(post);
        cases ~= PersistenceCase("archive exact terminal journal", archive.bytes, post.bytes, 0, 111);
    }
    foreach (role; [1, 2])
    {
        bad = accountFixture(2, 0x0f);
        bad.bytes[bad.offsets[role] - 86] = 0;
        reject("readonly archive destination", bad, 602);
    }
    reject("hash fails after output write", accountFixture(2, 0x0f), 623, 111, 1);
    foreach (at; [0, 10, 20, 64, 72, 80, 112, 5743])
    {
        bad = accountFixture(0, 0x02);
        bad.bytes[bad.offsets[2] + at] ^= 128;
        const ulong wanted = at == 64 ? 624 : at == 80 ? 623 : 620;
        reject("malformed receipt page", bad, wanted);
    }
    foreach (at; [1, 2, 3])
    {
        bad = accountFixture(0, 0x02);
        bad.bytes[$ - 52 + at] ^= 1;
        reject("version or payload length", bad, 600);
    }
    auto policy = new ubyte[80];
    policy[0 .. 32] = 9;
    foreach (i, value; [100UL, 80, 120, 20, 900, 1000])
        writeLE(policy, 32 + i * 8, value, 8);
    auto configure = accountFixture(0, 0x01, policy);
    expected = configure.bytes.dup;
    const size_t configured = configure.offsets[0];
    expected[configured + 20] = 2;
    expected[configured + 192] = 2;
    expected[configured + 304 .. configured + 336] = 9;
    writeLE(expected, configured + 264, 900, 8);
    writeLE(expected, configured + 272, 1000, 8);
    cases ~= PersistenceCase("authorized configuration", configure.bytes, expected, 0);
    reject("unsigned configuration", accountFixture(0, 0x01, policy, false), 601);

    // Accumulate all sixteen receipts. Later fixtures import the complete prior
    // page; expected roots are calculated independently from production hashing.
    AccountFixture previous;
    foreach (size_t sequence; 1 .. 17)
    {
        auto next = accountFixture(2, 0x0f, null, false);
        const c = next.offsets[0], j = next.offsets[1], p = next.offsets[2];
        if (sequence > 1)
            next.bytes[p .. p + 5744] = previous.bytes[p .. p + 5744];
        next.bytes[c + 211] = cast(ubyte)(16 - sequence);
        writeLE(next.bytes, c + 200, sequence + 1, 8);
        writeLE(next.bytes, c + 288, sequence, 8);
        writeLE(next.bytes, c + 296, sequence - 1, 8);
        writeLE(next.bytes, c + 336, sequence * 25, 8);
        writeLE(next.bytes, c + 344, sequence * 40, 8);
        writeLE(next.bytes, c + 248, 100 + 20 * (sequence - 1), 8);
        writeLE(next.bytes, j + 72, sequence, 8);
        foreach (at; [88UL, 96UL, 104UL, 280UL])
            writeLE(next.bytes, j + cast(size_t) at,
                    readLE(next.bytes, j + cast(size_t) at, 8) + 20 * (sequence - 1), 8);
        const ulong clockSlot = 111 + 20 * (sequence - 1);
        auto post = next;
        post.bytes = next.bytes.dup;
        archiveExpected(post, sequence);
        cases ~= PersistenceCase("append with full prior history", next.bytes, post.bytes, 0, clockSlot);
        if (sequence == 16)
        {
            foreach (failure; [1UL, 15UL, 16UL])
                reject("late hash failure preserves all accounts", next, 623, clockSlot, failure);
        }
        previous = post;
    }
    // Replaying the already committed archive cannot overwrite a receipt.
    reject("replayed archive", previous, 605, 411);
    auto full = previous;
    full.bytes = previous.bytes.dup;
    const size_t instructionOffset = full.instructionOffset;
    full.bytes[instructionOffset] = 0x02;
    writeLE(full.bytes, instructionOffset + 4, 5, 8);
    writeLE(full.bytes, instructionOffset + 12, 4, 8);
    expected = full.bytes.dup;
    expected[full.offsets[0] + 20] = 6;
    cases ~= PersistenceCase("maintenance at full receipt capacity", full.bytes, expected, 0, 411);
    foreach (at; [112 + 72, 112 + 240, 112 + 288, 112 + 320, 80])
    {
        bad = full;
        bad.bytes = full.bytes.dup;
        bad.bytes[bad.offsets[2] + at] ^= 1;
        reject("old receipt corruption", bad, at == 112 + 72 ? 620 : 623, 411);
    }
    bad = full;
    bad.bytes = full.bytes.dup;
    bad.bytes[bad.offsets[2] - 80 .. bad.offsets[2] - 48] = 7;
    bad.bytes[bad.offsets[0] + 160 .. bad.offsets[0] + 192] = 7;
    reject("receipt page substitution", bad, 623, 411);
    foreach (offset; [336UL, 344UL])
    {
        bad = full;
        bad.bytes = full.bytes.dup;
        bad.bytes[bad.offsets[0] + cast(size_t) offset] ^= 1;
        reject("metrics do not reconcile to receipts", bad, 502, 411);
    }
    return cases;
}
