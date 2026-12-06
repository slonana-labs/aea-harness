/// Independent public oracle preparation envelopes and canonical postimages.
module host.oracle_prepare_fixtures;

import host.creation_fixtures : address, creationFixture, createdExpected, seeds;
import host.executable_fixtures : key;
import host.elf : little, readLE, writeLE;
import host.mcp_fixtures : agentEnvelope;
import host.oracle_intent_fixtures;
import host.snapshot_fixtures : snapshotDigest;
import std.conv : parse;
import std.digest.sha : sha256Of;

enum ulong questionRent = 439_040;

ubyte[] oraclePda(size_t role)
{
    if (role == 3)
        return address(3);
    const text = role == 2 ? "6dbd1129cc9d6d25d02dd0d355f75d4976d42891c37189aac7a66760a4d15fa7"
        : "208e2d022381930704a7135430a0e6679ad642ef774a811e53be3014e1f849e1";
    auto bytes = new ubyte[32];
    foreach (i; 0 .. 32)
    {
        auto pair = text[i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

ubyte[][] oracleSeeds(size_t role, bool bump)
{
    if (role == 3)
        return seeds(3, bump);
    const domain = role == 2 ? "aea-h2-question" : "aea-h2-oracle";
    ubyte[][] result = [(cast(const(ubyte)[]) domain).dup, address(0)];
    if (role == 2)
        result ~= little(1);
    if (bump)
        result ~= [cast(ubyte)(role == 2 ? 255 : 254)];
    return result;
}

struct OraclePrepareFixture
{
    ubyte[] bytes, expected, snapshot, question, request, candidates, policy;
    size_t[8] offsets;
    size_t instruction;
    ulong debit, decisionCap;
    ubyte format, permission;
}

private void account(ref OraclePrepareFixture f, size_t index, const(ubyte)[] key,
        const(ubyte)[] owner, const(ubyte)[] data, ubyte flags, ulong balance)
{
    const at = f.bytes.length;
    f.offsets[index] = at + 88;
    f.bytes.length += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    f.bytes[at] = 255;
    f.bytes[at + 1] = flags & 1;
    f.bytes[at + 2] = (flags >> 1) & 1;
    f.bytes[at + 8 .. at + 40] = key;
    f.bytes[at + 40 .. at + 72] = owner;
    writeLE(f.bytes, at + 72, balance, 8);
    writeLE(f.bytes, at + 80, data.length, 8);
    f.bytes[at + 88 .. at + 88 + data.length] = data;
}

private ubyte[] snapshot(ref const OraclePrepareFixture f)
{
    auto bytes = oracleActionFixture(f.request.length > 1000);
    bytes[48 .. 80] = address(0);
    bytes[80 .. 112] = address(1);
    bytes[112 .. 144] = oraclePda(4);
    bytes[272 .. 304] = f.policy;
    bytes[304 .. 336] = oraclePda(2);
    bytes[400 .. 432] = questionWireHash(f.request);
    bytes[432 .. 464] = f.candidates;
    foreach (i, value; [1UL, 1UL, 105UL, 106UL, 450UL, 700_000UL, 700_000UL])
        writeLE(bytes, 464 + i * 8, value, 8);
    bytes[536 .. 568] = oraclePda(4);
    const response = sha256Of(cast(const(ubyte)[]) "slonana-http-oracle-v1" ~ oraclePda(4) ~ little(1));
    bytes[680 .. 712] = response[];
    writeLE(bytes, 824, f.debit, 8);
    bytes[832 .. 864] = response[];
    bytes[864] = f.format;
    writeLE(bytes, 865, f.decisionCap, 8);
    bytes[873] = f.permission;
    return bytes;
}

private ubyte[] question(ref const OraclePrepareFixture f)
{
    auto bytes = oracleIntentFixture(1, f.request.length > 1000);
    bytes[28 .. 60] = address(0);
    bytes[64 .. 96] = address(1);
    bytes[96 .. 128] = oraclePda(4);
    bytes[128 .. 160] = f.snapshot[832 .. 864];
    bytes[160 .. 192] = f.policy;
    bytes[224 .. 256] = f.candidates;
    bytes[256 .. 288] = questionWireHash(f.request);
    bytes[288 .. 320] = snapshotDigest(f.snapshot);
    writeLE(bytes, 416, 1, 8);
    writeLE(bytes, 432, 105, 8);
    writeLE(bytes, 440, 106, 8);
    writeLE(bytes, 480, f.debit, 8);
    bytes[547] = f.format;
    writeLE(bytes, 560, f.decisionCap, 8);
    bytes[568] = f.permission;
    bytes[576 .. 576 + f.request.length] = f.request;
    bytes[320 .. 352] = questionIdentity(bytes);
    return bytes;
}

private void expected(ref OraclePrepareFixture f)
{
    f.expected = f.bytes.dup;
    const c = f.offsets[0], a = f.offsets[1], q = f.offsets[2], t = f.offsets[3];
    writeLE(f.expected, c + 20, 2, 8);
    writeLE(f.expected, c + 200, 2, 8);
    f.expected[c + 210] = 1;
    f.expected[c + 211] = 5;
    writeLE(f.expected, c + 280, 1_400_000, 8);
    writeLE(f.expected, c + 288, 1, 8);
    writeLE(f.expected, a + 20, 2, 8);
    const j = a + 64;
    writeLE(f.expected, j + 20, 2, 8);
    f.expected[j + 64] = 1;
    foreach (i, value; [1UL, 1UL, 105UL, 106UL, 450UL, 700_000UL, 700_000UL])
        writeLE(f.expected, j + 72 + i * 8, value, 8);
    f.expected[j + 144 .. j + 176] = snapshotDigest(f.snapshot);
    f.expected[j + 176 .. j + 208] = f.policy;
    f.expected[j + 208 .. j + 240] = key(11);
    f.expected[a + 352 .. a + 1440] = f.snapshot;
    writeLE(f.expected, q - 8, 6144, 8);
    writeLE(f.expected, q - 16, readLE(f.bytes, q - 16, 8) + f.debit, 8);
    writeLE(f.expected, t - 16, 5_000_000 - f.debit, 8);
    f.expected[q - 48 .. q - 16] = key(42);
    f.expected[q .. q + 6144] = f.question;
}

OraclePrepareFixture oraclePrepareFixture(bool maximum = false, ulong prefunding = 0,
        bool multisig = false, bool agent = false, ubyte format = 0, ulong decisionCap = 100_000,
        ubyte permission = 0, const(ubyte)[] candidates = null, const(ubyte)[] policy = null)
{
    OraclePrepareFixture f;
    f.format = format;
    f.decisionCap = decisionCap;
    f.permission = permission;
    f.candidates = candidates.length ? candidates.dup : key(12);
    f.policy = policy.length ? policy.dup : key(6);
    f.bytes = little(8);
    f.debit = prefunding < questionRent ? questionRent - prefunding : 0;
    f.request = oracleIntentWire(maximum);
    writeLE(f.request, 1, 1, 8);
    auto initial = creationFixture();
    const created = createdExpected(initial);
    auto core = created[initial.offsets[0] .. initial.offsets[0] + 352].dup;
    core[208] = 1;
    core[304 .. 336] = f.policy;
    writeLE(core, 224, 2_000_000, 8);
    writeLE(core, 232, 4_000_000, 8);
    const action = created[initial.offsets[1] .. initial.offsets[1] + 1440];
    const receipts = created[initial.offsets[2] .. initial.offsets[2] + 9136];
    f.snapshot = snapshot(f);
    f.question = question(f);
    account(f, 0, address(0), key(42), core, 2, 33_600);
    account(f, 1, address(1), key(42), action, 2, 109_760);
    account(f, 2, oraclePda(2), key(0), null, 2, prefunding);
    account(f, 3, address(3), key(0), null, 2, 5_000_000);
    account(f, 4, oraclePda(4), key(0), null, 0, 1234);
    account(f, 5, address(2), key(42), receipts, 0, 648_480);
    const ubyte[] controllerBytes = [9, 8, 7];
    const controllerData = multisig ? controllerBytes : null;
    account(f, 6, key(2), key(multisig ? 55 : 0), controllerData, 1, 100_000);
    account(f, 7, f.snapshot[832 .. 864], key(0), null, 0, 0);
    auto wire = new ubyte[128];
    wire[0] = 8;
    wire[1] = 3;
    writeLE(wire, 2, 124 + f.request.length, 2);
    foreach (i, value; [1UL, 1UL, 450UL, 700_000UL, 700_000UL, questionRent])
        writeLE(wire, 4 + i * 8, value, 8);
    wire[52 .. 84] = key(11);
    wire[84 .. 116] = f.candidates;
    wire[116] = format;
    writeLE(wire, 117, decisionCap, 8);
    wire[125] = permission;
    writeLE(wire, 126, f.request.length, 2);
    wire ~= f.request;
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ key(42);
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
    expected(f);
    return f;
}

/// Repack resized accounts as a fresh loader invocation; preserve exact saved bytes.
OraclePrepareFixture reloadOraclePrepare(ref const OraclePrepareFixture old, const(ubyte)[] saved)
{
    OraclePrepareFixture f;
    f.bytes = little(8);
    f.debit = old.debit;
    foreach (i; 0 .. 8)
    {
        const at = old.offsets[i];
        const length = cast(size_t) readLE(saved, at - 8, 8);
        const flags = cast(ubyte)(saved[at - 87] | saved[at - 86] << 1);
        account(f, i, saved[at - 80 .. at - 48], saved[at - 48 .. at - 16],
                saved[at .. at + length], flags, readLE(saved, at - 16, 8));
    }
    f.instruction = f.bytes.length + 8;
    const wire = old.bytes[old.instruction .. $ - 32];
    f.bytes ~= little(wire.length) ~ wire ~ key(42);
    f.expected = f.bytes.dup;
    return f;
}

/// Admission failures must leave every account unchanged and make no CPI.
OraclePrepareFixture[] oraclePreparationRejections(bool agent)
{
    OraclePrepareFixture[] cases;
    foreach (role; 0 .. 8)
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        f.bytes[f.offsets[role] - 80] ^= 1;
        cases ~= f;
        f = oraclePrepareFixture(false, 0, true, agent);
        f.bytes[f.offsets[role] - 85] = 1;
        cases ~= f;
        if (role == 6)
            continue; // Controller ownership is intentionally unrestricted.
        f = oraclePrepareFixture(false, 0, true, agent);
        f.bytes[f.offsets[role] - 48] ^= 1;
        cases ~= f;
    }
    foreach (ubyte mode; [0, 2, 3, 4, 5, 255])
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        f.bytes[f.offsets[0] + 208] = mode;
        cases ~= f;
    }
    foreach (size_t offset; [20, 200, 211, 224, 232, 264])
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        writeLE(f.bytes, f.offsets[0] + offset, 0, offset == 211 ? 1 : 8);
        cases ~= f;
    }
    foreach (size_t role; [1, 5])
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        f.bytes[f.offsets[role] + 28] ^= 1;
        cases ~= f;
    }
    auto insolvent = oraclePrepareFixture(false, 0, true, agent);
    writeLE(insolvent.bytes, insolvent.offsets[3] - 16, 1_419_999, 8);
    cases ~= insolvent; // 1.4m exposure plus 20k reserve, short by one.
    auto occupied = oraclePrepareFixture(false, 0, true, agent);
    writeLE(occupied.bytes, occupied.offsets[7] - 16, 1, 8);
    cases ~= occupied;
    auto unknownFormat = oraclePrepareFixture(false, 0, true, agent);
    unknownFormat.bytes[unknownFormat.instruction + (agent ? 7 : 0) + 116] = 255;
    cases ~= unknownFormat;
    auto unknownPermission = oraclePrepareFixture(false, 0, true, agent);
    unknownPermission.bytes[unknownPermission.instruction + (agent ? 7 : 0) + 125] = 255;
    cases ~= unknownPermission;
    foreach (size_t offset; [1, 2, 52, 84, 129])
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        const at = f.instruction + (agent ? 7 : 0) + offset;
        if (offset == 52 || offset == 84)
            f.bytes[at .. at + 32] = 0;
        else
            f.bytes[at] ^= 1;
        cases ~= f;
    }
    // Native callback and subminimum fee are rejected before treasury funding.
    foreach (size_t fromEnd; [40, 8])
    {
        auto f = oraclePrepareFixture(false, 0, true, agent);
        const total = f.bytes.length;
        const suffix = 32 + fromEnd;
        assert(total >= suffix);
        const at = total - suffix;
        if (fromEnd == 40)
            f.bytes[at] = 1;
        else
            writeLE(f.bytes, at, 99_999, 8);
        cases ~= f;
    }
    return cases;
}
