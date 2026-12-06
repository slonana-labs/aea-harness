/// Independent terminal native states and cleanup/archive postimages.
module host.oracle_cleanup_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.mcp_fixtures : agentEnvelope;
import host.oracle_issue_fixtures : OracleIssueFixture;
import host.oracle_intent_fixtures : questionTerminalHash, questionIdentity, questionWireHash;
import host.oracle_abandon_fixtures : OracleRecoveryFixture;
import host.oracle_prepare_fixtures : oraclePda;
import host.persistence_fixtures : accountFixture;
import host.snapshot_fixtures : snapshotDigest;
import std.conv : parse;
import std.digest.sha : sha256Of;

enum CleanupKind
{
    failedHttp,
    failedTransport,
    expired,
    partialExpired,
    stale,
    ready,
    pending,
    overdue,
}

struct OracleCleanupFixture
{
    ubyte[] bytes, closed, drained, expected;
    size_t[8] offsets;
    size_t instruction;
    ulong slot, refund, purseAfterClose, expense;
    bool erase, consume;
    ulong decisionDebit;
    ubyte[] decision;
}

private OracleCleanupFixture copy(ref const OracleCleanupFixture old)
{
    OracleCleanupFixture f;
    f.bytes = old.bytes.dup;
    f.closed = old.closed.dup;
    f.drained = old.drained.dup;
    f.expected = old.expected.dup;
    f.offsets = old.offsets;
    f.instruction = old.instruction;
    f.slot = old.slot;
    f.refund = old.refund;
    f.purseAfterClose = old.purseAfterClose;
    f.expense = old.expense;
    f.erase = old.erase;
    f.consume = old.consume;
    f.decisionDebit = old.decisionDebit;
    f.decision = old.decision.dup;
    return f;
}

private void account(ref OracleCleanupFixture f, size_t role, const(ubyte)[] saved,
        size_t at, size_t oldLength)
{
    const length = cast(size_t) readLE(saved, at - 8, 8);
    const begin = f.bytes.length;
    f.offsets[role] = begin + 88;
    f.bytes.length += 96 + length + 10_240 + (8 - length % 8) % 8;
    f.bytes[begin .. begin + 88] = saved[at - 88 .. at];
    f.bytes[begin + 1] = 0;
    f.bytes[begin + 2] = role == 5 ? 0 : 1;
    f.bytes[begin + 88 .. begin + 88 + length] = saved[at .. at + length];
    const rent = at + oldLength + 10_240 + (8 - oldLength % 8) % 8;
    f.bytes[$ - 8 .. $] = saved[rent .. rent + 8];
}

package(host) void cleanupCommand(ref OracleCleanupFixture f, bool agent)
{
    const core = readLE(f.bytes, f.offsets[0] + 20, 8);
    const journal = readLE(f.bytes, f.offsets[1] + 84, 8);
    const question = readLE(f.bytes, f.offsets[2] + 20, 8);
    auto wire = [cast(ubyte)(f.consume ? 9 : 0x3e), cast(ubyte) 1] ~ little(24, 2)
        ~ little(
                core) ~ little(journal) ~ little(question);
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ key(42);
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
}

private void nativeTerminal(ref OracleCleanupFixture f, CleanupKind kind, ulong donation)
{
    const r = f.offsets[6], p = f.offsets[4], q = f.offsets[2];
    const length = cast(size_t) readLE(f.bytes, r - 8, 8);
    const capacity = cast(size_t) readLE(f.bytes, r + 134, 4);
    auto record = f.bytes[r .. r + length];
    auto body = record[length - capacity .. length];
    const expired = kind == CleanupKind.expired || kind == CleanupKind.partialExpired;
    const pending = kind == CleanupKind.pending || kind == CleanupKind.overdue;
    if (!expired && !pending)
    {
        record[1] = 2;
        record[3] = kind == CleanupKind.failedTransport ? 6 : 0;
        writeLE(record, 4, kind == CleanupKind.failedHttp ? 503 : 200, 2);
        record[70 .. 102] = key(9);
        writeLE(record, 118, 120, 8);
        writeLE(record, 138, capacity, 4);
        writeLE(record, 142, capacity, 4);
        foreach (i; 0 .. capacity)
            body[i] = cast(ubyte)(1 + i % 251);
        record[146 .. 178] = sha256Of(body)[];
    }
    if (expired)
    {
        record[1] = 4;
        if (kind == CleanupKind.partialExpired)
        {
            record[70 .. 102] = key(9);
            writeLE(record, 4, 200, 2);
            writeLE(record, 138, 1, 4);
            writeLE(record, 142, capacity, 4);
            body[0] = 1;
            record[146 .. 178] = key(7);
        }
    }
    const oldPurse = readLE(f.bytes, p - 16, 8);
    writeLE(f.bytes, p - 16, oldPurse + donation + (expired ? 100_000 : 0), 8);
    const rent = readLE(f.bytes, q + 488, 8);
    writeLE(f.bytes, r - 16, rent + donation + (pending ? 100_000 : 0), 8);
}

package(host) void cleanupExpected(ref OracleCleanupFixture f)
{
    const c = f.offsets[0], a = f.offsets[1], j = a + 64, q = f.offsets[2];
    const t = f.offsets[3], p = f.offsets[4], r = f.offsets[6];
    const responseLength = cast(size_t) readLE(f.bytes, r - 8, 8);
    const record = f.bytes[r .. r + responseLength];
    const expired = record[1] == 4;
    const late = f.slot > 450;
    const alreadyExpired = f.bytes[c + 210] == 2;
    const advance = late && !alreadyExpired ? 2 : 1;
    f.refund = readLE(f.bytes, r - 16, 8);
    f.purseAfterClose = readLE(f.bytes, p - 16, 8) + f.refund;
    f.expense = readLE(f.bytes, q + 480, 8) + readLE(f.bytes, q + 496, 8) + (expired ? 0 : 100_000) + f
        .decisionDebit;
    f.closed = f.bytes.dup;
    if (f.consume)
    {
        const d = f.offsets[7];
        writeLE(f.closed, d - 8, 1024, 8);
        writeLE(f.closed, d - 16, readLE(f.bytes, d - 16, 8) + f.decisionDebit, 8);
        f.closed[d - 48 .. d - 16] = key(42);
        writeLE(f.closed, t - 16, readLE(f.bytes, t - 16, 8) - f.decisionDebit, 8);
    }
    writeLE(f.closed, p - 16, f.purseAfterClose, 8);
    writeLE(f.closed, r - 16, 0, 8);
    writeLE(f.closed, r - 8, 0, 8);
    if (f.erase)
        f.closed[r .. r + responseLength] = 0;
    f.drained = f.closed.dup;
    writeLE(f.drained, p - 16, 0, 8);
    writeLE(f.drained, t - 16, readLE(f.closed, t - 16, 8) + f.purseAfterClose, 8);
    f.expected = f.drained.dup;
    foreach (at; [c + 20, a + 20, j + 20])
        writeLE(f.expected, at, readLE(f.bytes, at, 8) + advance, 8);
    f.expected[c + 210] = 2;
    f.expected[j + 64] = 2;
    f.expected[j + 272] = late || alreadyExpired ? 3 : 1;
    writeLE(f.expected, c + 240, f.expense, 8);
    writeLE(f.expected, c + 248, 105 + ((f.slot - 105) / 20) * 20, 8);
    writeLE(f.expected, c + 280, 0, 8);
    writeLE(f.expected, c + 336, readLE(f.bytes, c + 336, 8) + f.expense, 8);
    writeLE(f.expected, j + 128, f.expense, 8);
    writeLE(f.expected, j + 280, f.slot, 8);
    writeLE(f.expected, q + 20, 3, 8);
    writeLE(f.expected, q + 464, f.slot, 8);
    f.expected[q + 472 .. q + 480] = record[118 .. 126];
    writeLE(f.expected, q + 512, f.refund, 8);
    writeLE(f.expected, q + 528, f.purseAfterClose, 8);
    f.expected[q + 544] = 3;
    f.expected[q + 545] = cast(ubyte)(expired ? 4 : late ? 5 : f.consume ? 2 : 3);
    f.expected[q + 546] = record[3];
    f.expected[q + 548 .. q + 550] = record[4 .. 6];
    f.expected[q + 552 .. q + 560] = record[138 .. 146];
    f.expected[q + 352 .. q + 384] = record[146 .. 178];
    f.expected[q + 384 .. q + 416] = record[70 .. 102];
    f.expected[j + 240 .. j + 272] = questionTerminalHash(f.expected[q .. q + 6144]);
    if (f.consume)
    {
        const d = f.offsets[7];
        f.expected[d .. d + 1024] = f.decision;
        auto prefix = new ubyte[16];
        prefix[0 .. 15] = cast(const(ubyte)[]) "AEA-H2-CONSUME1";
        prefix ~= key(42) ~ f.bytes[d - 80 .. d - 48];
        f.expected[j + 240 .. j + 272] = sha256Of(prefix ~ f.expected[j + 240 .. j + 272] ~ f
                .decision)[];
    }
}

OracleCleanupFixture oracleCleanupFixture(ref const OracleIssueFixture issued, const(ubyte)[] saved,
        CleanupKind kind, bool agent = false, ubyte mode = 1, ulong donation = 0,
        bool alreadyExpired = false, bool erase = false)
{
    OracleCleanupFixture f;
    f.bytes = little(7);
    f.erase = erase;
    f.slot = kind == CleanupKind.stale || kind == CleanupKind.overdue ? 451 : kind == CleanupKind
        .expired || kind == CleanupKind.partialExpired ? 407 : 150;
    foreach (i, role; [0, 1, 2, 3, 4, 5, 7])
    {
        const at = issued.offsets[role];
        account(f, i, saved, at, cast(size_t) readLE(issued.bytes, at - 8, 8));
    }
    nativeTerminal(f, kind, donation);
    const c = f.offsets[0], a = f.offsets[1], j = a + 64;
    if (mode != 1)
    {
        f.bytes[c + 208] = mode;
        writeLE(f.bytes, c + 20, readLE(f.bytes, c + 20, 8) + 1, 8);
    }
    if (alreadyExpired)
    {
        f.slot = 451;
        foreach (at; [c + 20, a + 20, j + 20])
            writeLE(f.bytes, at, readLE(f.bytes, at, 8) + 1, 8);
        f.bytes[c + 210] = 2;
        f.bytes[j + 64] = 2;
        f.bytes[j + 272] = 2;
        writeLE(f.bytes, j + 280, 451, 8);
    }
    cleanupCommand(f, agent);
    cleanupExpected(f);
    return f;
}

OracleCleanupFixture reloadOracleCleanup(ref const OracleCleanupFixture old,
        const(ubyte)[] saved, bool agent)
{
    OracleCleanupFixture f;
    f.bytes = little(old.consume ? 8 : 7);
    f.slot = old.slot;
    f.erase = old.erase;
    f.consume = old.consume;
    foreach (i; 0 .. (old.consume ? 8 : 7))
    {
        const at = old.offsets[i];
        account(f, i, saved, at, cast(size_t) readLE(old.bytes, at - 8, 8));
    }
    cleanupCommand(f, agent);
    f.expected = f.bytes.dup;
    return f;
}

/// Existing independent archive fixture accepts these original account offsets.
OracleRecoveryFixture cleanupRecoveryView(ref const OracleCleanupFixture f)
{
    OracleRecoveryFixture view;
    view.bytes = f.bytes.dup;
    view.slot = f.slot;
    foreach (i, role; [0, 1, 2, 5, 3])
        view.offsets[i] = f.offsets[role];
    return view;
}

OracleCleanupFixture cleanupMaintenance(ref const OracleRecoveryFixture f)
{
    OracleCleanupFixture next;
    next.bytes = f.bytes.dup;
    next.expected = f.expected.dup;
    next.slot = f.slot;
    next.instruction = f.instruction;
    foreach (i; 0 .. 4)
        next.offsets[i] = f.offsets[i];
    return next;
}

OracleCleanupFixture resumeCleanupExpired(ref const OracleCleanupFixture old,
        ref const OracleRecoveryFixture expired, const(ubyte)[] saved, bool agent)
{
    auto merged = old.bytes.dup;
    foreach (i, length; [352, 1440])
        merged[old.offsets[i] .. old.offsets[i] + length]
            = saved[expired.offsets[i] .. expired.offsets[i] + length];
    auto f = reloadOracleCleanup(old, merged, agent);
    cleanupExpected(f);
    return f;
}

/// Independent CLI vector, recorded in docs/research/oracle-pdas.json.
ubyte[] cleanupQuestion(ulong sequence)
{
    if (sequence == 1)
        return oraclePda(2);
    assert(sequence == 6);
    enum text = "376005a8b7b727c5e6154366fac11229657482675ece5eff11d8ca29189ae5b3";
    auto bytes = new ubyte[32];
    foreach (i; 0 .. 32)
    {
        auto pair = text[i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

private void history(ref OracleCleanupFixture f)
{
    const source = accountFixture(2, 15);
    const original = source.offsets[1];
    const c = f.offsets[0], a = f.offsets[1], p = f.offsets[5];
    auto previous = new ubyte[32];
    foreach (size_t i; 0 .. 5)
    {
        auto action = source.bytes[original .. original + 1440].dup;
        action[28 .. 60] = f.bytes[c + 28 .. c + 60];
        action[92 .. 124] = action[28 .. 60];
        auto journal = action[64 .. 352], snapshot = action[352 .. 1440];
        const prepared = 10 + 15 * i;
        writeLE(journal, 72, i + 1, 8);
        writeLE(journal, 88, prepared, 8);
        writeLE(journal, 96, prepared + 1, 8);
        writeLE(journal, 104, prepared + 10, 8);
        writeLE(journal, 280, prepared + 7, 8);
        snapshot[48 .. 80] = action[28 .. 60];
        snapshot[80 .. 112] = f.bytes[a - 80 .. a - 48];
        snapshot[464 .. 520] = journal[72 .. 128];
        snapshot[528 .. 536] = journal[104 .. 112];
        journal[144 .. 176] = snapshotDigest(snapshot);
        auto prefix = new ubyte[88];
        prefix[0 .. 15] = cast(const(ubyte)[]) "AEA-H2-RECEIPT2";
        prefix[16 .. 48] = key(42);
        prefix[48 .. 80] = f.bytes[p - 80 .. p - 48];
        writeLE(prefix, 80, i, 8);
        const digest = sha256Of(prefix ~ action ~ previous);
        const at = p + 112 + i * 1504;
        f.bytes[at .. at + 1504] = action ~ previous ~ digest[];
        previous = digest.dup;
    }
    writeLE(f.bytes, p + 20, 6, 8);
    writeLE(f.bytes, p + 64, 5, 8);
    writeLE(f.bytes, p + 72, 5, 8);
    f.bytes[p + 80 .. p + 112] = previous;
}

/// Synthetic retained history plus a rebased real issued request; this does not
/// claim six public prepare/issue cycles or native bank execution.
OracleCleanupFixture cleanupWithHistory(ref const OracleCleanupFixture old, bool agent)
{
    auto f = copy(old);
    const c = f.offsets[0], a = f.offsets[1], j = a + 64, q = f.offsets[2], r = f.offsets[6];
    history(f);
    writeLE(f.bytes, c + 200, 7, 8);
    f.bytes[c + 211] = 0;
    writeLE(f.bytes, c + 288, 6, 8);
    writeLE(f.bytes, c + 296, 5, 8);
    writeLE(f.bytes, c + 336, 125, 8);
    writeLE(f.bytes, c + 344, 200, 8);
    writeLE(f.bytes, j + 72, 6, 8);
    auto snapshot = f.bytes[a + 352 .. a + 1440];
    auto question = f.bytes[q .. q + 6144];
    writeLE(snapshot, 464, 6, 8);
    writeLE(question, 416, 6, 8);
    writeLE(question, 577, 6, 8);
    const length = cast(size_t) readLE(question, 550, 2);
    const requestHash = questionWireHash(question[576 .. 576 + length]);
    const response = sha256Of(cast(const(ubyte)[]) "slonana-http-oracle-v1" ~ oraclePda(4) ~ little(6));
    snapshot[304 .. 336] = cleanupQuestion(6);
    snapshot[400 .. 432] = requestHash;
    snapshot[680 .. 712] = response[];
    snapshot[832 .. 864] = response[];
    question[128 .. 160] = response[];
    question[256 .. 288] = requestHash;
    question[288 .. 320] = snapshotDigest(snapshot);
    question[320 .. 352] = questionIdentity(question);
    f.bytes[j + 144 .. j + 176] = question[288 .. 320];
    f.bytes[q - 80 .. q - 48] = cleanupQuestion(6);
    f.bytes[r - 80 .. r - 48] = response[];
    f = reloadOracleCleanup(f, f.bytes, agent);
    cleanupExpected(f);
    return f;
}

/// Invalid envelopes and bindings must fail before either CPI.
OracleCleanupFixture[] cleanupRejections(ref const OracleCleanupFixture base, bool agent)
{
    OracleCleanupFixture[] cases;
    void corrupt(size_t at)
    {
        auto f = copy(base);
        f.bytes[at] ^= 1;
        cases ~= f;
    }

    foreach (role; 0 .. 7)
    {
        const at = base.offsets[role];
        foreach (offset; [80, 48, 87, 86, 85])
            corrupt(at - offset);
    }
    foreach (role; [0, 1, 2, 5, 6])
        corrupt(base.offsets[role]);
    foreach (offset; [1, 2, 4, 12, 20])
        corrupt(base.instruction + (agent ? 7 : 0) + offset);
    foreach (offset; [28, 64, 96, 128, 256, 288, 320, 416, 456, 480, 488, 496, 504, 544, 550, 577])
        corrupt(base.offsets[2] + offset);
    foreach (offset; [1, 6, 38, 102, 110, 134, 138, 142, 146])
        corrupt(base.offsets[6] + offset);
    foreach (role; [3, 4, 6])
    {
        auto f = copy(base);
        writeLE(f.bytes, f.offsets[role] - 16, ulong.max, 8);
        cases ~= f;
    }
    foreach (slot; [0UL, 104UL, 105UL, 106UL, 119UL])
    {
        auto f = copy(base);
        f.slot = slot;
        cases ~= f;
    }
    return cases;
}
