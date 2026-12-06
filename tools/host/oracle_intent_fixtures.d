/// Independent retained-question bytes and commitment construction.
module host.oracle_intent_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.oracle_fixtures : oracleFixture;
import std.digest.sha : sha256Of;

ubyte[] oracleIntentWire(bool maximum = false)
{
    return oracleFixture(maximum ? 4096 : 64, 0, maximum).request;
}

private ubyte[] domain(string text, size_t length = 16)
{
    auto value = new ubyte[length];
    value[0 .. text.length] = cast(const(ubyte)[]) text;
    return value;
}

ubyte[] questionWireHash(const(ubyte)[] wire)
{
    return sha256Of(domain("AEA-H2-ORACLE1") ~ wire).dup;
}

ubyte[] questionIdentity(const(ubyte)[] record, const(ubyte)[] program = null)
{
    auto prefix = domain("AEA-H2-QUESTION3") ~ (program.length ? program : key(42))
        ~ record[28 .. 60] ~ record[64 .. 320];
    foreach (size_t at; [416, 424, 432, 440, 448, 480])
        prefix ~= record[at .. at + 8];
    prefix ~= [record[547]] ~ record[560 .. 568] ~ [record[568]];
    assert(prefix.length == 394);
    const length = cast(size_t) readLE(record, 550, 2);
    return sha256Of(prefix ~ record[576 .. 576 + length]).dup;
}

ubyte[] questionTerminalHash(const(ubyte)[] record)
{
    const length = cast(size_t) readLE(record, 550, 2);
    return sha256Of(domain("AEA-H2-ORCDONE1") ~ key(42) ~ record[0 .. 576]
            ~ record[576 .. 576 + length]).dup;
}

/// phase: prepared=1, pending=2, fulfilled closed=3, never-issued abandoned=4.
ubyte[] oracleIntentFixture(ubyte phase = 1, bool maximum = false)
{
    const wire = oracleIntentWire(maximum);
    auto record = new ubyte[6144];
    record[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    record[8] = 3;
    record[10] = 9;
    record[12] = 64;
    writeLE(record, 16, 6080, 4);
    writeLE(record, 20, phase == 1 ? 1 : phase == 3 ? 3 : 2, 8);
    record[28 .. 60] = key(1);
    record[64 .. 96] = key(4);
    record[96 .. 128] = key(8);
    record[128 .. 160] = sha256Of(cast(const(ubyte)[]) "slonana-http-oracle-v1" ~ key(8) ~ little(7))[];
    record[160 .. 192] = key(6);
    record[192 .. 224] = key(11);
    record[224 .. 256] = key(12);
    record[256 .. 288] = questionWireHash(wire);
    record[288 .. 320] = key(7);
    foreach (pair; [
            [416UL, 7UL], [424UL, 1UL], [432UL, 100UL], [440UL, 101UL], [448UL, 450UL],
            [480UL, 10_000UL]
        ])
        writeLE(record, cast(size_t) pair[0], pair[1], 8);
    record[544] = phase;
    writeLE(record, 550, wire.length, 2);
    record[576 .. 576 + wire.length] = wire;
    record[320 .. 352] = questionIdentity(record);
    if (phase == 2 || phase == 3)
        foreach (pair; [
                [456UL, 105UL], [488UL, 20_000UL], [496UL, 5_000UL], [504UL, 125_000UL],
                [520UL, 144_000UL], [536UL, 134_000UL]
            ])
            writeLE(record, cast(size_t) pair[0], pair[1], 8);
    if (phase == 3)
    {
        record[545] = 2;
        writeLE(record, 464, 150, 8);
        writeLE(record, 472, 120, 8);
        writeLE(record, 512, 20_000, 8);
        writeLE(record, 528, 39_000, 8);
        record[352 .. 384] = sha256Of(cast(const(ubyte)[]) "ok").dup;
        record[384 .. 416] = key(9);
        writeLE(record, 548, 200, 2);
        writeLE(record, 552, 2, 4);
        writeLE(record, 556, 2, 4);
    }
    if (phase == 4)
        writeLE(record, 464, 451, 8);
    return record;
}

ubyte[] oracleIntentPair(bool expired = false)
{
    auto core = new ubyte[352], journal = new ubyte[288];
    foreach (index, bytes; [core, journal])
    {
        bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
        bytes[8] = 1;
        bytes[10] = cast(ubyte)(index + 1);
        bytes[12] = 64;
        writeLE(bytes, 16, index == 0 ? 288 : 224, 4);
        writeLE(bytes, 20, (index == 0 ? 3 : 2) + (expired ? 1 : 0), 8);
        bytes[28 .. 60] = key(1);
    }
    foreach (i, value; [2, 3, 4, 5])
        core[64 + i * 32 .. 96 + i * 32] = cast(ubyte) value;
    core[304 .. 336] = key(6);
    core[208 .. 212] = [1, 1, cast(ubyte)(expired ? 2 : 1), 9];
    foreach (pair; [
            [192UL, 1UL], [200UL, 8UL], [216UL, 10_000UL], [224UL, 500_000UL],
            [232UL, 1_000_000UL], [248UL, 100UL], [256UL, 100UL], [264UL, 1_000UL],
            [272UL, 2_000UL], [280UL, 300_000UL], [288UL, 7UL], [296UL, 6UL]
        ])
        writeLE(core, cast(size_t) pair[0], pair[1], 8);
    journal[64] = expired ? 2 : 1;
    foreach (pair; [
            [72UL, 7UL], [80UL, 1UL], [88UL, 100UL], [96UL, 101UL], [104UL, 450UL],
            [112UL, 200_000UL], [120UL, 100_000UL]
        ])
        writeLE(journal, cast(size_t) pair[0], pair[1], 8);
    journal[144 .. 176] = key(7);
    journal[176 .. 208] = key(6);
    journal[208 .. 240] = key(11);
    if (expired)
    {
        journal[272] = 2;
        writeLE(journal, 280, 451, 8);
    }
    return core ~ journal;
}

import host.executable_fixtures : CodeFixture, codeEnvelope;

struct OracleIntentCase
{
    string name;
    ubyte[] input, expected, output;
    ulong status;
    size_t failAt;
}

ubyte[] oracleIssueFixture()
{
    auto prepared = oracleIntentFixture();
    auto bytes = prepared[128 .. 160].dup;
    foreach (ulong value; [
        7UL, 105UL, 405UL, 100_000UL, 20_000UL, 5_000UL, 125_000UL,
        19_000UL, 144_000UL, 134_000UL
    ])
        bytes ~= little(value);
    return bytes;
}

ubyte[] oracleClosureFixture(const(ubyte)[] closed)
{
    return closed[512 .. 520] ~ closed[528 .. 536] ~ closed[545 .. 547]
        ~ closed[548 .. 550] ~ new ubyte[4] ~ closed[472 .. 480]
        ~ closed[552 .. 560] ~ closed[352 .. 416];
}

OracleIntentCase oracleIntentCase(ubyte mode, ubyte[] before, ubyte[] after,
        bool coreExpired = false, ulong slot = 150, ubyte[] tail = null)
{
    CodeFixture f;
    f.keys = [key(17)];
    f.owners = [key(42)];
    f.flags = [2];
    f.data = [before.dup];
    f.wire = [mode] ~ little(slot) ~ oracleIntentPair(coreExpired) ~ before ~ tail;
    OracleIntentCase test;
    test.name = "retained question transition and reload";
    test.input = codeEnvelope(f);
    test.expected = test.input.dup;
    test.expected[96 .. 6240] = after;
    test.output = new ubyte[88];
    test.output[0 .. 32] = after[320 .. 352];
    test.output[72] = after[544];
    test.output[73] = 255;
    test.output[74] = mode >= 1 && mode <= 4 ? 1 : 0;
    if (mode == 5)
    {
        test.output[32 .. 64] = questionTerminalHash(after);
        const ulong expense = after[544] == 4 ? 10_000 : after[545] == 4 ? 15_000 : 115_000;
        writeLE(test.output, 64, expense, 8);
        test.output[73] = coreExpired ? 8 : 9;
    }
    if (mode == 6)
        test.output[80 .. 88] = after[456 .. 464];
    return test;
}

private void reject(ref OracleIntentCase test, ulong status)
{
    test.status = status;
    test.expected = test.input.dup;
    test.output = null;
}

OracleIntentCase[] oracleIntentCases()
{
    OracleIntentCase[] cases;
    foreach (maximum; [false, true])
    {
        auto prepared = oracleIntentFixture(1, maximum);
        auto pending = oracleIntentFixture(2, maximum);
        auto closed = oracleIntentFixture(3, maximum);
        auto abandoned = oracleIntentFixture(4, maximum);
        cases ~= oracleIntentCase(0, prepared, prepared);
        cases ~= oracleIntentCase(1, prepared, prepared);
        cases ~= oracleIntentCase(2, prepared, pending, false, 105, oracleIssueFixture());
        cases ~= oracleIntentCase(0, pending, pending);
        cases ~= oracleIntentCase(6, pending, pending);
        cases ~= oracleIntentCase(3, pending, closed, false, 150, oracleClosureFixture(closed));
        cases ~= oracleIntentCase(0, closed, closed);
        cases ~= oracleIntentCase(5, closed, closed);
        cases ~= oracleIntentCase(4, prepared, abandoned, true, 451);
        cases ~= oracleIntentCase(5, abandoned, abandoned, true, 451);
    }
    auto expired = oracleIntentFixture(3);
    expired[545] = 4;
    expired[352 .. 416] = 0;
    writeLE(expired, 464, 406, 8);
    writeLE(expired, 472, 0, 8);
    writeLE(expired, 528, 139_000, 8);
    expired[548 .. 550] = 0;
    expired[552 .. 560] = 0;
    cases ~= oracleIntentCase(3, oracleIntentFixture(2), expired, false, 406, oracleClosureFixture(expired));
    cases ~= oracleIntentCase(5, expired, expired);
    auto stale = oracleIntentFixture(3);
    stale[545] = 5;
    writeLE(stale, 464, 451, 8);
    cases ~= oracleIntentCase(3, oracleIntentFixture(2), stale, true, 451, oracleClosureFixture(stale));
    cases ~= oracleIntentCase(5, stale, stale, true, 451);
    foreach (ulong donation; [1UL, 1_000_000UL])
    {
        auto surplus = oracleIntentFixture(3);
        writeLE(surplus, 512, 20_000 + donation, 8);
        writeLE(surplus, 528, 39_000 + donation, 8);
        cases ~= oracleIntentCase(3, oracleIntentFixture(2), surplus, false, 150, oracleClosureFixture(
                surplus));
        cases ~= oracleIntentCase(5, surplus, surplus);
    }
    foreach (ubyte phase; 2 .. 5)
    {
        auto replay = oracleIntentCase(2, oracleIntentFixture(phase), oracleIntentFixture(2),
                false, 105, oracleIssueFixture());
        reject(replay, 1022);
        cases ~= replay;
    }
    foreach (ubyte phase; [1, 3, 4])
    {
        auto unavailable = oracleIntentCase(6, oracleIntentFixture(phase), oracleIntentFixture(phase));
        reject(unavailable, 1022);
        cases ~= unavailable;
    }
    foreach (size_t at; [0, 9, 11, 14, 60, 569, 575, 6143])
    {
        auto corrupt = oracleIntentFixture();
        corrupt[at] ^= 1;
        auto test = oracleIntentCase(0, corrupt, corrupt);
        reject(test, 1020);
        cases ~= test;
    }
    foreach (size_t at; [28, 64, 96, 128, 160, 192, 224, 256, 288, 320, 480, 547, 560, 600])
    {
        auto corrupt = oracleIntentFixture();
        corrupt[at] ^= 1;
        auto test = oracleIntentCase(0, corrupt, corrupt);
        reject(test, 1025);
        cases ~= test;
    }
    foreach (size_t at; [32, 40, 48, 56, 64, 72, 80, 88, 96, 104])
    {
        auto observed = oracleIssueFixture();
        observed[at] ^= 255;
        auto test = oracleIntentCase(2, oracleIntentFixture(), oracleIntentFixture(2), false, 105, observed);
        reject(test, ulong.max); // Every corrupted proof must fail; individual guards have distinct codes.
        // A funding transfer is allowed to be lower than the opening balance;
        // test an out-of-range transfer instead of a valid different contribution.
        if (at == 104)
        {
            observed = oracleIssueFixture();
            writeLE(observed, 104, ulong.max, 8);
            test = oracleIntentCase(2, oracleIntentFixture(), oracleIntentFixture(2), false, 105, observed);
            reject(test, 1024);
        }
        cases ~= test;
    }
    foreach (size_t failed; 1 .. 5)
    {
        auto test = oracleIntentCase(5, oracleIntentFixture(3), oracleIntentFixture(3));
        test.failAt = failed;
        reject(test, 1026);
        cases ~= test;
    }
    return cases;
}

import host.snapshot_fixtures : snapshotDigest;

/// Independent native Request snapshot: purse SW, fixed registry W, response W.
ubyte[] oracleActionFixture(bool maximum = false)
{
    const question = oracleIntentFixture(1, maximum);
    auto bytes = new ubyte[1088];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEASNAP1";
    bytes[8] = 1;
    bytes[10] = 2;
    bytes[11] = 3;
    bytes[12] = 50;
    bytes[16 .. 48] = key(42);
    bytes[48 .. 80] = key(1);
    bytes[80 .. 112] = key(4);
    bytes[112 .. 144] = key(8);
    auto oracle = key(0x33), registry = key(0x44);
    oracle[0 .. 10] = cast(const(ubyte)[]) "HttpOracle";
    registry[0 .. 13] = cast(const(ubyte)[]) "HttpOracleReg";
    bytes[144 .. 176] = oracle;
    bytes[208 .. 240] = domain("AEA-H2-HTTP-ABI1", 32);
    bytes[240 .. 272] = key(11);
    bytes[272 .. 304] = key(6);
    bytes[304 .. 336] = key(17);
    bytes[368 .. 400] = domain("AEA-H2-ORACLE-RESULT1", 32);
    bytes[400 .. 432] = question[256 .. 288];
    bytes[432 .. 464] = key(12);
    foreach (i, value; [7UL, 1UL, 100UL, 101UL, 450UL, 200_000UL, 100_000UL])
        writeLE(bytes, 464 + i * 8, value, 8);
    bytes[536 .. 568] = key(8);
    bytes[600] = 3;
    bytes[608 .. 640] = registry;
    bytes[640 .. 672] = oracle;
    bytes[672] = 1;
    bytes[680 .. 712] = question[128 .. 160];
    bytes[744] = 1;
    writeLE(bytes, 824, 10_000, 8);
    bytes[832 .. 864] = question[128 .. 160];
    return bytes;
}

ubyte[] oracleBoundQuestion(ubyte phase = 1, bool maximum = false)
{
    auto record = oracleIntentFixture(phase, maximum);
    record[288 .. 320] = snapshotDigest(oracleActionFixture(maximum));
    record[320 .. 352] = questionIdentity(record);
    return record;
}

private OracleIntentCase boundCase(ubyte mode, ubyte[] question, ubyte[] snapshot)
{
    auto test = oracleIntentCase(mode, question, question, false, 150, snapshot);
    // Locate the instruction from the known one-account loader envelope.
    enum suffixBytes = 32 + 6793 + 1088;
    const total = test.input.length;
    assert(total >= suffixBytes);
    const wire = total - suffixBytes;
    const journalHash = wire + 505;
    test.input[journalHash .. journalHash + 32] = question[288 .. 320];
    test.expected = test.input.dup;
    if (mode == 8)
        test.output[74] = 1;
    return test;
}

OracleIntentCase[] oracleBoundCases()
{
    OracleIntentCase[] cases;
    foreach (maximum; [false, true])
    {
        auto snapshot = oracleActionFixture(maximum);
        foreach (ubyte phase; 1 .. 5)
            cases ~= boundCase(7, oracleBoundQuestion(phase, maximum), snapshot);
        cases ~= boundCase(8, oracleBoundQuestion(1, maximum), snapshot);
    }
    foreach (size_t at; [
        80, 112, 144, 176, 208, 240, 272, 304, 336, 368, 400, 432,
        464, 472, 480, 488, 496, 504, 512, 520, 528, 536, 568, 600, 608, 640, 672, 680, 712, 744, 824,
        832
    ])
    {
        auto snapshot = oracleActionFixture();
        snapshot[at] ^= 1;
        auto test = boundCase(7, oracleBoundQuestion(), snapshot);
        reject(test, ulong.max);
        cases ~= test;
    }
    // A valid replacement request with recomputed question hashes still fails
    // against the action's original Request hash, despite unchanged journal digest.
    foreach (size_t at; [224, 480, 600])
    {
        auto question = oracleBoundQuestion();
        question[at] ^= 1;
        const length = cast(size_t) readLE(question, 550, 2);
        question[256 .. 288] = questionWireHash(question[576 .. 576 + length]);
        question[320 .. 352] = questionIdentity(question);
        auto test = boundCase(7, question, oracleActionFixture());
        reject(test, ulong.max);
        cases ~= test;
    }
    foreach (ubyte mode; [7, 8])
        foreach (size_t failAt; 1 .. (mode == 7 ? 6 : 9))
        {
            auto test = boundCase(mode, oracleBoundQuestion(), oracleActionFixture());
            test.failAt = failAt;
            reject(test, ulong.max);
            cases ~= test;
        }
    return cases;
}
