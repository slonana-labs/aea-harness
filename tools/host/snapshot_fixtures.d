/// Independent snapshot and durable-record byte oracle; no production imports.
module host.snapshot_fixtures;

import host.elf : little, readLE, writeLE;
import std.digest.sha : sha256Of;

struct SnapshotCase
{
    string name;
    ubyte[] bytes;
    ulong status;
}

ubyte[] snapshotFixture(bool purse = true)
{
    auto bytes = new ubyte[1088];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEASNAP1";
    bytes[8] = 1;
    bytes[10] = purse ? 1 : 0;
    bytes[11] = purse ? 2 : 1;
    bytes[12] = 3;
    bytes[14] = 4;
    const ubyte[14] keys = [42, 1, 4, 7, 10, 11, 12, 8, 6, 13, 14, 15, 16, 0];
    foreach (size_t i; 0 .. keys.length)
        bytes[16 + i * 32 .. 48 + i * 32] = i == 3 && !purse ? 0 : keys[i];
    const ulong[9] values = [1, 1, 105, 106, 110, purse ? 30UL : 0, purse ? 20UL : 0, 1, 112];
    foreach (size_t i; 0 .. values.length)
        writeLE(bytes, 464 + i * 8, values[i], 8);
    bytes[536 .. 568] = purse ? 7 : 9;
    if (purse)
    {
        bytes[600] = 3;
        bytes[608 .. 640] = 9;
        bytes[672] = 1;
    }
    bytes[824 .. 827] = [129, 2, 3];
    return bytes;
}

ubyte[] snapshotDigest(const(ubyte)[] bytes)
{
    auto prefix = new ubyte[48];
    prefix[0 .. 14] = cast(const(ubyte)[]) "AEA-H2-INTENT1";
    prefix[16 .. 48] = bytes[16 .. 48];
    return sha256Of(prefix ~ bytes)[].dup;
}

ubyte[] snapshotId(const(ubyte)[] bytes)
{
    auto prefix = new ubyte[88];
    prefix[0 .. 14] = cast(const(ubyte)[]) "AEA-H2-ACTION1";
    prefix[16 .. 48] = bytes[16 .. 48];
    prefix[48 .. 80] = bytes[48 .. 80];
    prefix[80 .. 88] = bytes[464 .. 472];
    return sha256Of(prefix ~ snapshotDigest(bytes))[].dup;
}

SnapshotCase[] snapshotCases()
{
    SnapshotCase[] cases;
    void reject(string name, ubyte[] bytes, ulong status)
    {
        cases ~= SnapshotCase(name, bytes, status);
    }

    foreach (purse; [false, true])
    {
        cases ~= SnapshotCase("canonical snapshot", snapshotFixture(purse), 0);
        foreach (size_t length; [0, 256])
        {
            auto bytes = snapshotFixture(purse);
            writeLE(bytes, 12, length, 2);
            bytes[824 .. 1080] = 0;
            if (length)
                bytes[824 .. 1080] = 0xa5;
            cases ~= SnapshotCase("argument length boundary", bytes, 0);
        }
        foreach (size_t output; [0, 1024])
        {
            auto bytes = snapshotFixture(purse);
            writeLE(bytes, 14, output, 2);
            cases ~= SnapshotCase("return length boundary", bytes, 0);
        }
    }
    foreach (size_t i; 0 .. 10)
    {
        auto bytes = snapshotFixture();
        bytes[i] ^= 1;
        reject("header corruption", bytes, 660);
    }
    foreach (size_t offset; [11, 12, 14])
    {
        auto bytes = snapshotFixture();
        writeLE(bytes, offset, offset == 11 ? 5 : offset == 12 ? 257 : 1025, offset == 11 ? 1 : 2);
        reject("wire bound exceeded", bytes, 660);
    }
    foreach (size_t i; 827 .. 1088)
    {
        auto bytes = snapshotFixture();
        bytes[i] = 1;
        reject("noncanonical argument padding", bytes, 660);
    }
    foreach (size_t i; 680 .. 824)
    {
        auto bytes = snapshotFixture();
        bytes[i] = 1;
        reject("unused account slot", bytes, 660);
    }
    foreach (size_t account; 0 .. 2)
        foreach (size_t i; 601 .. 608)
        {
            auto bytes = snapshotFixture();
            bytes[i + account * 72] = 1;
            reject("account padding", bytes, 660);
        }
    foreach (size_t field; [0, 1, 2, 4, 5, 6, 7, 8, 11, 12])
    {
        auto bytes = snapshotFixture();
        bytes[16 + field * 32 .. 48 + field * 32] = 0;
        reject("missing required identity", bytes, 661);
    }
    auto bad = snapshotFixture();
    bad[144 .. 176] = 42;
    reject("self invocation", bad, 661);
    bad = snapshotFixture();
    bad[608 .. 640] = 7;
    reject("duplicate callee key", bad, 661);
    bad = snapshotFixture();
    bad[608 .. 640] = 0;
    reject("zero callee key", bad, 661);
    foreach (ubyte flag; [2, 3, 4, 128, 255])
    {
        bad = snapshotFixture();
        bad[672] = flag;
        reject("additional signer or unknown flags", bad, 662);
    }
    bad = snapshotFixture();
    bad[10] = 2;
    reject("unknown profile", bad, 662);
    bad = snapshotFixture();
    bad[568] = 99;
    reject("program-owned purse", bad, 662);
    bad = snapshotFixture();
    bad[600] = 1;
    reject("unsigned purse", bad, 662);
    foreach (ubyte key; [42, 1, 4, 10])
    {
        bad = snapshotFixture();
        bad[608 .. 640] = key;
        reject("protected callee key", bad, 662);
    }
    bad = snapshotFixture();
    bad[640 .. 672] = 42;
    reject("harness-owned callee state", bad, 662);
    bad = snapshotFixture(false);
    bad[600] = 1;
    reject("readonly write permission", bad, 662);
    foreach (size_t offset; [464, 472])
    {
        bad = snapshotFixture();
        writeLE(bad, offset, 0, 8);
        reject("zero sequence or policy epoch", bad, 663);
    }
    bad = snapshotFixture();
    writeLE(bad, 504, ulong.max, 8);
    reject("exposure overflow", bad, 663);
    foreach (pair; [[488UL, 104UL], [496UL, 105UL], [528UL, 109UL]])
    {
        bad = snapshotFixture();
        writeLE(bad, cast(size_t) pair[0], pair[1], 8);
        reject("invalid time interval", bad, 664);
    }
    bad = snapshotFixture();
    bad[336 .. 368] = 0;
    reject("expiry without quote", bad, 664);
    return cases;
}

private ubyte[] header(size_t length, ubyte kind, ulong revision)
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

ubyte[] snapshotCore(bool prepared, bool purse = true)
{
    auto bytes = header(352, 1, prepared ? 2 : 1);
    bytes[64 .. 96] = 2;
    bytes[96 .. 128] = 3;
    bytes[128 .. 160] = 4;
    bytes[160 .. 192] = 5;
    bytes[304 .. 336] = 6;
    bytes[208] = 1;
    bytes[209] = 1;
    bytes[210] = prepared ? 1 : 0;
    bytes[211] = prepared ? 15 : 16;
    foreach (pair; [
            [192UL, 1UL], [200UL, prepared ? 2UL : 1UL], [216UL, 100UL],
            [224UL, 80UL], [232UL, 120UL], [248UL, 100UL], [256UL, 20UL],
            [264UL, 1000UL], [272UL, 1100UL], [280UL, prepared && purse ? 50UL : 0UL],
            [288UL, prepared ? 1UL : 0UL]
        ])
        writeLE(bytes, cast(size_t) pair[0], pair[1], 8);
    return bytes;
}

ubyte[] snapshotJournal(const(ubyte)[] snapshot, bool prepared)
{
    auto bytes = header(288, 2, prepared ? 2 : 1);
    if (!prepared)
        return bytes;
    bytes[64] = 1;
    bytes[72 .. 128] = snapshot[464 .. 520];
    bytes[144 .. 176] = snapshotDigest(snapshot);
    bytes[176 .. 208] = snapshot[272 .. 304];
    bytes[208 .. 240] = snapshot[240 .. 272];
    return bytes;
}

ubyte[] snapshotRecord(const(ubyte)[] snapshot, bool prepared = true)
{
    auto bytes = header(1440, 4, prepared ? 2 : 1);
    bytes[64 .. 352] = snapshotJournal(snapshot, prepared);
    if (prepared)
        bytes[352 .. $] = snapshot;
    return bytes;
}

/// Test envelope: mode/slot/cash, core, metadata, snapshot, scratch record, program.
ubyte[] snapshotEnvelope(ubyte mode, const(ubyte)[] snapshot)
{
    ubyte[] instruction = [mode];
    instruction ~= little(mode == 2 ? 106 : 105) ~ little(200);
    const bool purse = snapshot[10] == 1;
    instruction ~= snapshotCore(mode == 2, purse) ~ snapshotJournal(snapshot, false) ~ snapshot;
    instruction ~= mode == 2 ? snapshotRecord(snapshot) : new ubyte[1440];
    auto envelope = little(0) ~ little(instruction.length) ~ instruction ~ new ubyte[32];
    envelope[$ - 32 .. $] = 42;
    return envelope;
}

ubyte[] admittedOutput(const(ubyte)[] snapshot)
{
    return snapshotCore(true, snapshot[10] == 1) ~ snapshotJournal(snapshot, true)
        ~ snapshotDigest(
                snapshot) ~ snapshotId(snapshot);
}
