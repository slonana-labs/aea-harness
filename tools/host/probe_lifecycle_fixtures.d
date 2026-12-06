/// Independent durable-probe envelopes, retained records and full postimages.
module host.probe_lifecycle_fixtures;

import host.creation_fixtures : address;
import host.discovery_fixtures : discoveryFixture, scannedExpected;
import host.executable_fixtures : CodeFixture, codeFixture, expectedIdentity, key;
import host.elf : little, readLE, writeLE;
import std.digest.sha : sha256Of;
import std.conv : parse;

enum ulong probeRent = 116_480; // (1536 + 128) * 35 * 2

enum Fault : ubyte
{
    none,
    clock,
    rent,
    find,
    derive,
    hash,
    system,
    target,
    clear,
    empty,
    oversized,
    producer,
    changeCode,
    changeCore,
    changeDiscovery,
    changeAttempt,
    wrongCredit,
    dirtyAllocation
}

struct ProbeFixture
{
    ubyte[] bytes;
    size_t[6] offsets;
    size_t count, instruction;
    ubyte kind, operation;
    ulong prefunding;
}

struct ProbeCase
{
    string name;
    ProbeFixture input;
    ubyte[] expected;
    ulong status;
    ulong slot;
    ubyte[] reply;
    Fault fault;
    size_t failAt;
}

ubyte[] attemptAddress()
{
    enum text = "65ccc7461be48999c3ead7d242584557bbb5bd98dbf8a5e2a8831ce0fb7c1f05";
    ubyte[] bytes = new ubyte[32];
    foreach (i; 0 .. 32)
    {
        auto pair = text[i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

ubyte[][] attemptSeeds(bool bump)
{
    auto domain = new ubyte[16];
    domain[0 .. 12] = cast(const(ubyte)[]) "aea-h2-probe";
    auto seeds = [domain, address(0), little(1)];
    if (bump)
        seeds ~= [cast(ubyte) 249];
    return seeds;
}

private ubyte[] record(const(ubyte)[] address, const(ubyte)[] owner,
        const(ubyte)[] data, ubyte flags, ulong balance)
{
    auto bytes = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[3] = (flags >> 2) & 1;
    bytes[8 .. 40] = address;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, balance, 8);
    writeLE(bytes, 80, data.length, 8);
    bytes[88 .. 88 + data.length] = data;
    return bytes;
}

private CodeFixture candidate(ubyte kind)
{
    auto code = codeFixture(kind);
    code.keys[0] = little(1) ~ new ubyte[24];
    return code;
}

ubyte[] preparedRecord(ubyte kind = 3, ulong prefunding = 0)
{
    auto scan = discoveryFixture();
    auto scanned = scannedExpected(scan);
    const core = scanned[scan.offsets[0] .. scan.offsets[0] + 352];
    const discovery = scanned[scan.offsets[1] .. scan.offsets[1] + 512];
    const code = candidate(kind);
    const identity = expectedIdentity(code);
    auto record = new ubyte[1536];
    record[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    record[8] = 1;
    record[10] = 7;
    record[12] = 64;
    writeLE(record, 16, 1472, 4);
    writeLE(record, 20, 1, 8);
    record[28 .. 60] = address(0);
    record[64 .. 224] = identity[32 .. 192];
    record[224 .. 256] = core[304 .. 336];
    record[256 .. 288] = discovery[64 .. 96];
    foreach (i, value; [
        1UL, 1, 2, 2, 1, 106, 1000, 0, prefunding < probeRent ? probeRent - prefunding : 0
    ])
        writeLE(record, 352 + i * 8, value, 8);
    writeLE(record, 424, readLE(identity, 8, 8), 8);
    writeLE(record, 432, readLE(identity, 16, 8), 4);
    writeLE(record, 436, readLE(identity, 24, 8), 4);
    record[446] = kind;
    record[447] = kind == 3 ? 1 : 0;
    record[448] = 1;
    record[464 .. 496] = key(44);
    return record;
}

ProbeFixture probeFixture(ubyte operation = 0, ubyte kind = 3, ulong prefunding = 0)
{
    auto scan = discoveryFixture();
    auto scanned = scannedExpected(scan);
    const core = scanned[scan.offsets[0] .. scan.offsets[0] + 352];
    auto discovery = scanned[scan.offsets[1] .. scan.offsets[1] + 512].dup;
    if (operation != 0)
    {
        writeLE(discovery, 20, 3, 8);
        writeLE(discovery, 496, 1, 8);
        writeLE(discovery, 504, 1, 8);
    }
    const code = candidate(kind);
    const program = key(42);
    const attempt = operation == 0 ? null : preparedRecord(kind, prefunding);
    ubyte[][] records = [
        record(address(0), program, core, 0, 2_000_000),
        record(address(4), program, discovery, 2, 2_000_000),
        record(attemptAddress(), operation == 0 ? key(0) : program, attempt, 2,
                operation == 0 ? prefunding : prefunding < probeRent ? probeRent : prefunding)
    ];
    if (operation != 2)
    {
        records ~= record(code.keys[0], code.owners[0], code.data[0], 4, 777);
        if (operation == 0)
            records ~= record(key(44), key(0), null, 3, 2_000_000);
        if (kind == 3)
            records ~= record(code.keys[1], code.owners[1], code.data[1], 0, 777);
    }
    ProbeFixture f;
    f.kind = kind;
    f.operation = operation;
    f.prefunding = prefunding;
    f.count = records.length;
    f.bytes = little(f.count);
    foreach (i, value; records)
    {
        f.offsets[i] = f.bytes.length + 88;
        f.bytes ~= value;
    }
    ubyte[] wire = [4, 1, operation == 0 ? cast(ubyte) 33 : 25, 0];
    wire ~= little(2) ~ little(operation == 0 ? 2 : 3) ~ little(operation == 0 ? 0 : 1) ~ [
        operation
    ];
    if (operation == 0)
        wire ~= little(200_000);
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ program;
    return f;
}

ubyte[] preparedExpected(ref const ProbeFixture f)
{
    auto bytes = f.bytes.dup;
    const at = f.offsets[2];
    bytes[at - 48 .. at - 16] = key(42);
    writeLE(bytes, at - 8, 1536, 8);
    const debit = f.prefunding < probeRent ? probeRent - f.prefunding : 0;
    writeLE(bytes, at - 16, f.prefunding + debit, 8);
    writeLE(bytes, f.offsets[4] - 16, 2_000_000 - debit, 8);
    bytes[at .. at + 1536] = preparedRecord(f.kind, f.prefunding);
    const d = f.offsets[1];
    writeLE(bytes, d + 20, 3, 8);
    writeLE(bytes, d + 496, 1, 8);
    writeLE(bytes, d + 504, 1, 8);
    return bytes;
}

ubyte[] terminalExpected(ref const ProbeFixture f, const(ubyte)[] reply, ulong slot = 107, ulong reason = 0)
{
    auto bytes = f.bytes.dup;
    auto attempt = bytes[f.offsets[2] .. f.offsets[2] + 1536];
    writeLE(attempt, 20, 2, 8);
    writeLE(attempt, 408, slot, 8);
    attempt[448] = f.operation == 2 ? 4 : reason ? 3 : 2;
    writeLE(attempt, 456, reason, 8);
    if (reply.length)
    {
        writeLE(attempt, 444, reply.length, 2);
        attempt[512 .. 512 + reply.length] = reply;
        auto prefix = new ubyte[128];
        prefix[0 .. 13] = cast(const(ubyte)[]) "AEA-H2-PROBE1";
        prefix[16 .. 48] = address(0);
        writeLE(prefix, 48, 1, 8);
        prefix[64 .. 96] = attempt[64 .. 96];
        prefix[96 .. 128] = attempt[192 .. 224];
        const hash = sha256Of(prefix ~ reply);
        attempt[288 .. 320] = hash[];
    }
    const at = f.offsets[1];
    writeLE(bytes, at + 20, 4, 8);
    writeLE(bytes, at + 504, 0, 8);
    const count = bytes[at + 144];
    foreach (i; 1 .. count)
        bytes[at + 176 + (i - 1) * 40 .. at + 176 + i * 40] = bytes[at + 176 + i * 40 .. at + 216 + i * 40];
    bytes[at + 176 + (count - 1) * 40 .. at + 176 + count * 40] = 0;
    --bytes[at + 144];
    return bytes;
}

ProbeCase[] probeLifecycleCases()
{
    ProbeCase[] cases;
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        foreach (prefunding; [0UL, 100, probeRent, probeRent + 1])
        {
            auto f = probeFixture(0, kind, prefunding);
            cases ~= ProbeCase("prepare", f, preparedExpected(f), 0, 106);
        }
        foreach (size; [1, 32, 1024])
        {
            auto f = probeFixture(1, kind);
            auto reply = new ubyte[size];
            foreach (i, ref b; reply)
                b = cast(ubyte) i;
            cases ~= ProbeCase("observed reply", f, terminalExpected(f, reply), 0, 107, reply);
        }
        auto expired = probeFixture(2, kind);
        cases ~= ProbeCase("unresolved after deadline", expired, terminalExpected(expired, null, 1001), 0, 1001);
        cases ~= failureCases(kind);
    }
    return cases;
}

private ProbeCase[] failureCases(ubyte kind)
{
    ProbeCase[] cases;
    foreach (ubyte operation; 0 .. 3)
    {
        auto f = probeFixture(operation, kind);
        const slot = operation == 0 ? 106 : operation == 1 ? 107 : 1001;
        cases ~= ProbeCase("clock failure", f, f.bytes.dup, 828, slot, null, Fault.clock);
        cases ~= ProbeCase("PDA failure", f, f.bytes.dup, 827, slot, null, Fault.find);
        auto stale = probeFixture(operation, kind);
        writeLE(stale.bytes, stale.instruction + 12, 1, 8);
        cases ~= ProbeCase("stale discovery revision", stale, stale.bytes.dup, 822, slot);
    }
    auto prepare = probeFixture(0, kind);
    cases ~= ProbeCase("rent failure", prepare, prepare.bytes.dup, 828, 106, null, Fault.rent);
    cases ~= ProbeCase("prepare code hash failure", prepare, prepare.bytes.dup, 805, 106, null, Fault
            .hash, 1);
    auto capped = probeFixture(0, kind);
    writeLE(capped.bytes, capped.instruction + 29, probeRent - 1, 8);
    cases ~= ProbeCase("payer cap", capped, capped.bytes.dup, 826, 106);
    auto poor = probeFixture(0, kind);
    writeLE(poor.bytes, poor.offsets[4] - 16, probeRent - 1, 8);
    cases ~= ProbeCase("payer balance", poor, poor.bytes.dup, 826, 106);
    foreach (stage; 1 .. 4)
        cases ~= ProbeCase("System failure", prepare, fundingPostimage(prepare, stage - 1),
                408, 106, null, Fault.system, stage);
    cases ~= ProbeCase("signer derivation failure", prepare, fundingPostimage(prepare, 1),
            407, 106, null, Fault.derive);
    auto wrongCredit = fundingPostimage(prepare, 1);
    wrongCredit[prepare.offsets[2] - 16]++;
    cases ~= ProbeCase("incorrect System credit", prepare, wrongCredit, 829, 106, null, Fault
            .wrongCredit);
    auto dirty = fundingPostimage(prepare, 2);
    dirty[prepare.offsets[2]] = 1;
    cases ~= ProbeCase("dirty allocation", prepare, dirty, 829, 106, null, Fault.dirtyAllocation);
    cases ~= runFailures(kind);
    return cases;
}

// These are raw VM postimages before bank rollback, never simulated committed state.
private ubyte[] fundingPostimage(ref const ProbeFixture f, size_t completed)
{
    auto bytes = f.bytes.dup;
    if (completed >= 1)
    {
        writeLE(bytes, f.offsets[2] - 16, probeRent, 8);
        writeLE(bytes, f.offsets[4] - 16, 2_000_000 - probeRent, 8);
    }
    if (completed >= 2)
        writeLE(bytes, f.offsets[2] - 8, 1536, 8);
    return bytes;
}

private ProbeCase[] runFailures(ubyte kind)
{
    ProbeCase[] cases;
    auto run = probeFixture(1, kind);
    auto reply = cast(ubyte[]) "{}".dup;
    foreach (slot; [0UL, 106, 1001, ulong.max])
        cases ~= ProbeCase("run outside execution interval", run, run.bytes.dup, 825, slot, reply);
    auto expire = probeFixture(2, kind);
    cases ~= ProbeCase("premature timeout", expire, expire.bytes.dup, 825, 1000);
    cases ~= ProbeCase("callee failure", run, run.bytes.dup, 408, 107, reply, Fault.target);
    cases ~= ProbeCase("return clear failure", run, run.bytes.dup, 725, 107, reply, Fault.clear);
    foreach (i, fault; [Fault.empty, Fault.oversized, Fault.producer])
        cases ~= ProbeCase("rejected transport", run, terminalExpected(run, null, 107, 722 + i),
                0, 107, reply, fault);
    foreach (stage; 1 .. 4)
        cases ~= ProbeCase("run hash failure", run, run.bytes.dup, stage == 3 ? 828 : 805,
                107, reply, Fault.hash, stage);
    foreach (fault; [Fault.changeCode, Fault.changeCore, Fault.changeDiscovery, Fault.changeAttempt])
    {
        auto expected = run.bytes.dup;
        size_t offset;
        switch (fault)
        {
        case Fault.changeCode:
            offset = run.offsets[kind == 3 ? 4 : 3] + (kind == 3 ? 100 : 64);
            break;
        case Fault.changeCore:
            offset = run.offsets[0] + 216;
            break;
        case Fault.changeDiscovery:
            offset = run.offsets[1] + 120;
            break;
        case Fault.changeAttempt:
            offset = run.offsets[2] + 416;
            break;
        default:
            assert(false);
        }
        expected[offset] ^= 1;
        cases ~= ProbeCase("post-CPI substitution", run, expected, fault == Fault.changeCode ? 822
                : 829,
                107, reply, fault);
    }
    auto paused = probeFixture(1, kind);
    paused.bytes[paused.offsets[0] + 208] = 0;
    cases ~= ProbeCase("paused run", paused, paused.bytes.dup, 823, 107, reply);
    auto pausedExpiry = probeFixture(2, kind);
    pausedExpiry.bytes[pausedExpiry.offsets[0] + 208] = 0;
    cases ~= ProbeCase("paused timeout remains available", pausedExpiry,
            terminalExpected(pausedExpiry, null, 1001), 0, 1001);
    auto replay = probeFixture(1, kind);
    replay.bytes = terminalExpected(replay, reply);
    cases ~= ProbeCase("terminal replay with old revisions", replay, replay.bytes.dup, 822, 108, reply);
    replay.bytes = replay.bytes.dup;
    writeLE(replay.bytes, replay.instruction + 12, 4, 8);
    writeLE(replay.bytes, replay.instruction + 20, 2, 8);
    cases ~= ProbeCase("terminal replay with current revisions", replay, replay.bytes.dup, 820, 108, reply);
    return cases;
}
