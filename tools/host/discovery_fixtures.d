/// Independent public discovery envelopes and complete expected postimages.
module host.discovery_fixtures;

import host.creation_fixtures : creationFixture, createdExpected, address;
import host.elf : little, readLE, writeLE;

struct DiscoveryFixture
{
    ubyte[] bytes;
    size_t[4] offsets;
    size_t instruction;
}

struct DiscoveryCase
{
    string name;
    DiscoveryFixture input;
    ubyte[] expected;
    ulong status;
    ulong slot = 105;
    bool clockFailure, addressFailure;
}

private ubyte[] record(const(ubyte)[] key, const(ubyte)[] owner, const(ubyte)[] data, ubyte flags)
{
    auto bytes = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, 2_000_000, 8);
    writeLE(bytes, 80, data.length, 8);
    bytes[88 .. 88 + data.length] = data;
    return bytes;
}

/// The source index belongs to the canonical registry; IDs may repeat or be zero.
DiscoveryFixture discoveryFixture(uint count = 9, bool administrator = false, bool configure = false)
{
    auto creation = creationFixture();
    auto created = createdExpected(creation);
    auto core = created[creation.offsets[0] .. creation.offsets[0] + 352].dup;
    // Exact poststate of a successful owner resume, verified by creation checks.
    writeLE(core, 20, 2, 8);
    core[208] = configure ? 0 : 1;
    auto state = created[creation.offsets[4] .. creation.offsets[4] + 512];
    auto page = new ubyte[4 + count * 32];
    page[0] = 1;
    writeLE(page, 2, count, 2);
    foreach (size_t i; 0 .. count)
        writeLE(page, 4 + i * 32, i + 1, 8);
    enum ubyte[32] registry = [
        137, 24, 182, 62, 92, 125, 243, 61, 115, 3, 80, 61, 133, 237, 129, 197,
        204, 216, 91, 35, 98, 59, 71, 118, 208, 225, 150, 166, 42, 150, 60, 190
    ];
    auto program = created[$ - 32 .. $];
    auto admin = new ubyte[32];
    admin[] = 2;
    ubyte[][] accounts = [
        record(address(0), program, core, 0), record(address(4), program, state, 2),
        record(state[64 .. 96], registry[], page, 0)
    ];
    if (administrator)
        accounts ~= record(admin, program, [cast(ubyte) 17], 1);
    DiscoveryFixture fixture;
    fixture.bytes = little(accounts.length);
    foreach (i, account; accounts)
    {
        fixture.offsets[i] = fixture.bytes.length + 88;
        fixture.bytes ~= account;
    }
    ubyte[] instruction = [3, 1, configure ? cast(ubyte) 25 : cast(ubyte) 17, 0];
    instruction ~= little(2) ~ little(1) ~ [configure ? cast(ubyte) 1 : cast(ubyte) 0];
    if (configure)
        instruction ~= little(30);
    fixture.instruction = fixture.bytes.length + 8;
    fixture.bytes ~= little(instruction.length) ~ instruction ~ program;
    return fixture;
}

ubyte[] scannedExpected(ref const DiscoveryFixture fixture, ulong slot = 105)
{
    auto bytes = fixture.bytes.dup;
    const at = fixture.offsets[1];
    auto state = bytes[at .. at + 512];
    const pageAt = fixture.offsets[2];
    const count = readLE(bytes, pageAt + 2, 2);
    ulong offset = readLE(state, 136, 4);
    if (state[145])
    {
        offset = 0;
        writeLE(state, 112, readLE(state, 112, 8) + 1, 8);
    }
    const examined = count - offset < 8 ? count - offset : 8;
    size_t queued;
    ulong skipped;
    ubyte[][] accepted;
    foreach (size_t i; 0 .. cast(size_t) examined)
    {
        const position = cast(size_t) offset + i;
        auto key = bytes[pageAt + 4 + position * 32 .. pageAt + 36 + position * 32];
        bool duplicate;
        foreach (prior; accepted)
            if (key == prior)
                duplicate = true;
        if (key == new ubyte[32] || duplicate)
        {
            ++skipped;
            continue;
        }
        accepted ~= key.dup;
        state[176 + queued * 40 .. 208 + queued * 40] = key;
        writeLE(state, 208 + queued * 40, position, 4);
        ++queued;
    }
    writeLE(state, 20, readLE(state, 20, 8) + 1, 8);
    writeLE(state, 104, slot + readLE(state, 96, 8), 8);
    writeLE(state, 120, readLE(state, 120, 8) + examined, 8);
    writeLE(state, 128, readLE(state, 128, 8) + skipped, 8);
    writeLE(state, 136, offset + examined, 4);
    writeLE(state, 140, count, 4);
    state[144] = cast(ubyte) queued;
    state[145] = offset + examined == count;
    writeLE(state, 152, slot, 8);
    return bytes;
}

DiscoveryCase[] discoveryCases()
{
    DiscoveryCase[] cases;
    void reject(string name, DiscoveryFixture fixture, ulong status, ulong slot = 105)
    {
        cases ~= DiscoveryCase(name, fixture, fixture.bytes.dup, status, slot);
    }

    foreach (count; [0U, 1U, 7U, 8U, 9U, 255U, 32_767U])
    {
        auto fixture = discoveryFixture(count);
        cases ~= DiscoveryCase("bounded durable scan", fixture, scannedExpected(fixture), 0);
    }
    auto holes = discoveryFixture(9);
    const page = holes.offsets[2];
    holes.bytes[page + 4 .. page + 36] = 0;
    holes.bytes[page + 68 .. page + 100] = holes.bytes[page + 36 .. page + 68];
    cases ~= DiscoveryCase("holes and duplicate advance", holes, scannedExpected(holes), 0);

    // Reload the committed bytes into a fresh envelope and match both revisions.
    auto queued = discoveryFixture();
    queued.bytes = scannedExpected(queued);
    reject("stale scan replay", queued, 702);
    queued.bytes = queued.bytes.dup;
    writeLE(queued.bytes, queued.instruction + 12, 2, 8);
    reject("pending candidates block overwrite", queued, 704, 125);

    auto progress = discoveryFixture(9);
    progress.bytes[progress.offsets[2] + 4 .. progress.offsets[2] + 260] = 0;
    progress.bytes = scannedExpected(progress);
    writeLE(progress.bytes, progress.instruction + 12, 2, 8);
    cases ~= DiscoveryCase("persisted cursor continues after holes", progress, scannedExpected(progress, 125), 0, 125);
    reject("scan cadence enforced", progress, 705, 124);
    auto shrunk = progress;
    shrunk.bytes = progress.bytes.dup;
    writeLE(shrunk.bytes, shrunk.offsets[2] + 2, 8, 2);
    reject("mid-pass shrinking index rejected", shrunk, 684, 125);

    auto empty = discoveryFixture(0);
    empty.bytes = scannedExpected(empty);
    writeLE(empty.bytes, empty.instruction + 12, 2, 8);
    cases ~= DiscoveryCase("completed empty pass rescans", empty, scannedExpected(empty, 125), 0, 125);
    foreach (mode; 0 .. 256)
    {
        auto fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[0] + 208] = cast(ubyte) mode;
        switch (mode)
        {
        case 1:
        case 2:
            cases ~= DiscoveryCase("permitted scan mode", fixture, scannedExpected(fixture), 0);
            break;
        case 0:
        case 3:
        case 4:
        case 5:
            reject("mode stops scanning", fixture, 703);
            break;
        default:
            reject("unknown mode", fixture, 700);
            break;
        }
    }
    reject("last admission exceeded", discoveryFixture(), 706, 1001);
    reject("clock before creation", discoveryFixture(), 705, 104);
    cases ~= DiscoveryCase("clock syscall failure", discoveryFixture(), discoveryFixture().bytes,
            709, 105, true);
    cases ~= DiscoveryCase("PDA syscall failure", discoveryFixture(), discoveryFixture().bytes,
            701, 105, false, true);
    foreach (role; 0 .. 3)
    {
        auto fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[role] - 48] ^= 1;
        reject("owner substitution", fixture, role == 2 ? 681 : 701);
        fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[role] - 80] ^= 1;
        reject("account identity substitution", fixture, 701);
        fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[role] - 85] = 1;
        reject("executable account role", fixture, 701);
    }
    auto fixture = discoveryFixture();
    fixture.bytes[fixture.offsets[1] - 86] = 0;
    reject("readonly discovery", fixture, 701);
    fixture = discoveryFixture();
    fixture.bytes[fixture.offsets[1] + 28] ^= 1;
    reject("discovery agent substitution", fixture, 701);
    foreach (offset; [4UL, 12UL])
    {
        fixture = discoveryFixture();
        writeLE(fixture.bytes, fixture.instruction + offset, 0, 8);
        reject("expected revision mismatch", fixture, 702);
    }
    foreach (offset; [20UL, 112UL, 120UL])
    {
        fixture = discoveryFixture();
        writeLE(fixture.bytes, fixture.offsets[1] + offset, ulong.max, 8);
        if (offset == 112)
        {
            fixture.bytes[fixture.offsets[1] + 145] = 1;
            writeLE(fixture.bytes, fixture.offsets[2] + 2, 0, 2);
        }
        if (offset == 20)
            writeLE(fixture.bytes, fixture.instruction + 12, ulong.max, 8);
        reject("discovery counter exhaustion", fixture, 707);
    }
    cases ~= configurationCases();
    cases ~= malformedCases();
    return cases;
}

private DiscoveryCase[] configurationCases()
{
    DiscoveryCase[] cases;
    auto fixture = discoveryFixture(1, true, true);
    fixture.bytes[fixture.offsets[2] - 80] ^= 1;
    auto expected = fixture.bytes.dup;
    const at = fixture.offsets[1];
    writeLE(expected, at + 20, 2, 8);
    writeLE(expected, at + 112, 2, 8);
    writeLE(expected, at + 96, 30, 8);
    expected[at + 64 .. at + 96] = fixture.bytes[fixture.offsets[2] - 80 .. fixture.offsets[2] - 48];
    cases ~= DiscoveryCase("owner configures source and interval", fixture, expected, 0);
    auto mcp = fixture;
    mcp.bytes = fixture.bytes.dup;
    mcp.bytes[mcp.instruction] = 0x31;
    auto mcpExpected = expected.dup;
    mcpExpected[mcp.instruction] = 0x31;
    cases ~= DiscoveryCase("MCP cadence configuration", mcp, mcpExpected, 0);
    auto scanAlias = discoveryFixture(9, true);
    scanAlias.bytes[scanAlias.instruction] = 0x31;
    cases ~= DiscoveryCase("configuration selector rejects scan", scanAlias, scanAlias.bytes.dup, 700);
    auto unsigned = fixture;
    unsigned.bytes = fixture.bytes.dup;
    unsigned.bytes[unsigned.offsets[3] - 87] = 0;
    cases ~= DiscoveryCase("unsigned configuration", unsigned, unsigned.bytes.dup, 708);
    auto wrongAdmin = fixture;
    wrongAdmin.bytes = fixture.bytes.dup;
    wrongAdmin.bytes[wrongAdmin.offsets[3] - 80] ^= 1;
    cases ~= DiscoveryCase("wrong configuration admin", wrongAdmin, wrongAdmin.bytes.dup, 708);
    auto running = fixture;
    running.bytes = fixture.bytes.dup;
    running.bytes[running.offsets[0] + 208] = 1;
    cases ~= DiscoveryCase("configuration requires pause", running, running.bytes.dup, 703);
    auto pending = discoveryFixture(1, true, true);
    auto scan = discoveryFixture(1);
    const scanned = scannedExpected(scan);
    pending.bytes[pending.offsets[1] .. pending.offsets[1] + 512]
        = scanned[scan.offsets[1] .. scan.offsets[1] + 512];
    writeLE(pending.bytes, pending.instruction + 12, 2, 8);
    cases ~= DiscoveryCase("configuration preserves pending queue", pending, pending.bytes.dup, 704, 125);
    foreach (interval; [0UL, ulong.max])
    {
        auto invalid = discoveryFixture(1, true, true);
        writeLE(invalid.bytes, invalid.instruction + 21, interval, 8);
        cases ~= DiscoveryCase("invalid configured interval", invalid, invalid.bytes.dup, interval == 0 ? 706 : 700);
    }
    return cases;
}

private DiscoveryCase[] malformedCases()
{
    DiscoveryCase[] cases;
    foreach (offset; 0 .. 512)
    {
        // Header and unused candidate bytes are canonical; numeric fields and
        // identities have separate shape/binding cases instead of a false claim
        // that every bit flip makes an account structurally invalid.
        const fixedHeader = offset < 20 || (offset >= 60 && offset < 64);
        const padding = (offset >= 146 && offset < 152) || (offset >= 168 && offset < 176);
        if (offset < 176)
            if (!fixedHeader && !padding)
                continue;
        auto fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[1] + offset] ^= 128;
        cases ~= DiscoveryCase("noncanonical discovery bytes", fixture, fixture.bytes.dup, 700);
    }
    foreach (tag; 2 .. 256)
    {
        auto fixture = discoveryFixture();
        fixture.bytes[fixture.instruction + 20] = cast(ubyte) tag;
        cases ~= DiscoveryCase("unknown discovery operation", fixture, fixture.bytes.dup, 700);
        fixture = discoveryFixture();
        fixture.bytes[fixture.offsets[1] + 145] = cast(ubyte) tag;
        cases ~= DiscoveryCase("noncanonical completion flag", fixture, fixture.bytes.dup, 700);
    }
    foreach (offset; [20UL, 96UL, 112UL])
    {
        auto fixture = discoveryFixture();
        writeLE(fixture.bytes, fixture.offsets[1] + offset, 0, 8);
        cases ~= DiscoveryCase("zero counter or interval", fixture, fixture.bytes.dup, 700);
    }
    auto future = discoveryFixture();
    writeLE(future.bytes, future.offsets[0] + 264, ulong.max, 8);
    writeLE(future.bytes, future.offsets[0] + 272, ulong.max, 8);
    cases ~= DiscoveryCase("next scan time overflow", future, future.bytes.dup, 707, ulong.max);
    auto active = discoveryFixture();
    active.bytes[active.offsets[0] + 210] = 1;
    writeLE(active.bytes, active.offsets[0] + 200, 2, 8);
    writeLE(active.bytes, active.offsets[0] + 288, 1, 8);
    cases ~= DiscoveryCase("active action takes precedence", active, active.bytes.dup, 704);
    return cases;
}
