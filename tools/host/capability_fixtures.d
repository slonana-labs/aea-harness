/// Independent capability records, funding envelopes and claimed schema bytes.
module host.capability_fixtures;

import host.creation_fixtures : address;
import host.probe_lifecycle_fixtures;
import host.elf : little, readLE, writeLE;
import host.mcp_fixtures : fnv;
import std.conv : parse;
import std.digest.sha : sha256Of;
import std.array : replicate;
import std.string : replace;

struct CapabilitySample
{
    string json;
    ubyte[] schema;
    ushort requirements, argumentBytes, returnBytes;
}

ubyte[] canonicalClaim(const(ubyte)[] body)
{
    auto bytes = new ubyte[1024];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEACLM01";
    bytes[8] = 1;
    writeLE(bytes, 10, 16 + body.length, 2);
    bytes[16 .. 16 + body.length] = body;
    return bytes;
}

private CapabilitySample sample(string parameters, ubyte[] fields, ubyte arguments,
        ubyte accounts = 0, ubyte returns = 0, ushort requirements = 0,
        ushort argumentBytes = 0, ushort returnBytes = 0, ubyte flags = 13, ulong fee = 0,
        bool returned = true)
{
    const payee = (flags & 2) ? [cast(ubyte) 68].replicate(32) : new ubyte[32];
    auto body = [
        flags, cast(ubyte) 42, cast(ubyte)(arguments + accounts + returns), accounts,
        arguments, returns, cast(ubyte) 3, cast(ubyte)(returned ? 9 : 1)
    ]
        ~ little(fee) ~ little(fnv("job")) ~ payee ~ cast(ubyte[]) "job".dup ~ fields;
    foreach (i; 0 .. accounts)
        body ~= new ubyte[33];
    string json = `{"v":"2024-11-05",`;
    if (flags & 1)
        json ~= fee ? `"fee":"5",` : `"fee":"0",`;
    if (flags & 2)
        json ~= `"pay":"` ~ "44".replicate(32) ~ `",`;
    json ~= `"tools":[{"n":"job","d":"2a","p":{` ~ parameters ~ `}`;
    if (returned)
        json ~= returns ? `,"ret":"sum:u64"` : `,"ret":""`;
    json ~= `}]}`;
    return CapabilitySample(json, canonicalClaim(body), requirements, argumentBytes, returnBytes);
}

private ubyte[] field(string name, ubyte type, ubyte use = 0, ubyte flags = 0)
{
    return [type, use, flags, cast(ubyte) name.length] ~ cast(ubyte[]) name.dup;
}

CapabilitySample[] capabilitySamples()
{
    CapabilitySample[] result;
    result ~= sample(`"amount":"u64","enabled":"bool"`,
            field("amount", 5) ~ field("enabled", 1) ~ field("sum", 5, 2), 2, 0, 1, 0, 9, 8);
    result ~= sample(`"input_r":"pubkey"`, field("input_r", 7, 1), 0, 1);
    result ~= sample(`"target_w":"pubkey"`, field("target_w", 7, 1, 1), 0, 1, 0, 4);
    result ~= sample(`"owner_s":"pubkey"`, field("owner_s", 7, 1, 2), 0, 1, 0, 4);
    result ~= sample("", null, 0, 0, 0, 2, 0, 0, 15, 5);
    result ~= sample("", null, 0, 0, 0, 1, 0, 0, 12);
    result ~= sample("", null, 0, 0, 0, 32, 0, 0, 13, 0, false);
    return result;
}

ubyte[] capabilityAddress()
{
    enum hex = "d4d71b0d595b6875062d470fef123c579c03112ccdaab6a2939d57c019dc6031";
    auto bytes = new ubyte[32];
    foreach (i; 0 .. 32)
    {
        auto pair = hex[i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

ubyte[][] capabilitySeeds(bool bump)
{
    auto domain = new ubyte[16];
    domain[0 .. 10] = cast(const(ubyte)[]) "aea-h2-cap";
    auto seeds = [domain, address(0), little(1) ~ [cast(ubyte) 42]];
    if (bump)
        seeds ~= [cast(ubyte) 255];
    return seeds;
}

private ubyte[] account(const(ubyte)[] key, const(ubyte)[] owner, const(ubyte)[] data, ubyte flags, ulong balance)
{
    auto bytes = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, balance, 8);
    writeLE(bytes, 80, data.length, 8);
    bytes[88 .. 88 + data.length] = data;
    return bytes;
}

ProbeFixture capabilityFixture(string json, ulong prefunding = 0, const(ubyte)[] existing = null, ubyte kind = 3)
{
    const base = detailFixture(4, kind);
    const observed = terminalExpected(base, cast(const(ubyte)[]) json, 109);
    const core = base.bytes[base.offsets[0] .. base.offsets[0] + 352];
    const parent = base.bytes[base.offsets[1] .. base.offsets[1] + 1536];
    const detail = observed[base.offsets[2] .. base.offsets[2] + 1536];
    const program = [cast(ubyte) 42].replicate(32);
    auto payer = [cast(ubyte) 44].replicate(32);
    ubyte[][] records = [
        account(address(0), program, core, 0, 2_000_000),
        account(attemptAddress(), program, parent, 0, probeRent),
        account(capabilityAddress(), existing.length ? program : new ubyte[32], existing, 2, prefunding),
        account(detailAddress(), program, detail, 0, probeRent),
        account(payer, new ubyte[32], null, 3, 2_000_000)
    ];
    ProbeFixture f;
    f.count = 5;
    f.capability = true;
    f.prefunding = prefunding;
    f.bytes = little(5);
    foreach (i, record; records)
    {
        f.offsets[i] = f.bytes.length + 88;
        f.bytes ~= record;
    }
    ubyte[] wire = [0x3c, 1, 32, 0];
    wire ~= little(2) ~ little(2) ~ little(2) ~ little(200_000);
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ program;
    return f;
}

ubyte[] capabilityRecord(ref const ProbeFixture f, ref const CapabilitySample sample)
{
    auto bytes = new ubyte[1536];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = 8;
    bytes[12] = 64;
    writeLE(bytes, 16, 1472, 4);
    writeLE(bytes, 20, 1, 8);
    bytes[28 .. 60] = address(0);
    const parent = f.bytes[f.offsets[1] .. f.offsets[1] + 1536];
    const detail = f.bytes[f.offsets[3] .. f.offsets[3] + 1536];
    bytes[64 .. 96] = detail[64 .. 96];
    bytes[96 .. 128] = detail[192 .. 224];
    bytes[128 .. 160] = detail[224 .. 256];
    bytes[160 .. 192] = parent[288 .. 320];
    bytes[192 .. 224] = detail[288 .. 320];
    bytes[224 .. 256] = attemptAddress();
    bytes[256 .. 288] = detailAddress();
    bytes[288 .. 320] = f.bytes[f.offsets[4] - 80 .. f.offsets[4] - 48];
    bytes[352 .. 384] = parent[256 .. 288];
    foreach (i, value; [1UL, 1, 2, 110, 1000, f.prefunding < probeRent ? probeRent - f.prefunding : 0])
        writeLE(bytes, 384 + i * 8, value, 8);
    bytes[432] = sample.requirements ? 2 : 1;
    writeLE(bytes, 434, sample.requirements, 2);
    writeLE(bytes, 436, sample.argumentBytes, 2);
    writeLE(bytes, 438, sample.returnBytes, 2);
    auto schemaDomain = new ubyte[16];
    schemaDomain[0 .. 14] = cast(const(ubyte)[]) "AEA-H2-SCHEMA1";
    const schemaHash = sha256Of(schemaDomain ~ sample.schema);
    bytes[464 .. 496] = schemaHash[];
    auto prefix = new ubyte[112];
    prefix[0 .. 11] = cast(const(ubyte)[]) "AEA-H2-CAP1";
    prefix[16 .. 48] = address(0);
    prefix[48 .. 80] = bytes[64 .. 96];
    prefix[80 .. 112] = bytes[96 .. 128];
    const identity = sha256Of(prefix ~ schemaHash[] ~ cast(const(ubyte)[]) "job");
    bytes[320 .. 352] = identity[];
    bytes[512 .. $] = sample.schema;
    return bytes;
}

ubyte[] capabilityExpected(ref const ProbeFixture f, ref const CapabilitySample sample)
{
    auto bytes = f.bytes.dup;
    const at = f.offsets[2];
    bytes[at - 48 .. at - 16] = f.bytes[$ - 32 .. $];
    writeLE(bytes, at - 8, 1536, 8);
    const debit = f.prefunding < probeRent ? probeRent - f.prefunding : 0;
    writeLE(bytes, at - 16, f.prefunding + debit, 8);
    writeLE(bytes, f.offsets[4] - 16, 2_000_000 - debit, 8);
    bytes[at .. at + 1536] = capabilityRecord(f, sample);
    return bytes;
}

ProbeCase[] capabilityCases()
{
    ProbeCase[] cases;
    foreach (sample; capabilitySamples())
        foreach (prefunding; [0UL, 100, probeRent, probeRent + 1])
        {
            auto f = capabilityFixture(sample.json, prefunding);
            cases ~= ProbeCase("capability inventory", f, capabilityExpected(f, sample), 0, 110);
        }
    return cases ~ capabilityFailures();
}

private ubyte[] fundedOnly(ref const ProbeFixture f, size_t completed)
{
    auto bytes = f.bytes.dup;
    if (completed >= 1)
    {
        writeLE(bytes, f.offsets[2] - 16, probeRent, 8);
        writeLE(bytes, f.offsets[4] - 16, 2_000_000 - probeRent, 8);
    }
    if (completed >= 2)
        writeLE(bytes, f.offsets[2] - 8, 1536, 8);
    if (completed >= 3)
        bytes[f.offsets[2] - 48 .. f.offsets[2] - 16] = bytes[$ - 32 .. $];
    return bytes;
}

private ProbeCase[] capabilityFailures()
{
    ProbeCase[] cases;
    const sample = capabilitySamples()[0];
    foreach (json; [
        sample.json.replace(`"n":"job"`, `"n":"other"`),
        sample.json.replace(`"d":"2a"`, `"d":"2b"`),
        `{"tools":[{"n":"job","d":"2a","p":{}},{"n":"other","d":"11","p":{}}]}`
    ])
    {
        auto f = capabilityFixture(json);
        cases ~= ProbeCase("mismatched detail identity", f, f.bytes.dup, 842, 110);
    }
    foreach (role; [1, 3])
    {
        auto f = capabilityFixture(sample.json);
        f.bytes[f.offsets[role] + 512] ^= 1;
        cases ~= ProbeCase("forged evidence reply", f, f.bytes.dup, 845, 110);
    }
    foreach (role; [1, 2, 3])
    {
        auto f = capabilityFixture(sample.json);
        f.bytes[f.offsets[role] - 80] ^= 1;
        cases ~= ProbeCase("inventory PDA substitution", f, f.bytes.dup, 846, 110);
    }
    auto f = capabilityFixture(sample.json);
    foreach (stage; 1 .. 4)
        cases ~= ProbeCase("inventory System failure", f, fundedOnly(f, stage - 1),
                408, 110, null, Fault.system, stage);
    foreach (stage; 1 .. 11)
        cases ~= ProbeCase("inventory hash failure", f, stage <= 7 ? f.bytes.dup : fundedOnly(f, 3),
                stage <= 7 ? 845 : 847, 110, null, Fault.hash, stage);
    cases ~= ProbeCase("inventory find failure", f, f.bytes.dup, 846, 110, null, Fault.find);
    cases ~= ProbeCase("inventory signer failure", f, fundedOnly(f, 1), 407, 110, null, Fault.derive);
    cases ~= ProbeCase("inventory clock failure", f, f.bytes.dup, 843, 110, null, Fault.clock);
    cases ~= ProbeCase("inventory rent failure", f, f.bytes.dup, 844, 110, null, Fault.rent);
    auto paused = capabilityFixture(sample.json);
    paused.bytes[paused.offsets[0] + 208] = 0;
    cases ~= ProbeCase("inventory paused", paused, paused.bytes.dup, 843, 110);
    auto stale = capabilityFixture(sample.json);
    writeLE(stale.bytes, stale.offsets[0] + 192, 2, 8);
    cases ~= ProbeCase("inventory changed policy", stale, stale.bytes.dup, 843, 110);
    auto capped = capabilityFixture(sample.json);
    writeLE(capped.bytes, capped.instruction + 28, probeRent - 1, 8);
    cases ~= ProbeCase("inventory payer cap", capped, capped.bytes.dup, 844, 110);
    auto replay = capabilityFixture(sample.json, probeRent, capabilityRecord(f, sample));
    cases ~= ProbeCase("inventory immutable replay", replay, replay.bytes.dup, 841, 110);
    auto changed = fundedOnly(f, 3);
    changed[f.offsets[0] + 216] ^= 1;
    cases ~= ProbeCase("inventory source changed by System", f, changed, 847, 110, null, Fault
            .changeCore);
    return cases;
}
