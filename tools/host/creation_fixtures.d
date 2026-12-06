/// Independent creation ABI/account oracle; imports no on-chain modules.
module host.creation_fixtures;

import host.elf : little, readLE, writeLE;
import std.conv : parse;
import std.digest.sha : sha256Of;

enum string[5] addressHex = [
    "f2413695b2a648c4da73efa51bebd7eed35dcb28d879059f1b78f1fceba9aeac",
    "6124a5df9a0e8c0a661f25407c5d4658ba4a670da0914ad6159900d7b8f0a987",
    "12e3f6d5cd1442b5a2b39702f5765575e61d988ee045c087a17cb98968b572fd",
    "d874b581cdfcc372667f8a44e407e0450635a31d2b7c19837673243d9dd90656",
    "5fb2fc89284a2aba76ea3ca41fac9fbae4e7ce4d4056157ab310a6350e7a8577"
];
enum ubyte[5] bumps = [254, 253, 254, 254, 253];
enum string[5] domains = [
    "aea-h2-agent", "aea-h2-action", "aea-h2-log", "aea-h2-vault", "aea-h2-discovery"
];
enum size_t[5] sizes = [352, 1440, 9136, 0, 512];
enum ulong[5] targets = [33_600, 109_760, 648_480, 100_000, 44_800];

ubyte[] address(size_t role)
{
    auto bytes = new ubyte[32];
    foreach (size_t i; 0 .. 32)
    {
        auto pair = addressHex[role][i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

ubyte[][] seeds(size_t role, bool withBump)
{
    auto origin = new ubyte[32];
    origin[] = 2;
    ubyte[][] result = [(cast(const(ubyte)[]) domains[role]).dup, role == 0 ? origin : address(0)];
    if (role == 0)
        result ~= little(7);
    if (role == 2)
        result ~= little(0);
    if (withBump)
        result ~= [bumps[role]];
    return result;
}

struct CreationFixture
{
    ubyte[] bytes;
    size_t[7] offsets;
    size_t count;
    size_t instruction;
}

struct SystemStep
{
    ubyte opcode;
    size_t role;
    ulong amount;
}

enum Fault
{
    none,
    clock,
    rent,
    threshold,
    find,
    hash,
    derive,
    invoke,
    wrongCredit,
    wrongOwner,
    dirtyData,
}

struct CreationCase
{
    string name;
    CreationFixture input;
    ubyte[] expected;
    ulong status;
    Fault fault;
    size_t failAt;
    size_t expectedCalls;
}

private ubyte[] record(const(ubyte)[] key, ubyte owner, ubyte flags, size_t size, ulong balance)
{
    auto bytes = new ubyte[96 + size + 10_240 + (8 - size % 8) % 8];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, balance, 8);
    writeLE(bytes, 80, size, 8);
    return bytes;
}

CreationFixture creationFixture(bool multisig = false, ulong[5] prefunding = [0, 0, 0, 0, 0])
{
    CreationFixture f;
    f.count = multisig ? 7 : 6;
    f.bytes = little(f.count);
    foreach (size_t i; 0 .. f.count)
    {
        auto key = new ubyte[32];
        key[] = i == 5 ? 2 : 7;
        if (i < 5)
            key = address(i);
        const bool controller = multisig && i == 5;
        const size_t length = controller ? 17 : 0;
        const ulong balance = i < 5 ? prefunding[i] : 2_000_000;
        const ubyte flags = i < 5 ? 2 : controller ? 1 : 3;
        f.offsets[i] = f.bytes.length + 88;
        f.bytes ~= record(key, controller ? 99 : 0, flags, length, balance);
    }
    ubyte[] instruction = [0, 2, 112, 0];
    foreach (value; [7UL, 100_000, 1_000_000, 20_000, 10_000, 40_000, 20, 1000, 1100])
        instruction ~= little(value);
    import host.registry_fixtures : registryFixtureKey;

    instruction ~= registryFixtureKey("CztdTavXgvQGpFD3yqmKEVE3GDHXkcgqtGv82oRbxJGk") ~ little(20);
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(instruction.length) ~ instruction ~ new ubyte[32];
    f.bytes[$ - 32 .. $] = 42;
    return f;
}

SystemStep[] systemSteps(ref const CreationFixture fixture)
{
    SystemStep[] result;
    foreach (size_t role; 0 .. 5)
    {
        const balance = readLE(fixture.bytes, fixture.offsets[role] - 16, 8);
        if (balance < targets[role])
            result ~= SystemStep(2, role, targets[role] - balance);
        if (role != 3)
        {
            result ~= SystemStep(8, role, sizes[role]);
            result ~= SystemStep(1, role, 0);
        }
    }
    return result;
}

/// This models only System byte effects. It deliberately does not pretend to be
/// the bank's authorization or rollback implementation.
void applyStep(ubyte[] bytes, ref const CreationFixture fixture, SystemStep step)
{
    const size_t target = fixture.offsets[step.role];
    switch (step.opcode)
    {
    case 2:
        const size_t payer = fixture.offsets[fixture.count - 1];
        writeLE(bytes, payer - 16, readLE(bytes, payer - 16, 8) - step.amount, 8);
        writeLE(bytes, target - 16, readLE(bytes, target - 16, 8) + step.amount, 8);
        break;
    case 8:
        writeLE(bytes, target - 8, step.amount, 8);
        bytes[target .. target + cast(size_t) step.amount] = 0;
        break;
    case 1:
        bytes[target - 48 .. target - 16] = 42;
        break;
    default:
        assert(false, "unsupported System fixture step");
    }
}

private ubyte[] header(size_t length, ubyte kind)
{
    auto bytes = new ubyte[length];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = kind;
    bytes[12] = 64;
    writeLE(bytes, 16, length - 64, 4);
    writeLE(bytes, 20, 1, 8);
    bytes[28 .. 60] = address(0);
    return bytes;
}

ubyte[] createdExpected(ref const CreationFixture f)
{
    auto bytes = f.bytes.dup;
    foreach (step; systemSteps(f))
        applyStep(bytes, f, step);
    auto core = header(352, 1);
    core[64 .. 96] = 2;
    core[96 .. 128] = address(3);
    core[128 .. 160] = address(1);
    core[160 .. 192] = address(2);
    core[209] = 1;
    core[211] = 6;
    foreach (pair; [
            [192UL, 1UL], [200UL, 1UL], [216UL, 20_000UL], [224UL, 10_000UL],
            [232UL, 40_000UL], [248UL, 105UL], [256UL, 20UL], [264UL, 1000UL], [272UL, 1100UL]
        ])
        writeLE(core, cast(size_t) pair[0], pair[1], 8);
    auto prefix = new ubyte[48];
    prefix[0 .. 14] = cast(const(ubyte)[]) "AEA-H2-HOTPOL1";
    prefix[16 .. 48] = address(0);
    const hash = sha256Of(prefix ~ f.bytes[f.instruction + 28 .. f.instruction + 76]);
    core[304 .. 336] = hash[];
    bytes[f.offsets[0] .. f.offsets[0] + 352] = core;
    auto action = header(1440, 4);
    action[64 .. 352] = header(288, 2);
    bytes[f.offsets[1] .. f.offsets[1] + 1440] = action;
    bytes[f.offsets[2] .. f.offsets[2] + 9136] = header(9136, 5);
    auto discovery = header(512, 6);
    discovery[64 .. 96] = f.bytes[f.instruction + 76 .. f.instruction + 108];
    writeLE(discovery, 96, 20, 8);
    writeLE(discovery, 104, 105, 8);
    writeLE(discovery, 112, 1, 8);
    writeLE(discovery, 160, 105, 8);
    bytes[f.offsets[4] .. f.offsets[4] + 512] = discovery;
    return bytes;
}

/// A subsequent invocation is serialized afresh with the newly allocated data
/// lengths. CPI-local offsets must never be reused as the next loader envelope.
private CreationFixture reload(ref const CreationFixture original, const(ubyte)[] postimage,
        const(ubyte)[] instruction, size_t count)
{
    CreationFixture result;
    result.count = count;
    result.bytes = little(count);
    foreach (size_t i; 0 .. count)
    {
        const size_t old = original.offsets[i];
        const size_t length = cast(size_t) readLE(postimage, old - 8, 8);
        const ubyte flags = cast(ubyte)(postimage[old - 87] | postimage[old - 86] << 1);
        auto account = record(postimage[old - 80 .. old - 48], 0, flags, length,
                readLE(postimage, old - 16, 8));
        account[40 .. 72] = postimage[old - 48 .. old - 16];
        account[88 .. 88 + length] = postimage[old .. old + length];
        result.offsets[i] = result.bytes.length + 88;
        result.bytes ~= account;
    }
    result.instruction = result.bytes.length + 8;
    result.bytes ~= little(instruction.length) ~ instruction ~ original.bytes[$ - 32 .. $];
    return result;
}

CreationCase[] creationCases()
{
    CreationCase[] cases;
    void reject(string name, CreationFixture input, ulong status, Fault fault = Fault.none)
    {
        cases ~= CreationCase(name, input, input.bytes.dup, status, fault);
    }

    foreach (multisig; [false, true])
        foreach (funding; [
                [0UL, 0UL, 0UL, 0UL, 0UL], [100UL, 50_000UL, 500_000UL, 200_000UL, 100UL], targets
            ])
        {
            auto fixture = creationFixture(multisig, funding);
            cases ~= CreationCase("funded canonical PDAs", fixture, createdExpected(fixture), 0,
                    Fault.none, 0, systemSteps(fixture).length);

            const postimage = createdExpected(fixture);
            auto repeated = reload(fixture, postimage,
                    fixture.bytes[fixture.instruction .. fixture.instruction + 116], fixture.count);
            reject("reject repeated creation after reload", repeated, 641);

            ubyte[] resume = [0x0b, 1, 17, 0];
            resume ~= little(1) ~ little(1) ~ [cast(ubyte) 0];
            // Maintenance has four account roles followed by the admin. Discovery
            // is independently addressed and is omitted from this envelope.
            auto maintenance = fixture;
            maintenance.offsets[4] = fixture.offsets[5];
            auto resumed = reload(maintenance, postimage, resume, 5);
            auto expected = resumed.bytes.dup;
            writeLE(expected, resumed.offsets[0] + 20, 2, 8);
            expected[resumed.offsets[0] + 208] = 1;
            cases ~= CreationCase("resume newly created agent after reload", resumed, expected, 0);
        }
    foreach (role; 0 .. 6)
    {
        auto bad = creationFixture();
        bad.bytes[bad.offsets[role] - 86] = 0;
        reject("readonly creation role", bad, 641);
        bad = creationFixture();
        bad.bytes[bad.offsets[role] - 48] = 99;
        reject("non-System creation role", bad, 641);
    }
    auto bad = creationFixture();
    bad.bytes[bad.instruction + 1] = 1;
    reject("unknown creation version", bad, 640);
    bad = creationFixture();
    bad.bytes[bad.instruction + 2] = 71;
    reject("incorrect declared payload", bad, 640);
    bad = creationFixture();
    bad.bytes[bad.offsets[0] - 85] = 1;
    reject("executable creation role", bad, 641);
    bad = creationFixture();
    bad.bytes[bad.offsets[1] - 80 .. bad.offsets[1] - 48]
        = bad.bytes[bad.offsets[0] - 80 .. bad.offsets[0] - 48];
    reject("duplicate account key", bad, 202);
    foreach (offset; [44, 52, 68])
    {
        bad = creationFixture();
        writeLE(bad.bytes, bad.instruction + offset, 0, 8);
        reject("invalid hot policy", bad, 640);
    }
    bad = creationFixture();
    bad.bytes[bad.instruction + 76 .. bad.instruction + 108] = 0;
    reject("zero discovery source", bad, 640);
    foreach (interval; [0UL, ulong.max])
    {
        bad = creationFixture();
        writeLE(bad.bytes, bad.instruction + 108, interval, 8);
        reject("invalid initial discovery interval", bad, 640);
    }
    bad = creationFixture();
    writeLE(bad.bytes, bad.instruction + 60, 104, 8);
    reject("creation after last admission", bad, 645);
    bad = creationFixture();
    writeLE(bad.bytes, bad.instruction + 12, ulong.max, 8);
    reject("funding sum overflow", bad, 645);
    bad = creationFixture();
    bad.bytes[bad.offsets[5] - 87] = 0;
    reject("unsigned origin/payer", bad, 642);
    bad = creationFixture(true);
    bad.bytes[bad.offsets[5] - 87] = 0;
    reject("unsigned controller", bad, 642);
    bad = creationFixture(true);
    bad.bytes[bad.offsets[6] - 87] = 0;
    reject("unsigned separate payer", bad, 642);
    foreach (role; 0 .. 5)
    {
        bad = creationFixture();
        bad.bytes[bad.offsets[role] - 80] ^= 1;
        reject("wrong PDA", bad, 644);
    }
    bad = creationFixture();
    writeLE(bad.bytes, bad.instruction + 20, 936_639, 8);
    reject("maximum funding debit", bad, 645);
    bad = creationFixture();
    writeLE(bad.bytes, bad.offsets[5] - 16, 936_639, 8);
    reject("insufficient payer", bad, 645);
    bad = creationFixture();
    writeLE(bad.bytes, bad.offsets[5] - 16, 936_641, 8);
    reject("payer would become rent-paying", bad, 643);
    bad = creationFixture();
    writeLE(bad.bytes, bad.instruction + 28, 8959, 8);
    reject("treasury reserve below rent", bad, 645);
    reject("Clock failure", creationFixture(), 647, Fault.clock);
    reject("Rent failure", creationFixture(), 647, Fault.rent);
    reject("unsupported rent threshold", creationFixture(), 643, Fault.threshold);
    reject("canonical PDA syscall failure", creationFixture(), 644, Fault.find);
    reject("policy hash failure", creationFixture(), 647, Fault.hash);
    auto deriveInput = creationFixture();
    auto deriveExpected = deriveInput.bytes.dup;
    applyStep(deriveExpected, deriveInput, systemSteps(deriveInput)[0]);
    cases ~= CreationCase("PDA signing derivation failure", deriveInput, deriveExpected,
            407, Fault.derive, 1, 1);
    foreach (size_t failAt; 1 .. 14)
    {
        auto fixture = creationFixture();
        auto expected = fixture.bytes.dup;
        auto steps = systemSteps(fixture);
        foreach (step; steps[0 .. failAt - 1])
            applyStep(expected, fixture, step);
        cases ~= CreationCase("propagate CPI failure", fixture, expected, 408,
                Fault.invoke, failAt, failAt);
    }
    foreach (size_t at; [1, 3, 6])
    {
        auto fixture = creationFixture();
        auto expected = fixture.bytes.dup;
        auto steps = systemSteps(fixture);
        foreach (step; steps[0 .. at])
            applyStep(expected, fixture, step);
        const size_t offset = fixture.offsets[steps[at - 1].role];
        if (at == 1)
            expected[offset - 16]++;
        else
            expected[offset - 48] ^= 1;
        cases ~= CreationCase("reject unexpected System postimage", fixture, expected, 646,
                at == 1 ? Fault.wrongCredit : Fault.wrongOwner, at, at);
    }
    auto dirty = creationFixture();
    auto dirtyExpected = dirty.bytes.dup;
    foreach (step; systemSteps(dirty))
        applyStep(dirtyExpected, dirty, step);
    dirtyExpected[dirty.offsets[2]] = 1;
    cases ~= CreationCase("reject nonzero newly allocated data", dirty, dirtyExpected, 646,
            Fault.dirtyData, 9, 13);
    auto controller = creationFixture(true);
    controller.bytes[controller.instruction] = 0x30;
    cases ~= CreationCase("MCP controller creation", controller, createdExpected(controller), 0,
            Fault.none, 0, systemSteps(controller).length);
    auto wallet = creationFixture();
    wallet.bytes[wallet.instruction] = 0x30;
    reject("controller creation requires separate payer", wallet, 641);
    return cases;
}
