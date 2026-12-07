/// Independent loader-account bytes and complete fingerprint expectations.
module host.executable_fixtures;

import host.elf : little, readLE, writeLE;
import std.digest.sha : sha256Of;
import std.conv : to;

struct ExecutableCase
{
    string name;
    ubyte[] input;
    ulong status;
    ubyte[] output;
    bool hashFailure;
    size_t hashes;
}

struct CodeFixture
{
    ubyte[][] keys, owners, data;
    ubyte[] flags;
    ubyte[] wire;
}

enum ubyte[32] v1 = [
    2, 168, 246, 145, 78, 136, 161, 107, 189, 35, 149, 133, 95, 100, 4, 217,
    180, 244, 86, 183, 130, 27, 176, 20, 87, 73, 66, 140, 0, 0, 0, 0
];
enum ubyte[32] v2 = [
    2, 168, 246, 145, 78, 136, 161, 110, 57, 90, 225, 40, 148, 143, 250, 105,
    86, 147, 55, 104, 24, 221, 71, 67, 82, 33, 243, 198, 0, 0, 0, 0
];
enum ubyte[32] v3 = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43,
    0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0
];

ubyte[] key(ubyte value)
{
    auto bytes = new ubyte[32];
    bytes[] = value;
    return bytes;
}

CodeFixture codeFixture(ubyte kind = 3, bool authority = true, size_t length = 160)
{
    auto elf = new ubyte[length];
    foreach (i; 0 .. length)
        elf[i] = cast(ubyte)(i * 17);
    elf[0 .. 4] = [127, 'E', 'L', 'F'];
    CodeFixture f;
    f.wire = [0, 1];
    f.keys = [key(8)];
    f.owners = [(kind == 1 ? v1[] : kind == 2 ? v2[] : v3[]).dup];
    f.flags = [4]; // signer=1 writable=2 executable=4
    if (kind < 3)
    {
        f.data = [elf];
        f.wire = [0, 255];
        return f;
    }
    f.keys ~= key(9);
    f.owners ~= v3[].dup;
    f.flags ~= 0;
    f.data = [
        little(2, 4) ~ f.keys[1],
        little(3, 4) ~ little(123) ~ [cast(ubyte) authority]
        ~ key(authority ? 7 : 0) ~ elf
    ];
    return f;
}

ubyte[] codeEnvelope(ref const CodeFixture f)
{
    auto input = little(f.data.length);
    foreach (i, data; f.data)
    {
        auto record = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
        record[0] = 255;
        record[1] = f.flags[i] & 1;
        record[2] = (f.flags[i] >> 1) & 1;
        record[3] = (f.flags[i] >> 2) & 1;
        record[8 .. 40] = f.keys[i];
        record[40 .. 72] = f.owners[i];
        writeLE(record, 72, 777, 8);
        writeLE(record, 80, data.length, 8);
        record[88 .. 88 + data.length] = data;
        input ~= record;
    }
    return input ~ little(f.wire.length) ~ f.wire ~ key(42);
}

ubyte[] expectedIdentity(ref const CodeFixture f)
{
    const up = f.data.length == 2;
    const kind = up ? 3 : f.owners[0] == v1 ? 1 : 2;
    const slot = up ? readLE(f.data[1], 4, 8) : 0;
    const authority = up && f.data[1][12] == 1;
    const dataKey = up ? f.keys[1] : key(0);
    auto prefix = new ubyte[16];
    prefix[0 .. 15] = cast(const(ubyte)[]) "AEA-H2-CODEPIN1";
    prefix ~= f.keys[0] ~ f.owners[0] ~ dataKey ~ little(f.data[0].length) ~ little(up ? f.data[1]
            .length : 0);
    const hash = sha256Of(prefix ~ f.data[0] ~ (up ? f.data[1] : null));
    return [cast(ubyte) kind, cast(ubyte) authority] ~ new ubyte[6] ~ little(slot)
        ~ little(
                f.data[0].length) ~ little(up ? f.data[1].length : 0)
        ~ f.keys[0] ~ f.owners[0] ~ dataKey ~ (authority ? f.data[1][13 .. 45] : key(0)) ~ hash[];
}

private ExecutableCase item(string name, ref const CodeFixture f, ulong status = 0)
{
    return ExecutableCase(name, codeEnvelope(f), status, status ? null : expectedIdentity(f), false, status ? 0 : 1);
}

private ExecutableCase[] shapes()
{
    ExecutableCase[] cases;
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        auto good = codeFixture(kind);
        cases ~= item("loader " ~ to!string(kind), good);
        foreach (length; 0 .. (kind == 3 ? 36 : 64))
        {
            auto f = codeFixture(kind);
            f.data[0] = f.data[0][0 .. length];
            cases ~= item("truncated program " ~ to!string(length), f, kind == 3 ? 803 : 804);
        }
        foreach (flags; 0 .. 8)
        {
            if (flags == 4)
                continue;
            auto f = codeFixture(kind);
            f.flags[0] = cast(ubyte) flags;
            cases ~= item("program privilege " ~ to!string(flags), f, 801);
        }
        auto owner = codeFixture(kind);
        owner.owners[0] = key(1);
        cases ~= item("unknown loader", owner, 802);
        auto zero = codeFixture(kind);
        zero.keys[0] = key(0);
        cases ~= item("zero program", zero, 801);
    }
    foreach (length; 0 .. 109)
    {
        auto f = codeFixture();
        f.data[1] = f.data[1][0 .. length];
        cases ~= item("truncated ProgramData " ~ to!string(length), f, 803);
    }
    foreach (tag; 0 .. 256)
    {
        if (tag != 2)
        {
            auto f = codeFixture();
            f.data[0][0] = cast(ubyte) tag;
            cases ~= item("program tag " ~ to!string(tag), f, 803);
        }
        if (tag != 3)
        {
            auto f = codeFixture();
            f.data[1][0] = cast(ubyte) tag;
            cases ~= item("ProgramData tag " ~ to!string(tag), f, 803);
        }
        if (tag > 1)
        {
            auto f = codeFixture();
            f.data[1][12] = cast(ubyte) tag;
            cases ~= item("authority option " ~ to!string(tag), f, 803);
        }
    }
    return cases;
}

private ExecutableCase[] bindings()
{
    ExecutableCase[] cases;
    foreach (flags; 1 .. 8)
    {
        auto f = codeFixture();
        f.flags[1] = cast(ubyte) flags;
        // The executable flag alone is accepted: Slonana sets it on every loader-owned account.
        cases ~= item("ProgramData privilege " ~ to!string(flags), f, flags == 4 ? 0 : 801);
    }
    auto owner = codeFixture();
    owner.owners[1] = v2[].dup;
    cases ~= item("wrong ProgramData owner", owner, 802);
    auto key = codeFixture();
    key.keys[1][0] ^= 1;
    cases ~= item("wrong ProgramData key", key, 801);
    foreach (index; 0 .. 256)
    {
        if (index != 1)
        {
            auto f = codeFixture();
            f.wire[1] = cast(ubyte) index;
            cases ~= item("data index " ~ to!string(index), f, 801);
        }
        if (index != 0)
        {
            auto f = codeFixture();
            f.wire[0] = cast(ubyte) index;
            cases ~= item("program index " ~ to!string(index), f, 801);
        }
    }
    auto extra = codeFixture();
    extra.data[0] ~= 0;
    cases ~= item("oversized Program header", extra, 803);
    auto legacy = codeFixture(2);
    legacy.wire[1] = 0;
    cases ~= item("legacy with ProgramData", legacy, 801);
    auto compat = codeFixture();
    compat.data[1] = compat.data[1][45 .. $];
    cases ~= item("raw ELF compatibility is not canonical ProgramData", compat, 803);
    auto raw = codeFixture();
    raw.data[0] = raw.data[1][45 .. $];
    cases ~= item("raw upgradeable program", raw, 803);
    return cases;
}

private ExecutableCase[] commitments()
{
    ExecutableCase[] cases;
    foreach (authority; [false, true])
    {
        auto f = codeFixture(3, authority);
        cases ~= item("authority presence", f);
        if (!authority)
        {
            f.data[1][13 .. 45] = 99;
            cases ~= item("absent authority retains dirty reserved bytes in digest", f);
        }
        else
        {
            f.data[1][13 .. 45] = 0;
            cases ~= item("Some zero key remains authority-present", f);
        }
    }
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        const original = codeFixture(kind);
        const identity = expectedIdentity(original);
        auto matching = codeFixture(kind);
        matching.wire ~= identity[160 .. 192];
        cases ~= item("matching commitment", matching);
        foreach (i; 0 .. original.data[$ - 1].length)
        {
            auto f = codeFixture(kind);
            f.wire ~= identity[160 .. 192];
            f.data[$ - 1][i] ^= 1;
            ulong status = 806;
            if (kind == 3 && i < 4)
                status = 803;
            if (kind == 3 && i == 12)
                status = 806; // 1 -> 0 remains valid.
            if (kind == 3 && i >= 45 && i < 49)
                status = 804;
            if (kind != 3 && i < 4)
                status = 804;
            auto test = item("changed content " ~ to!string(i), f, status);
            test.hashes = status == 806 ? 1 : 0;
            cases ~= test;
        }
        auto fail = item("SHA failure preserves result", original, 805);
        fail.hashFailure = true;
        fail.hashes = 1;
        cases ~= fail;
    }
    foreach (kind; [cast(ubyte) 2, cast(ubyte) 3])
        foreach (size_t size; [64, 65, 65_536, 1_048_576 - (kind == 3 ? 45 : 0)])
        {
            auto f = codeFixture(kind, true, size);
            cases ~= item("bounded large code " ~ to!string(size), f);
        }
    return cases;
}

ExecutableCase[] executableCases()
{
    return shapes() ~ bindings() ~ commitments();
}
