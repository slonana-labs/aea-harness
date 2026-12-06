/// Independent wire and expected-output oracle; no production imports.
module host.registry_fixtures;

import host.elf : little, readLE, writeLE;
import std.base64 : Base64;
import std.exception : enforce;
import std.file : readText;
import std.json : JSONType, parseJSON;
import std.string : indexOf;

/// Host-only conversion of public fixture addresses, with canonical zero padding.
ubyte[32] registryFixtureKey(string text)
{
    enum alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    enforce(text.length >= 32 && text.length <= 44, "public key length");
    ubyte[32] bytes;
    foreach (ch; text)
    {
        const digit = alphabet.indexOf(ch);
        enforce(digit >= 0, "public key alphabet");
        uint carry = cast(uint) digit;
        foreach_reverse (ref value; bytes)
        {
            carry += cast(uint) value * 58;
            value = cast(ubyte) carry;
            carry >>= 8;
        }
        enforce(carry == 0, "public key overflow");
    }
    size_t encodedZeros, decodedZeros;
    while (encodedZeros < text.length && text[encodedZeros] == '1')
        ++encodedZeros;
    while (decodedZeros < 32 && bytes[decodedZeros] == 0)
        ++decodedZeros;
    enforce(encodedZeros == decodedZeros, "noncanonical public key");
    return bytes;
}

enum ubyte[32] registryKey = [
    137, 24, 182, 62, 92, 125, 243, 61, 115, 3, 80, 61, 133, 237, 129, 197,
    204, 216, 91, 35, 98, 59, 71, 118, 208, 225, 150, 166, 42, 150, 60, 190
];

struct RegistryCase
{
    string name;
    ubyte[] input, output;
    ulong status;
}

ubyte[] registryIndex(size_t count)
{
    auto bytes = new ubyte[count <= 255 ? 8192 : 4 + count * 32];
    bytes[0] = 1;
    writeLE(bytes, 2, count, 2);
    foreach (size_t i; 0 .. count)
        writeLE(bytes, 4 + i * 32, i + 1, 4);
    return bytes;
}

ubyte[] registryListing()
{
    auto bytes = new ubyte[256];
    bytes[0] = 1;
    bytes[2] = 4;
    bytes[3] = 1;
    bytes[35 .. 39] = cast(const(ubyte)[]) "tool";
    writeLE(bytes, 72, 100, 8);
    writeLE(bytes, 80, 101, 8);
    bytes[88] = 14;
    bytes[90 .. 104] = cast(const(ubyte)[]) "mcp:tools/list";
    bytes[218 .. 250] = 9;
    return bytes;
}

private ubyte[] account(ubyte key, const(ubyte)[] data)
{
    auto bytes = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    bytes[0] = 255;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = registryKey[];
    writeLE(bytes, 80, data.length, 8);
    bytes[88 .. 88 + data.length] = data;
    return bytes;
}

ubyte[] registryEnvelope(const(ubyte)[] page, const(ubyte)[] listing, uint offset = 0,
        uint observed = 0, bool initial = true)
{
    auto bytes = little(listing.length == 0 ? 1 : 2) ~ account(70, page);
    ubyte[] instruction;
    if (listing.length == 0)
    {
        instruction = new ubyte[41];
        if (!initial)
            instruction[1 .. 33] = 70;
        writeLE(instruction, 33, offset, 4);
        writeLE(instruction, 37, observed, 4);
    }
    else
    {
        bytes ~= account(71, listing);
        instruction = [cast(ubyte) 1] ~ little(offset, 4);
    }
    bytes ~= little(instruction.length) ~ instruction ~ new ubyte[32];
    bytes[$ - 32 .. $] = 42;
    return bytes;
}

ubyte[] expectedRegistryScan(const(ubyte)[] page, uint offset)
{
    const count = readLE(page, 2, 2);
    const size_t examined = cast(size_t)(count - offset < 8 ? count - offset : 8);
    auto bytes = new ubyte[44 + 37 * examined];
    bytes[0] = cast(ubyte) examined;
    bytes[1] = offset + examined == count;
    bytes[4 .. 36] = 70;
    writeLE(bytes, 36, offset + examined, 4);
    writeLE(bytes, 40, count, 4);
    foreach (size_t i; 0 .. examined)
    {
        const size_t at = 4 + (offset + i) * 32;
        const program = page[at .. at + 32];
        bytes[44 + i * 37 .. 76 + i * 37] = program;
        writeLE(bytes, 76 + i * 37, offset + i, 4);
        bool zero = true;
        foreach (b; program)
            zero = zero && b == 0;
        if (zero)
            bytes[80 + i * 37] = 2;
        else
            foreach (size_t j; 0 .. i)
                if (program == page[4 + (offset + j) * 32 .. 36 + (offset + j) * 32])
                    bytes[80 + i * 37] = 1;
    }
    return bytes;
}

ubyte[] expectedRegistryEntry(const(ubyte)[] entry)
{
    auto bytes = new ubyte[277];
    bytes[0 .. 32] = 71;
    bytes[32 .. 64] = entry[3 .. 35];
    bytes[64 .. 96] = entry[218 .. 250];
    bytes[96 .. 128] = entry[35 .. 67];
    const size_t length = cast(size_t) readLE(entry, 88, 2);
    bytes[128 .. 128 + length] = entry[90 .. 90 + length];
    bytes[256 .. 258] = entry[88 .. 90];
    bytes[258] = entry[2];
    bytes[259] = entry[0];
    foreach (b; entry[218 .. 250])
        if (b)
            bytes[260] = 1;
    bytes[261 .. 269] = entry[72 .. 80];
    bytes[269 .. 277] = entry[80 .. 88];
    return bytes;
}

RegistryCase[] registryCases()
{
    RegistryCase[] cases;
    void scan(string name, ubyte[] page, uint offset = 0, uint observed = 0,
            bool initial = true, ulong status = 0)
    {
        cases ~= RegistryCase(name, registryEnvelope(page, null, offset, observed, initial),
                status ? null : expectedRegistryScan(page, offset), status);
    }

    void bind(string name, ubyte[] entry, ulong status = 0, uint position = 0)
    {
        cases ~= RegistryCase(name, registryEnvelope(registryIndex(1), entry, position),
                status ? null : expectedRegistryEntry(entry), status);
    }

    foreach (uint count; [0, 1, 8, 9, 64, 65, 255, 4096, 32_767])
    {
        auto page = registryIndex(count);
        scan("initial bounded scan", page);
        scan("observed end is not global exhaustion", page, count, count, false);
        if (count)
            scan("last entry remains discoverable", page, count - 1, count, false);
    }
    scan("page growth resumes at previous end", registryIndex(9), 8, 8, false);
    scan("page shrink invalidates observation", registryIndex(8), 0, 9, false, 684);
    scan("cursor beyond observed history", registryIndex(9), 9, 8, false, 684);
    scan("maximum cursor cannot overflow", registryIndex(9), uint.max, uint.max, false, 684);
    scan("unbound cursor cannot skip entries", registryIndex(9), 1, 0, true, 682);
    scan("unbound cursor cannot forge coverage", registryIndex(9), 0, 1, true, 682);
    auto page = registryIndex(9);
    page[4 .. 36] = 0;
    page[68 .. 100] = page[36 .. 68];
    scan("holes and duplicates advance positions", page);
    page = registryIndex(0);
    page[0] = 0;
    page[1] = 255;
    page[$ - 1] = 255;
    scan("empty allocated page and unspecified padding", page);
    foreach (uint tag; 2 .. 256)
    {
        page = registryIndex(0);
        page[0] = cast(ubyte) tag;
        scan("unknown initialization tag", page, 0, 0, true, 680);
    }
    page = registryIndex(1);
    page[0] = 0;
    scan("uninitialized nonempty index", page, 0, 0, true, 680);
    scan("count beyond account allocation", registryIndex(8)[0 .. 4 + 7 * 32].dup, 0, 0, true, 680);
    foreach (size_t length; 0 .. 4)
        scan("short index", new ubyte[length], 0, 0, true, 680);
    auto entry = registryListing();
    bind("active listing", entry);
    entry = registryListing();
    entry[218 .. 250] = 0;
    bind("legacy listing never proves executable control", entry);
    entry = registryListing();
    entry[0] = 0;
    bind("deregistered listing remains in index", entry, 683);
    entry = registryListing();
    entry[3] = 2;
    bind("another advertised program", entry, 682);
    bind("position past observed count", registryListing(), 682, 1);
    foreach (uint kind; 0 .. 256)
    {
        entry = registryListing();
        entry[2] = cast(ubyte) kind;
        bind("kind bounds", entry, kind <= 23 ? 0 : 680);
    }
    foreach (size_t length; [0, 128, 129, 65_535])
    {
        entry = registryListing();
        writeLE(entry, 88, length, 2);
        entry[90 .. 218] = 255;
        bind("URI length and opaque bytes", entry, length <= 128 ? 0 : 680);
    }
    foreach (size_t at; [1, 67, 68, 71, 217, 250, 255])
    {
        entry = registryListing();
        entry[at] = 255;
        bind("upstream leaves padding and URI tail unspecified", entry);
    }
    foreach (size_t length; 1 .. 256)
        bind("short listing", registryListing()[0 .. length].dup, 680);
    bind("long listing unsupported", registryListing() ~ cast(ubyte) 0, 680);
    entry = registryListing();
    entry[3 .. 35] = 0;
    bind("zero advertised program", entry, 680);
    foreach (ubyte initialized; [2, 128, 255])
    {
        entry = registryListing();
        entry[0] = initialized;
        bind("unknown listing initialization", entry, 680);
    }
    entry = registryListing();
    writeLE(entry, 72, cast(ulong) long.min, 8);
    writeLE(entry, 80, long.max, 8);
    bind("timestamps remain untrusted signed claims", entry);
    foreach (bool listing; [false, true])
        foreach (size_t at; [11, 48])
        {
            auto input = registryEnvelope(registryIndex(1), listing ? registryListing() : null);
            input[at] ^= 1;
            cases ~= RegistryCase("runtime owner or executable changed", input, null, 681);
        }
    auto substituted = registryEnvelope(registryIndex(1), null, 0, 1, false);
    substituted[16] ^= 1;
    cases ~= RegistryCase("cursor page substitution", substituted, null, 682);
    const size_t secondAccount = 8 + 96 + 8192 + 10_240;
    foreach (size_t field; [3, 40])
    {
        auto input = registryEnvelope(registryIndex(1), registryListing());
        input[secondAccount + field] ^= 1;
        cases ~= RegistryCase("listing runtime owner or executable changed", input, null, 681);
    }
    foreach (bool listing; [false, true])
    {
        auto input = registryEnvelope(registryIndex(1), listing ? registryListing() : null);
        const size_t keyAt = listing ? secondAccount + 8 : 16;
        input[keyAt .. keyAt + 32] = 0;
        cases ~= RegistryCase("zero account identity", input, null, 682);
    }
    auto aliased = registryEnvelope(registryIndex(1), registryListing());
    aliased[secondAccount + 8 .. secondAccount + 40] = 70;
    cases ~= RegistryCase("duplicate key cannot supply another role", aliased, null, 202);
    foreach (ubyte mode; [2, 127, 255])
    {
        auto input = registryEnvelope(registryIndex(0), null);
        input[$ - 73] = mode;
        cases ~= RegistryCase("unsupported read mode", input, null, 680);
    }
    scan("count beyond bounded allocation", registryIndex(65_535), 0, 0, true, 201);
    return cases ~ capturedRegistryCases();
}

/// Replay actual public account bytes. Captures are separate RPC observations;
/// only entries present in the captured page are paired, with exact runtime keys.
private RegistryCase[] capturedRegistryCases()
{
    const capture = parseJSON(readText("docs/research/registry-live.json"));
    RegistryCase[] cases;
    foreach (page; capture["pages"].array)
    {
        if (page["account"].type == JSONType.null_)
            continue;
        const account = page["account"];
        enforce(account["data"][1].str == "base64", "captured page encoding");
        const bytes = Base64.decode(account["data"][0].str);
        const key = registryFixtureKey(page["address"].str);
        const owner = registryFixtureKey(account["owner"].str);
        const uint count = cast(uint) readLE(bytes, 2, 2);
        for (uint offset = 0; offset <= count; offset += 8)
        {
            auto input = registryEnvelope(bytes, null, offset, count, false);
            input[16 .. 48] = key[];
            input[48 .. 80] = owner[];
            input[11] = account["executable"].boolean;
            input[$ - 72 .. $ - 40] = key[];
            auto expected = expectedRegistryScan(bytes, offset);
            expected[4 .. 36] = key[];
            cases ~= RegistryCase("captured shared index scan", input, expected, 0);
        }
        foreach (entry; capture["accounts"].array)
        {
            enforce(entry["data"][1].str == "base64", "captured entry encoding");
            const record = Base64.decode(entry["data"][0].str);
            if (record.length != 256)
                continue; // Program-account enumeration also contains index pages.
            foreach (uint position; 0 .. count)
            {
                const size_t at = 4 + position * 32;
                if (record[3 .. 35] != bytes[at .. at + 32])
                    continue;
                auto input = registryEnvelope(bytes, record, position);
                input[16 .. 48] = key[];
                input[48 .. 80] = owner[];
                input[11] = account["executable"].boolean;
                const size_t second = 8 + 96 + bytes.length + 10_240 + (8 - bytes.length % 8) % 8;
                const entryKey = registryFixtureKey(entry["address"].str);
                const entryOwner = registryFixtureKey(entry["owner"].str);
                input[second + 8 .. second + 40] = entryKey[];
                input[second + 40 .. second + 72] = entryOwner[];
                input[second + 3] = entry["executable"].boolean;
                const ulong status = record[0] == 1 ? 0 : 683;
                auto expected = status ? null : expectedRegistryEntry(record);
                if (!status)
                    expected[0 .. 32] = entryKey[];
                cases ~= RegistryCase("captured listing bound to actual index position", input, expected, status);
            }
        }
    }
    return cases;
}
