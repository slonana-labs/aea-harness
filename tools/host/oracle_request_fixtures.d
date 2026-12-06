/// Independent native-oracle Request pre/postimages; no production imports.
module host.oracle_request_fixtures;

import host.elf : little, writeLE, readLE;
import host.executable_fixtures : key, CodeFixture, codeEnvelope;
import host.oracle_fixtures : oracleFixture, oracleOwner;
import std.digest.sha : sha256Of;

struct OracleRequestCase
{
    string name;
    ubyte[] input, expected, output, request;
    size_t[] offsets;
    size_t instruction;
    ulong status;
    size_t invokes = 1, derives = 1, hashFailure;
    string fault;
}

private ubyte[] registryKey()
{
    auto bytes = key(0x44);
    bytes[0 .. 13] = cast(const(ubyte)[]) "HttpOracleReg";
    return bytes;
}

OracleRequestCase oracleRequestFixture(size_t pending = 2, bool fresh = false,
        size_t capacity = 64, bool maximumStrings = false, size_t accounts = 4)
{
    auto source = oracleFixture(capacity, 0, maximumStrings);
    CodeFixture f;
    f.keys = [key(8), registryKey(), source.response, key(12)];
    f.owners = [key(0), fresh ? key(0) : oracleOwner(), key(0), key(42)];
    f.flags = [2, 2, 2, 2];
    auto registry = fresh ? null : little(pending, 4);
    foreach (i; 0 .. pending)
        registry ~= key(cast(ubyte)(20 + i % 100));
    f.data = [null, registry, null, cast(ubyte[]) "protected intent".dup];
    foreach (i; 4 .. accounts)
    {
        f.keys ~= key(cast(ubyte)(100 + i));
        f.owners ~= key(42);
        f.flags ~= 2;
        f.data ~= key(cast(ubyte) i);
    }
    f.wire = little(100) ~ little(35) ~ little(5_000_000) ~ little(10_000) ~ source.request;
    OracleRequestCase test;
    test.name = "request pending response";
    test.request = source.request;
    test.input = codeEnvelope(f);
    size_t at = 8;
    foreach (data; f.data)
    {
        test.offsets ~= at + 88;
        at += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    }
    test.instruction = at + 8;
    writeLE(test.input, test.offsets[0] - 16, 10_000_000, 8);
    writeLE(test.input, test.offsets[1] - 16, fresh ? 0 : 10_000, 8);
    writeLE(test.input, test.offsets[2] - 16, 0, 8);
    test.expected = test.input.dup;
    auto response = source.record.dup;
    response[1] = 1;
    response[3 .. 6] = 0;
    response[70 .. 102] = 0;
    response[118 .. 126] = 0;
    response[138 .. 178] = 0;
    auto nextRegistry = little(pending + 1, 4) ~ (fresh ? null : registry[4 .. $]) ~ source.response;
    const responseRent = (128 + response.length) * 70;
    const registryRent = (128 + nextRegistry.length) * 70;
    const beforeRegistry = fresh ? 0UL : 10_000UL;
    const topup = registryRent > beforeRegistry ? registryRent - beforeRegistry : 0;
    const debit = responseRent + 100_000 + topup;
    writeLE(test.expected, test.offsets[0] - 16, 10_000_000 - debit, 8);
    writeLE(test.expected, test.offsets[1] - 16, beforeRegistry + topup, 8);
    writeLE(test.expected, test.offsets[1] - 8, nextRegistry.length, 8);
    test.expected[test.offsets[1] - 48 .. test.offsets[1] - 16] = oracleOwner();
    test.expected[test.offsets[1] .. test.offsets[1] + nextRegistry.length] = nextRegistry;
    writeLE(test.expected, test.offsets[2] - 16, responseRent + 100_000, 8);
    writeLE(test.expected, test.offsets[2] - 8, response.length, 8);
    test.expected[test.offsets[2] - 48 .. test.offsets[2] - 16] = oracleOwner();
    test.expected[test.offsets[2] .. test.offsets[2] + response.length] = response;
    test.output = source.response ~ little(7) ~ little(100) ~ little(400) ~ little(100_000)
        ~ little(
                responseRent) ~ little(topup) ~ little(debit) ~ little(10_000_000 - debit);
    return test;
}

private void reject(ref OracleRequestCase test, string name, ulong status)
{
    test.name = name;
    test.status = status;
    test.invokes = 0;
    test.derives = 0;
    test.output = null;
    test.expected = test.input.dup;
}

OracleRequestCase[] oracleRequestCases()
{
    OracleRequestCase[] cases;
    cases ~= oracleRequestFixture();
    cases ~= oracleRequestFixture(0, true);
    cases ~= oracleRequestFixture(0);
    cases ~= oracleRequestFixture(1023);
    cases ~= oracleRequestFixture(2, false, 64, false, 9);
    cases ~= oracleRequestFixture(2, false, 4096, true);
    auto boundary = oracleRequestFixture();
    const debit = readLE(boundary.output, 80, 8);
    writeLE(boundary.input, boundary.instruction + 16, debit, 8);
    writeLE(boundary.expected, boundary.instruction + 16, debit, 8);
    cases ~= boundary;
    auto price = oracleRequestFixture();
    writeLE(price.input, price.instruction + 8, 36, 8);
    writeLE(price.expected, price.instruction + 8, 36, 8);
    price.name = "rent quote differs from actual native funding";
    price.status = 986;
    price.output = null;
    cases ~= price;
    cases ~= oracleRequestFixture(2, false, 10_012);
    foreach (role; 0 .. 3)
        foreach (field; [cast(size_t) 80, 48, 87, 86, 85])
        {
            auto test = oracleRequestFixture();
            test.input[test.offsets[role] - field] ^= 1;
            reject(test, "substituted role identity or privilege", 981);
            cases ~= test;
        }
    // Payer key substitution changes the expected response address before signer derivation.
    auto occupied = oracleRequestFixture();
    occupied.input[occupied.offsets[2] - 16] = 1;
    reject(occupied, "occupied response address", 981);
    cases ~= occupied;
    auto limit = oracleRequestFixture();
    writeLE(limit.input, limit.instruction + 16, 1, 8);
    reject(limit, "debit cap before CPI", 984);
    cases ~= limit;
    auto floor = oracleRequestFixture();
    writeLE(floor.input, floor.instruction + 24, 10_000_000, 8);
    reject(floor, "preserve purse floor", 984);
    cases ~= floor;
    auto insufficient = oracleRequestFixture();
    writeLE(insufficient.input, insufficient.offsets[0] - 16, 1, 8);
    reject(insufficient, "insufficient purse", 984);
    cases ~= insufficient;
    foreach (rate; [0UL, ulong.max])
    {
        auto test = oracleRequestFixture();
        writeLE(test.input, test.instruction + 8, rate, 8);
        reject(test, "unsupported rent arithmetic", 983);
        cases ~= test;
    }
    auto overflow = oracleRequestFixture();
    writeLE(overflow.input, overflow.instruction, ulong.max - 299, 8);
    reject(overflow, "expiry addition overflow", 980);
    cases ~= overflow;
    auto full = oracleRequestFixture(1024);
    reject(full, "full registry", 982);
    cases ~= full;
    auto tooLarge = oracleRequestFixture(2, false, 16_384, true);
    reject(tooLarge, "response exceeds fresh CPI allocation", 982);
    cases ~= tooLarge;
    auto duplicate = oracleRequestFixture();
    duplicate.input[duplicate.offsets[1] + 4 .. duplicate.offsets[1] + 36]
        = duplicate.input[duplicate.offsets[2] - 80 .. duplicate.offsets[2] - 48];
    reject(duplicate, "response already in registry", 981);
    cases ~= duplicate;
    auto malformed = oracleRequestFixture();
    malformed.input[malformed.offsets[1]] = 3;
    reject(malformed, "registry count does not match allocation", 980);
    cases ~= malformed;
    auto callback = oracleRequestFixture();
    callback.input[callback.instruction + 32 + callback.request.length - 40] = 1;
    reject(callback, "callback forbidden", 980);
    cases ~= callback;
    foreach (fault; [
        "derive", "callee", "overdebit", "registry-credit", "response-credit",
        "registry-prefix", "registry-count", "registry-tail", "response-owner", "payer-owner",
        "request-body", "created-slot", "partial-response", "response-padding", "protected-data",
        "protected-balance",
        "protected-owner", "instruction"
    ])
    {
        auto test = oracleRequestFixture();
        test.name = "fault " ~ fault;
        test.fault = fault;
        test.output = null;
        test.status = fault == "derive" ? 407 : fault == "callee" ? 408 : 986;
        if (fault == "derive" || fault == "callee")
            test.expected = test.input.dup;
        if (fault == "derive")
            test.invokes = 0;
        cases ~= test;
    }
    // Pre-CPI address, wire, registry and protected-data hashes; post-CPI wire,
    // protected data, registry prefix and response-address hashes.
    foreach (nth; 1 .. 9)
    {
        auto test = oracleRequestFixture();
        test.name = "SHA failure";
        test.hashFailure = nth;
        test.output = null;
        test.status = nth <= 4 ? 985 : 986;
        if (nth <= 4)
        {
            test.invokes = 0;
            test.derives = 0;
            test.expected = test.input.dup;
        }
        cases ~= test;
    }
    return cases;
}

void corruptOracleRequest(ubyte[] bytes, ref const OracleRequestCase test)
{
    const p = test.offsets[0], r = test.offsets[1], a = test.offsets[2], guard = test.offsets[3];
    switch (test.fault)
    {
    case "overdebit":
        bytes[p - 16]--;
        break;
    case "registry-credit":
        bytes[r - 16]++;
        break;
    case "response-credit":
        bytes[a - 16]++;
        break;
    case "registry-prefix":
        bytes[r + 4] ^= 1;
        break;
    case "registry-count":
        bytes[r]++;
        break;
    case "registry-tail":
        bytes[r + 68] ^= 1;
        break;
    case "response-owner":
        bytes[a - 48] ^= 1;
        break;
    case "payer-owner":
        bytes[p - 48] ^= 1;
        break;
    case "request-body":
        bytes[a + 207] ^= 1;
        break;
    case "created-slot":
        bytes[a + 102]++;
        break;
    case "partial-response":
        writeLE(bytes, a + 138, 1, 4);
        writeLE(bytes, a + 142, 2, 4);
        bytes[a + 70 .. a + 102] = key(9);
        bytes[a + 146 .. a + 178] = sha256Of([cast(ubyte) 1, 2])[];
        bytes[a + readLE(bytes, a - 8, 8) - 64] = 1;
        break;
    case "response-padding":
        bytes[a + readLE(bytes, a - 8, 8) - 1] = 1;
        break;
    case "protected-data":
        bytes[guard] ^= 1;
        break;
    case "protected-balance":
        bytes[guard - 16] ^= 1;
        break;
    case "protected-owner":
        bytes[guard - 48] ^= 1;
        break;
    case "instruction":
        bytes[test.instruction + 32 + 12] ^= 1;
        break;
    default:
        break;
    }
}
