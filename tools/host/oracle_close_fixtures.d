/// Independent Close pre/postimages; no production codecs or transitions.
module host.oracle_close_fixtures;

import host.elf : little, writeLE, readLE;
import host.executable_fixtures : key, CodeFixture, codeEnvelope;
import host.oracle_fixtures : OracleFixture, oracleFixture, oracleOwner;

struct OracleCloseCase
{
    string name;
    ubyte[] input, expected, output;
    size_t[] offsets;
    size_t instruction;
    ulong status;
    size_t invokes = 1, derives = 1, hashFailure;
    string fault;
}

private OracleCloseCase fixture(OracleFixture source, ubyte disposition = 2,
        ulong refund = 25_000, ulong balance = 900_000, size_t accounts = 3)
{
    CodeFixture f;
    f.keys = [key(8), source.response, key(12)];
    f.owners = [key(0), oracleOwner(), key(42)];
    f.flags = [2, 2, 2];
    f.data = [null, source.record, cast(ubyte[]) "committed question".dup];
    foreach (i; 3 .. accounts)
    {
        f.keys ~= key(cast(ubyte)(100 + i));
        f.owners ~= key(42);
        f.flags ~= 2;
        f.data ~= key(cast(ubyte) i);
    }
    f.wire = little(source.created) ~ little(source.now) ~ little(source.deadline) ~ key(8) ~ source
        .request;
    OracleCloseCase test;
    test.name = "close authenticated terminal response";
    test.input = codeEnvelope(f);
    size_t at = 8;
    foreach (data; f.data)
    {
        test.offsets ~= at + 88;
        at += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    }
    test.instruction = at + 8;
    writeLE(test.input, test.offsets[0] - 16, balance, 8);
    writeLE(test.input, test.offsets[1] - 16, refund, 8);
    test.expected = test.input.dup;
    writeLE(test.expected, test.offsets[0] - 16, balance + refund, 8);
    writeLE(test.expected, test.offsets[1] - 16, 0, 8);
    writeLE(test.expected, test.offsets[1] - 8, 0, 8);
    // Native writeback need not erase bytes outside the new zero-length data.
    test.output = little(refund) ~ little(
            balance + refund)
        ~ [disposition] ~ source.record[3 .. 6] ~ new ubyte[4]
        ~ source.record[118 .. 126] ~ source.record[138 .. 178] ~ source.record[70 .. 102];
    return test;
}

private void reject(ref OracleCloseCase test, string name, ulong status)
{
    test.name = name;
    test.status = status;
    test.invokes = 0;
    test.derives = 0;
    test.output = null;
    test.expected = test.input.dup;
}

private OracleFixture unfinished(ubyte state, bool partial, ulong now)
{
    auto source = oracleFixture();
    source.record[1] = state;
    source.record[118 .. 126] = 0;
    source.now = now;
    if (partial)
    {
        writeLE(source.record, 138, 8, 4);
        source.record[$ - 56 .. $] = 0;
    }
    else
    {
        source.record[3 .. 6] = 0;
        source.record[70 .. 102] = 0;
        source.record[138 .. 178] = 0;
        source.record[$ - 64 .. $] = 0;
    }
    return source;
}

OracleCloseCase[] oracleCloseCases()
{
    OracleCloseCase[] cases;
    cases ~= fixture(oracleFixture());
    auto erased = fixture(oracleFixture());
    erased.name = "owned terminal evidence survives erased backing bytes";
    erased.fault = "erase-unused";
    cases ~= erased;
    cases ~= fixture(oracleFixture(16_384, 16_384, true));
    cases ~= fixture(oracleFixture(), 2, 25_000, 900_000, 9);
    cases ~= fixture(oracleFixture(), 2, 0);
    cases ~= fixture(oracleFixture(), 2, 123, ulong.max - 123);
    cases ~= fixture(oracleFixture(), 2, 1_000_000_000_000);
    cases ~= fixture(oracleFixture(64, 0));
    auto stale = oracleFixture();
    stale.now = 201;
    cases ~= fixture(stale, 5);
    foreach (outcome; 1 .. 7)
    {
        auto failed = oracleFixture();
        failed.record[3] = cast(ubyte) outcome;
        cases ~= fixture(failed, 3);
    }
    auto payment = oracleFixture();
    writeLE(payment.record, 4, 402, 2);
    cases ~= fixture(payment, 3);
    foreach (partial; [false, true])
    {
        cases ~= fixture(unfinished(4, partial, 401), 4);
        foreach (ulong now; [150UL, 400UL, 401UL])
        {
            auto pending = fixture(unfinished(1, partial, now));
            reject(pending, "pending requires external Expire even after deadline", 1002);
            cases ~= pending;
        }
    }
    foreach (index; 0 .. 2)
        foreach (size_t field; [80, 48, 87, 86, 85])
        {
            auto test = fixture(oracleFixture());
            test.input[test.offsets[index] - field] ^= 1;
            const status = index == 1 && (field == 80 || field == 48) ? 961UL : 1001UL;
            reject(test, "wrong role identity, owner or privilege", status);
            cases ~= test;
        }
    auto overflow = fixture(oracleFixture());
    writeLE(overflow.input, overflow.offsets[0] - 16, ulong.max, 8);
    reject(overflow, "refund overflows purse", 1003);
    cases ~= overflow;
    auto expectedPayer = fixture(oracleFixture());
    expectedPayer.input[expectedPayer.instruction + 24] ^= 1;
    reject(expectedPayer, "expected payer differs from purse", 1001);
    cases ~= expectedPayer;
    auto body = fixture(oracleFixture());
    const recordLength = readLE(body.input, body.offsets[1] - 8, 8);
    body.input[body.offsets[1] + cast(size_t) recordLength - 64] ^= 1;
    reject(body, "body commitment required even for closing", 965);
    cases ~= body;
    auto delivered = fixture(oracleFixture());
    delivered.input[delivered.offsets[1] + 1] = 3;
    reject(delivered, "callback-delivered record outside polling profile", 960);
    cases ~= delivered;
    foreach (fault; [
        "derive", "callee", "payer-credit", "response-balance", "response-length",
        "response-owner", "payer-owner", "protected-data", "protected-balance", "protected-owner",
        "instruction"
    ])
    {
        auto test = fixture(oracleFixture());
        test.name = "Close rejects " ~ fault;
        test.fault = fault;
        test.output = null;
        test.status = fault == "derive" ? 407 : fault == "callee" ? 408 : 1005;
        if (fault == "derive" || fault == "callee")
        {
            test.expected = test.input.dup;
            if (fault == "derive")
                test.invokes = 0;
        }
        cases ~= test;
    }
    foreach (size_t failure; 1 .. 7)
    {
        auto test = fixture(oracleFixture());
        test.name = "every Close commitment failure";
        test.hashFailure = failure;
        test.output = null;
        test.status = failure <= 2 ? 964 : failure <= 4 ? 1004 : 1005;
        if (failure <= 4)
        {
            test.expected = test.input.dup;
            test.invokes = test.derives = 0;
        }
        cases ~= test;
    }
    return cases;
}

void corruptOracleClose(ubyte[] bytes, ref const OracleCloseCase test)
{
    const payer = test.offsets[0], response = test.offsets[1], protectedAccount = test.offsets[2];
    switch (test.fault)
    {
    case "erase-unused":
        const length = cast(size_t) readLE(test.input, response - 8, 8);
        bytes[response .. response + length] = 0;
        break;
    case "payer-credit":
        bytes[payer - 16] ^= 1;
        break;
    case "response-balance":
        bytes[response - 16] = 1;
        break;
    case "response-length":
        bytes[response - 8] = 1;
        break;
    case "response-owner":
        bytes[response - 48] ^= 1;
        break;
    case "payer-owner":
        bytes[payer - 48] ^= 1;
        break;
    case "protected-data":
        bytes[protectedAccount] ^= 1;
        break;
    case "protected-balance":
        bytes[protectedAccount - 16] ^= 1;
        break;
    case "protected-owner":
        bytes[protectedAccount - 48] ^= 1;
        break;
    case "instruction":
        bytes[test.instruction] ^= 1;
        break;
    default:
        break;
    }
}
