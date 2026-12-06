/// Source-layout vectors built independently of the production decoder.
module host.oracle_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : CodeFixture, codeEnvelope, key;
import std.digest.sha : sha256Of;
import std.base64 : Base64;
import std.file : readText;
import std.json : parseJSON;

struct OracleCase
{
    string name;
    ubyte[] input, output;
    ulong status;
    size_t hashes, failAt;
}

struct OracleFixture
{
    ubyte[] record, request, response;
    ulong now = 150, deadline = 200;
    ulong created = 100;
    ubyte[] payer;
    ubyte flags, index;
    ubyte[] owner;
}

ubyte[] oracleOwner()
{
    auto bytes = key(0x33);
    bytes[0 .. 10] = cast(const(ubyte)[]) "HttpOracle";
    return bytes;
}

OracleFixture oracleFixture(size_t capacity = 64, size_t length = 32, bool maximumStrings = false)
{
    OracleFixture f;
    auto url = cast(ubyte[]) "https://oracle.example/v1".dup;
    auto post = cast(ubyte[]) "{\"question\":\"next\"}".dup;
    ubyte[] path;
    if (maximumStrings)
    {
        url ~= new ubyte[512 - url.length];
        url[24 .. $] = 'a';
        post = new ubyte[4096];
        post[] = 'b';
        path = new ubyte[64];
        path[] = 'c';
    }
    const strings = little(url.length, 2) ~ url ~ little(post.length, 2) ~ post ~ little(path.length, 2) ~ path;
    f.request = [cast(ubyte) 0] ~ little(7) ~ [cast(ubyte) 1] ~ strings
        ~ little(capacity, 4) ~ little(300) ~ key(0) ~ little(100_000);
    f.response = sha256Of(cast(const(ubyte)[]) "slonana-http-oracle-v1" ~ key(8) ~ little(7)).dup;
    f.record = new ubyte[178];
    f.record[0 .. 4] = [1, 2, 1, 0];
    writeLE(f.record, 4, 200, 2);
    f.record[6 .. 38] = key(8);
    f.record[70 .. 102] = key(9);
    writeLE(f.record, 102, 100, 8);
    writeLE(f.record, 110, 400, 8);
    writeLE(f.record, 118, 120, 8);
    writeLE(f.record, 126, 100_000, 8);
    writeLE(f.record, 134, capacity, 4);
    writeLE(f.record, 138, length, 4);
    writeLE(f.record, 142, length, 4);
    auto body = new ubyte[capacity];
    foreach (i; 0 .. length)
        body[i] = cast(ubyte)(1 + i % 251);
    f.record[146 .. 178] = sha256Of(body[0 .. length])[];
    f.record ~= strings ~ body;
    f.owner = oracleOwner();
    return f;
}

ubyte[] oracleEnvelope(ref const OracleFixture f)
{
    CodeFixture envelope;
    envelope.keys = [f.response.dup];
    envelope.owners = [f.owner.dup];
    envelope.flags = [f.flags];
    envelope.data = [f.record.dup];
    envelope.wire = [f.index] ~ little(f.created) ~ little(f.now) ~ little(f.deadline)
        ~ (
                f.payer.length ? f.payer : key(8)) ~ f.request;
    return codeEnvelope(envelope);
}

private ubyte[] expected(ref const OracleFixture f, ubyte disposition)
{
    auto output = new ubyte[88];
    output[0] = disposition;
    output[1 .. 4] = f.record[3 .. 6];
    if (disposition == 2)
        output[4 .. 8] = f.record[138 .. 142];
    output[8 .. 16] = f.record[118 .. 126];
    output[16 .. 24] = f.record[138 .. 146];
    output[24 .. 56] = f.record[146 .. 178];
    output[56 .. 88] = f.record[70 .. 102];
    return output;
}

private OracleCase success(string name, OracleFixture f, ubyte disposition)
{
    return OracleCase(name, oracleEnvelope(f), expected(f, disposition), 0, f.record[1] == 2 ? 2 : 1);
}

private OracleCase error(string name, OracleFixture f, ulong status, size_t hashes = 1)
{
    return OracleCase(name, oracleEnvelope(f), null, status, hashes);
}

private OracleFixture pending(bool partial)
{
    auto f = oracleFixture();
    f.record[1] = 1;
    writeLE(f.record, 118, 0, 8);
    const offset = cast(size_t)(cast(ptrdiff_t) f.record.length - 64);
    if (partial)
    {
        writeLE(f.record, 138, 8, 4);
        f.record[offset + 8 .. $] = 0;
    }
    else
    {
        f.record[3 .. 6] = 0;
        f.record[70 .. 102] = 0;
        f.record[138 .. 178] = 0;
        f.record[offset .. $] = 0;
    }
    return f;
}

OracleCase[] oracleCases()
{
    OracleCase[] cases;
    foreach (length; [0UL, 1UL, 32UL, 768UL, 769UL, 16_384UL])
        cases ~= success("complete reply", oracleFixture(length > 64 ? length : 64, length), 2);
    cases ~= success("maximum bounded request and reply", oracleFixture(16_384, 16_384, true), 2);
    auto writable = oracleFixture();
    writable.flags = 2;
    cases ~= success("timer-compatible writable role remains unchanged", writable, 2);
    foreach (outcome; 0 .. 7)
    {
        auto f = oracleFixture();
        f.record[3] = cast(ubyte) outcome;
        cases ~= success("transport outcome", f, outcome ? 3 : 2);
    }
    foreach (status; [0, 199, 200, 299, 300, 402, 500, 65_535])
    {
        auto f = oracleFixture();
        writeLE(f.record, 4, status, 2);
        cases ~= success("HTTP admission", f, status >= 200 && status < 300 ? 2 : 3);
    }
    foreach (now; [120UL, 200UL, 201UL])
    {
        auto f = oracleFixture();
        f.now = now;
        cases ~= success("local consumption deadline", f, now > 200 ? 5 : 2);
    }
    foreach (partial; [false, true])
        foreach (now; [100UL, 400UL, 401UL])
        {
            auto f = pending(partial);
            f.now = now;
            cases ~= success("pending chunk is never planning input", f, now > 400 ? 1 : 0);
            if (now > 400)
            {
                f.record[1] = 4;
                cases ~= success("expired pending or partial reply", f, 4);
            }
        }
    return cases ~ failureCases() ~ intentFailures() ~ capturedCases();
}

private OracleCase[] capturedCases()
{
    const captured = parseJSON(readText("docs/research/oracle-account.json"));
    assert(captured["value"]["owner"].str == "5sqM9xBXoJ2S6gEs3dpb3AW9wromwxo4MAwZDrj1cpjU");
    auto data = Base64.decode(captured["value"]["data"][0].str);
    assert(data.length == 2761 && data[0 .. 4] == [1, 2, 1, 0]);
    OracleFixture f;
    f.record = data;
    f.owner = oracleOwner();
    f.payer = data[6 .. 38].dup;
    f.created = 81_011_455;
    f.now = 81_011_512;
    f.deadline = 81_012_205;
    // Address decoded independently from the captured RPC base58 key.
    f.response = [
        0xaf, 0xc7, 0xc7, 0x03, 0x78, 0x48, 0x2f, 0x93,
        0x96, 0x99, 0xb8, 0x93, 0x86, 0x34, 0x47, 0x68,
        0x5b, 0xc1, 0xf5, 0x75, 0x18, 0x31, 0xb7, 0x96,
        0x5c, 0x84, 0x8a, 0xdf, 0xb2, 0x1e, 0xd7, 0x83
    ];
    f.request = [cast(ubyte) 0] ~ little(1) ~ [cast(ubyte) 1] ~ data[178 .. 713]
        ~ little(2048, 4) ~ little(750) ~ key(0) ~ data[126 .. 134];
    OracleCase[] cases = [success("captured chain response at historical fulfillment slot", f, 2)];
    f.now = cast(ulong) captured["context"]["slot"].integer;
    cases ~= success("captured chain response is stale at current observation", f, 5);
    return cases;
}

private OracleCase[] intentFailures()
{
    OracleCase[] cases;
    auto nonce = oracleFixture();
    nonce.request[1] ^= 1;
    cases ~= error("different nonce cannot borrow response", nonce, 961);
    auto callback = oracleFixture();
    callback.request[$ - 40] = 1;
    cases ~= error("polling intent forbids callbacks", callback, 962, 0);
    auto deadline = oracleFixture();
    deadline.deadline = 99;
    cases ~= error("deadline before request", deadline, 963, 0);
    auto overflow = oracleFixture();
    overflow.created = ulong.max - 299;
    overflow.now = ulong.max;
    overflow.deadline = ulong.max;
    cases ~= error("request expiry overflow", overflow, 963, 0);
    foreach (at; [118UL, 138UL, 142UL, 146UL, 70UL])
    {
        auto f = pending(false);
        f.record[at] = 1;
        cases ~= error("inconsistent pending metadata", f, at == 118 ? 963 : 960);
    }
    auto failure = oracleFixture();
    failure.record[3] = 6;
    failure.record[$ - 64] ^= 1;
    cases ~= error("failed HTTP still requires complete hash", failure, 965, 2);
    auto writableAlias = oracleFixture();
    auto bytes = oracleEnvelope(writableAlias);
    const wireStart = cast(size_t)(cast(ptrdiff_t) bytes.length - 32 - writableAlias.request.length - 57 - 8);
    bytes = bytes[0 .. wireStart] ~ new ubyte[8] ~ bytes[wireStart .. $];
    writeLE(bytes, 0, 2, 8);
    bytes[wireStart + 16] = 1;
    cases ~= OracleCase("duplicate response role is not canonical", bytes, null, 961, 0);
    return cases;
}

private OracleCase[] failureCases()
{
    OracleCase[] cases;
    foreach (state; 0 .. 256)
    {
        if (state == 2)
            continue;
        auto f = oracleFixture();
        f.record[1] = cast(ubyte) state;
        cases ~= error("invalid state or impossible terminal metadata", f, state == 1 || state == 4 ? 963 : 960);
    }
    foreach (flags; [cast(ubyte) 1, cast(ubyte) 4, cast(ubyte) 7])
    {
        auto f = oracleFixture();
        f.flags = flags;
        cases ~= error("oracle role must be non-signer nonexecutable", f, 961, 0);
    }
    foreach (at; [0, 31])
    {
        auto f = oracleFixture();
        f.owner[at] ^= 1;
        cases ~= error("wrong oracle owner", f, 961, 0);
        f = oracleFixture();
        f.response[at] ^= 1;
        cases ~= error("wrong response address", f, 961);
    }
    auto index = oracleFixture();
    index.index = 1;
    cases ~= error("missing response role", index, 961, 0);
    foreach (at; [6UL, 38UL, 126UL, 188UL, 207UL])
    {
        auto f = oracleFixture();
        f.record[at] ^= 1;
        cases ~= error("request identity differs", f, 962);
    }
    foreach (at; [0UL, 2UL, 3UL])
    {
        auto f = oracleFixture();
        f.record[at] = 255;
        cases ~= error("unknown wire tag", f, 960);
    }
    foreach (at; [102UL, 110UL])
    {
        auto f = oracleFixture();
        writeLE(f.record, at, readLE(f.record, at, 8) + 1, 8);
        cases ~= error("request slot mismatch", f, 962);
    }
    foreach (slot; [0UL, 99UL, 151UL, 401UL])
    {
        auto f = oracleFixture();
        writeLE(f.record, 118, slot, 8);
        cases ~= error("impossible fulfillment slot", f, 963);
    }
    foreach (now; [0UL, 99UL])
    {
        auto f = oracleFixture();
        f.now = now;
        cases ~= error("clock before request", f, 963, 0);
    }
    auto expired = pending(true);
    expired.record[1] = 4;
    expired.now = 400;
    cases ~= error("expiry is strictly after expiry slot", expired, 963);
    auto missingSigner = oracleFixture();
    missingSigner.record[70 .. 102] = 0;
    cases ~= error("no committed fulfiller", missingSigner, 960);
    auto incomplete = oracleFixture();
    writeLE(incomplete.record, 142, 33, 4);
    cases ~= error("fulfilled but incomplete", incomplete, 960);
    auto tail = oracleFixture();
    tail.record[$ - 1] = 1;
    cases ~= error("noncanonical unused capacity", tail, 960);
    auto body = oracleFixture();
    body.record[$ - 64] ^= 1;
    cases ~= error("body commitment mismatch", body, 965, 2);
    foreach (at; [146UL, 177UL])
    {
        auto f = oracleFixture();
        f.record[at] ^= 1;
        cases ~= error("hash substitution", f, 965, 2);
    }
    foreach (length; [0UL, 177UL, 178UL, 183UL])
    {
        auto f = oracleFixture();
        f.record.length = length;
        cases ~= error("truncated record", f, 960);
    }
    foreach (extra; [false, true])
    {
        auto f = oracleFixture();
        if (extra)
            f.record ~= 0;
        else
            f.record.length--;
        cases ~= error("exact allocation size", f, 960);
    }
    foreach (failAt; [1UL, 2UL])
    {
        auto test = error("failed SHA does not publish stale result", oracleFixture(), 964, failAt);
        test.failAt = failAt;
        cases ~= test;
    }
    return cases;
}
