/// Independent public consumption records and postimages. No production imports.
module host.oracle_consume_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.oracle_cleanup_fixtures;
import host.decision_fixtures : retainedBytes, model, adviceBytes;
import std.array : replicate;
import std.conv : parse;
import std.digest.sha : sha256Of;
import std.format : format;
import std.json : JSONValue;
import std.string : replace;

ubyte[] decisionPda(ulong sequence)
{
    assert(sequence == 1 || sequence == 6);
    enum first = "2091d9c97b9e0baa461be94f3b132c4822a3cb3297ddaa8120115b1fa88827dc";
    enum sixth = "2cca4814ba90dbdb059d3dda02d65aa20b22290c9388ec47b438a5519562d2b3";
    const text = sequence == 1 ? first : sixth;
    auto bytes = new ubyte[32];
    foreach (i; 0 .. 32)
    {
        auto pair = text[i * 2 .. i * 2 + 2];
        bytes[i] = parse!ubyte(pair, 16);
    }
    return bytes;
}

private string maximumQuoted(string text)
{
    string payload = `"`;
    foreach (i, ch; text)
    {
        if (i < 500)
            payload ~= format("\\u%04x", cast(uint) ch);
        else
        {
            const escaped = JSONValue("" ~ ch).toString;
            payload ~= escaped[1 .. $ - 1];
        }
    }
    payload ~= `"`;
    assert(payload.length <= 4096);
    return payload ~ " ".replicate(4096 - payload.length);
}

/// Full decoded input, long reason/16 arguments or 224 owned argument bytes,
/// and an exact 4096-byte escaped outer string for the quoted profile.
OracleCleanupFixture maximumConsumeFixture(ref const OracleCleanupFixture base, bool pubkeys, bool agent)
{
    import std.conv : to;

    string args;
    ubyte[] types, data;
    const reason = pubkeys ? "Bounded action" : "x".replicate(128);
    if (pubkeys)
    {
        args = (`{"type":"pubkey","value":"` ~ "00".replicate(32) ~ `"},`).replicate(7);
        args = args[0 .. $ - 1];
        types = new ubyte[7];
        types[] = 7;
        data = new ubyte[224];
    }
    else
    {
        args = `{"type":"bool","value":false},`.replicate(15) ~ `{"type":"bool","value":true}`;
        types = new ubyte[16];
        types[] = 1;
        data = new ubyte[16];
        data[15] = 1;
    }
    const q = base.offsets[2];
    const sequence = readLE(base.bytes, q + 416, 8);
    const fields = `,"capability_id":"` ~ "0d".replicate(32) ~ `","args":[` ~ args ~ `]`;
    auto text = model("call", fields, reason)
        .replace(`"request_nonce":"7"`, `"request_nonce":"` ~ to!string(sequence) ~ `"`)
        .replace(`"policy_epoch":"3"`, `"policy_epoch":"1"`);
    assert(text.length <= 1024);
    text ~= " ".replicate(1024 - text.length);
    const payload = base.bytes[q + 547] ? maximumQuoted(text) : text;
    auto advice = adviceBytes(2, types, data, reason);
    writeLE(advice, 8, sequence, 8);
    writeLE(advice, 16, 1, 8);
    return oracleConsumeFixture(base, payload, advice, 0, 0, agent);
}

OracleCleanupFixture oracleConsumeFixture(ref const OracleCleanupFixture base,
        string answer, const(ubyte)[] advice, ulong parseStatus = 0, ulong prefunding = 0,
        bool agent = false)
{
    OracleCleanupFixture f;
    f.offsets = base.offsets;
    f.slot = base.slot;
    f.erase = base.erase;
    f.bytes = base.bytes[0 .. base.instruction - 8].dup;
    f.consume = true;
    writeLE(f.bytes, 0, 8, 8);
    const q = f.offsets[2], r = f.offsets[6];
    const sequence = readLE(f.bytes, q + 416, 8);
    const begin = f.bytes.length;
    const d = begin + 88;
    f.offsets[7] = d;
    f.bytes.length += 96 + 10_240;
    f.bytes[begin] = 255;
    f.bytes[begin + 2] = 1;
    f.bytes[d - 80 .. d - 48] = decisionPda(sequence);
    writeLE(f.bytes, d - 16, prefunding, 8);
    f.decisionDebit = prefunding >= 80_640 ? 0 : 80_640 - prefunding;
    const length = cast(size_t) readLE(f.bytes, r - 8, 8);
    const capacity = cast(size_t) readLE(f.bytes, r + 134, 4);
    assert(answer.length <= capacity);
    f.bytes[r + length - capacity .. r + length] = 0;
    f.bytes[r + length - capacity .. r + length - capacity + answer.length] = cast(const(ubyte)[]) answer;
    writeLE(f.bytes, r + 138, answer.length, 4);
    writeLE(f.bytes, r + 142, answer.length, 4);
    f.bytes[r + 146 .. r + 178] = sha256Of(cast(const(ubyte)[]) answer)[];
    f.decision = retainedBytes(advice, f.bytes[q + 547], parseStatus);
    f.decision[337] = f.bytes[q + 568];
    f.decision[28 .. 60] = f.bytes[q + 28 .. q + 60];
    f.decision[64 .. 96] = f.bytes[q + 64 .. q + 96];
    f.decision[96 .. 128] = f.bytes[q - 80 .. q - 48];
    f.decision[128 .. 160] = f.bytes[q + 320 .. q + 352];
    f.decision[160 .. 192] = f.bytes[q + 128 .. q + 160];
    f.decision[192 .. 224] = f.bytes[r + 146 .. r + 178];
    f.decision[224 .. 256] = f.bytes[q + 160 .. q + 192];
    f.decision[256 .. 288] = f.bytes[q + 192 .. q + 224];
    writeLE(f.decision, 288, sequence, 8);
    writeLE(f.decision, 296, readLE(f.bytes, q + 424, 8), 8);
    writeLE(f.decision, 304, f.slot, 8);
    writeLE(f.decision, 320, f.decisionDebit, 8);
    cleanupCommand(f, agent);
    cleanupExpected(f);
    return f;
}
