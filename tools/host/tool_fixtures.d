/// Independent typed-call snapshots and account envelopes; no production imports.
module host.tool_fixtures;

import host.capability_fixtures;
import host.executable_fixtures;
import host.elf : readLE, writeLE, little;
import host.mcp_fixtures : fnv;
import std.conv : to;
import std.digest : toHexString;

struct ToolFixture
{
    CodeFixture accounts;
    ubyte[] capability, core, snapshot, arguments, reply;
    ubyte operation = 1;
    size_t inputIndex;
}

struct ToolCase
{
    string name;
    ToolFixture fixture;
    ulong status;
}

ToolFixture toolFixture(size_t sample = 0, ubyte kind = 3, bool agent = false)
{
    const schema = capabilitySamples()[sample];
    const values = sample == 0 ? little(123) ~ [cast(ubyte) 1] : null;
    return toolFixtureWith(schema, values, kind, agent);
}

ToolFixture toolFixtureWith(ref const CapabilitySample schema,
        const(ubyte)[] values, ubyte kind = 3, bool agent = false)
{
    const inventory = capabilityFixture(schema.json, 0, null, kind);
    ToolFixture f;
    f.capability = capabilityRecord(inventory, schema);
    f.core = inventory.bytes[inventory.offsets[0] .. inventory.offsets[0] + 352].dup;
    f.accounts = codeFixture(kind);
    f.accounts.keys[0] = f.capability[64 .. 96].dup;
    f.inputIndex = f.accounts.keys.length;
    foreach (i; 0 .. schema.schema[19])
    {
        f.accounts.keys ~= key(cast(ubyte)(70 + i));
        f.accounts.owners ~= key(71);
        f.accounts.data ~= [cast(ubyte) 3, 4, 5];
        f.accounts.flags ~= 0;
    }
    // Ambient writable/signing accounts must never appear in target AccountInfos.
    f.accounts.keys ~= key(222);
    f.accounts.owners ~= key(42);
    f.accounts.data ~= [cast(ubyte) 9];
    f.accounts.flags ~= 3;
    f.snapshot = new ubyte[1088];
    f.snapshot[0 .. 8] = cast(const(ubyte)[]) "AEASNAP1";
    f.snapshot[8] = 1;
    f.snapshot[11] = schema.schema[19];
    f.arguments = agent ? little(fnv("job")) : [cast(ubyte) 42];
    f.arguments ~= values;
    writeLE(f.snapshot, 12, f.arguments.length, 2);
    writeLE(f.snapshot, 14, schema.returnBytes, 2);
    f.snapshot[16 .. 48] = key(42);
    f.snapshot[48 .. 80] = f.core[28 .. 60];
    f.snapshot[80 .. 112] = f.core[128 .. 160];
    f.snapshot[144 .. 176] = f.accounts.keys[0];
    f.snapshot[176 .. 208] = f.accounts.owners[0];
    f.snapshot[208 .. 240] = f.capability[96 .. 128];
    f.snapshot[240 .. 272] = f.capability[320 .. 352];
    f.snapshot[272 .. 304] = f.capability[128 .. 160];
    f.snapshot[368 .. 400] = key(88);
    f.snapshot[400 .. 432] = key(89);
    foreach (i, value; [1UL, 1, 110, 111, 120])
        writeLE(f.snapshot, 464 + i * 8, value, 8);
    foreach (i; 0 .. schema.schema[19])
    {
        f.snapshot[536 + i * 72 .. 568 + i * 72] = f.accounts.keys[f.inputIndex + i];
        f.snapshot[568 + i * 72 .. 600 + i * 72] = f.accounts.owners[f.inputIndex + i];
    }
    f.snapshot[824 .. 824 + f.arguments.length] = f.arguments;
    f.reply = new ubyte[schema.returnBytes];
    return f;
}

CapabilitySample fixedSample(const(ubyte)[] types, bool returnSame = true)
{
    static immutable names = ["", "bool", "u8", "u16", "u32", "u64", "i64", "pubkey"];
    static immutable widths = [0, 1, 1, 2, 4, 8, 8, 32];
    string parameters, returns;
    ubyte[] fields;
    ushort total;
    foreach (i, type; types)
    {
        const name = "a" ~ to!string(i);
        if (i)
            parameters ~= ",";
        parameters ~= `"` ~ name ~ `":"` ~ names[type] ~ `"`;
        ubyte[] header = [type, 0, 0, cast(ubyte) name.length];
        fields ~= header ~ cast(const(ubyte)[]) name;
        total += widths[type];
    }
    if (returnSame)
        foreach (i, type; types)
        {
            const name = "r" ~ to!string(i);
            if (i)
                returns ~= ",";
            returns ~= name ~ ":" ~ names[type];
            ubyte[] header = [type, 2, 0, cast(ubyte) name.length];
            fields ~= header ~ cast(const(ubyte)[]) name;
        }
    const count = cast(ubyte) types.length;
    const returning = returnSame ? count : cast(ubyte) 0;
    ubyte[] body = [13, 42, cast(ubyte)(count + returning), 0, count, returning, 3, 9];
    body ~= little(0) ~ little(fnv("job")) ~ key(0) ~ cast(ubyte[]) "job".dup ~ fields;
    const json = `{"v":"2024-11-05","fee":"0","tools":[{"n":"job","d":"2a","p":{`
        ~ parameters ~ `},"ret":"` ~ returns ~ `"}]}`;
    return CapabilitySample(json, canonicalClaim(body), total > 256 ? 128 : 0, total, returnSame ? total : 0);
}

CapabilitySample accountSample(ubyte count, bool literal)
{
    string parameters, bindings;
    ubyte[] fields, accounts;
    foreach (i; 0 .. count)
    {
        const name = "input" ~ to!string(i) ~ "_r";
        if (i)
        {
            parameters ~= ",";
            bindings ~= ",";
        }
        parameters ~= `"` ~ name ~ `":"pubkey"`;
        ubyte[] header = [7, 1, 0, cast(ubyte) name.length];
        fields ~= header ~ cast(const(ubyte)[]) name;
        const address = key(cast(ubyte)(70 + i));
        bindings ~= toHexString(address);
        accounts ~= [cast(ubyte)(literal ? 4 : 0)] ~ (literal ? address : key(0));
    }
    ubyte[] body = [13, 42, count, count, 0, 0, 3, cast(ubyte)(literal ? 11 : 9)];
    body ~= little(0) ~ little(fnv("job")) ~ key(0) ~ cast(ubyte[]) "job".dup ~ fields ~ accounts;
    const json = `{"v":"2024-11-05","fee":"0","tools":[{"n":"job","d":"2a","p":{`
        ~ parameters ~ `},` ~ (literal ? `"a":"` ~ bindings ~ `",` : "") ~ `"ret":""}]}`;
    return CapabilitySample(json, canonicalClaim(body), count > 4 ? 64 : 0, 0, 0);
}

ubyte[] toolEnvelope(ref const ToolFixture fixture)
{
    const input = codeEnvelope(fixture.accounts);
    const wire = [fixture.operation] ~ fixture.capability ~ fixture.core ~ fixture.snapshot;
    return input[0 .. $ - 40 - fixture.accounts.wire.length] ~ little(wire.length) ~ wire ~ key(42);
}

size_t[] toolOffsets(ref const ToolFixture fixture)
{
    size_t[] result;
    size_t at = 8;
    foreach (data; fixture.accounts.data)
    {
        result ~= at + 88;
        at += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    }
    return result;
}

ToolCase[] toolCases()
{
    ToolCase[] cases;
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
        foreach (agent; [false, true])
            foreach (sample; 0 .. 2)
                cases ~= ToolCase("typed readonly call", toolFixture(sample, kind, agent), 0);
    const allTypes = fixedSample([1, 2, 3, 4, 5, 6, 7]);
    foreach (agent; [false, true])
        cases ~= ToolCase("all fixed-width types", toolFixtureWith(allTypes,
                new ubyte[allTypes.argumentBytes], 3, agent), 0);
    const large = fixedSample([7, 7, 7, 7, 7, 7, 7, 5, 5, 5], false);
    cases ~= ToolCase("maximum agent instruction", toolFixtureWith(large, new ubyte[248], 3, true), 0);
    const walletMax = fixedSample([7, 7, 7, 7, 7, 7, 7, 5, 5, 5, 4, 3, 2], false);
    cases ~= ToolCase("maximum wallet instruction", toolFixtureWith(walletMax, new ubyte[255]), 0);
    cases ~= ToolCase("dispatch prefix exceeds instruction cap",
            toolFixtureWith(walletMax, new ubyte[255], 3, true), 860);
    foreach (literal; [false, true])
    {
        const accounts = accountSample(4, literal);
        cases ~= ToolCase("four readonly accounts", toolFixtureWith(accounts, null), 0);
    }
    const literal = accountSample(1, true);
    auto changedLiteral = toolFixtureWith(literal, null);
    changedLiteral.snapshot[536] ^= 1;
    cases ~= ToolCase("literal binding substitution", changedLiteral, 865);
    foreach (sample; 2 .. capabilitySamples().length)
        cases ~= ToolCase("requires adapter", toolFixture(sample), 863);
    foreach (at; [144, 208, 240])
    {
        auto f = toolFixture();
        f.snapshot[at] ^= 2;
        cases ~= ToolCase("snapshot identity substitution", f, 861);
    }
    foreach (at; [272, 472])
    {
        auto f = toolFixture();
        f.snapshot[at] ^= 2;
        cases ~= ToolCase("snapshot policy substitution", f, 862);
    }
    foreach (agent; [false, true])
    {
        auto f = toolFixture(0, 3, agent);
        f.snapshot[824] ^= 1;
        cases ~= ToolCase("selector mismatch", f, 864);
        f = toolFixture(0, 3, agent);
        f.snapshot[824 + f.arguments.length - 1] = 2;
        cases ~= ToolCase("noncanonical boolean", f, 864);
        f = toolFixture(0, 3, agent);
        writeLE(f.snapshot, 12, f.arguments.length + 1, 2);
        cases ~= ToolCase("trailing argument byte", f, 864);
    }
    auto wrongReturn = toolFixture();
    writeLE(wrongReturn.snapshot, 14, 9, 2);
    cases ~= ToolCase("wrong declared return length", wrongReturn, 868);
    auto expired = toolFixture();
    writeLE(expired.snapshot, 496, 1001, 8);
    cases ~= ToolCase("capability expiry", expired, 862);
    auto tooEarly = toolFixture();
    writeLE(tooEarly.snapshot, 480, 109, 8);
    cases ~= ToolCase("before inventory observation", tooEarly, 862);
    auto wrongCount = toolFixture(1);
    wrongCount.snapshot[11] = 0;
    wrongCount.snapshot[536 .. 824] = 0;
    cases ~= ToolCase("missing account", wrongCount, 865);
    foreach (offset; [64, 96, 160])
    {
        auto f = toolFixture(1);
        f.snapshot[536 .. 568] = f.core[offset .. offset + 32];
        cases ~= ToolCase("protected account role", f, 863);
    }
    foreach (flags; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        auto f = toolFixture(1);
        f.accounts.flags[f.inputIndex] = flags;
        cases ~= ToolCase("ambient authority on callee account", f, 865);
    }
    auto owner = toolFixture(1);
    owner.accounts.owners[owner.inputIndex] = key(72);
    cases ~= ToolCase("callee owner mismatch", owner, 865);
    auto missing = toolFixture(1);
    missing.accounts.keys[missing.inputIndex] = key(73);
    cases ~= ToolCase("callee key mismatch", missing, 865);
    auto code = toolFixture();
    code.accounts.data[1][100] ^= 1;
    cases ~= ToolCase("stale executable identity", code, 861);
    return cases;
}
