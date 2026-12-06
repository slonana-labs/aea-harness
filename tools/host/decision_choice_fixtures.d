/// Independent delegated menus, public admission envelopes and exact postimages.
module host.decision_choice_fixtures;

import host.capability_fixtures : capabilityAddress;
import host.creation_fixtures : address;
import host.decision_fixtures : adviceBytes, retainedBytes;
import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key;
import host.oracle_consume_fixtures : decisionPda;
import host.read_action_fixtures;
import host.tool_fixtures;
import std.conv : to;
import std.digest : toHexString;
import std.digest.sha : sha256Of;
import std.json : JSONValue;
import std.string : toLower;

string hex(const(ubyte)[] bytes)
{
    return toHexString(bytes).toLower;
}

/// Initial fixture policy consistently budgets the oracle lifecycle and readonly call.
ToolFixture choiceTool(ToolFixture tool)
{
    tool.core = tool.core.dup;
    tool.capability = tool.capability.dup;
    tool.snapshot = tool.snapshot.dup;
    writeLE(tool.core, 224, 2_000_000, 8);
    writeLE(tool.core, 232, 4_000_000, 8);
    auto fields = tool.core[216 .. 240] ~ tool.core[256 .. 280];
    const policy = sha256Of(domain("AEA-H2-HOTPOL1") ~ address(0) ~ fields);
    tool.core[304 .. 336] = policy[];
    tool.capability[128 .. 160] = policy[];
    tool.snapshot[272 .. 304] = policy[];
    return tool;
}

ubyte[] choiceManifest(ref const ToolFixture tool, const(ubyte)[] types,
        ubyte count = 1, ubyte selected = 0)
{
    auto bytes = new ubyte[128 + count * 608];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEACHO01";
    bytes[8] = 1;
    bytes[9] = count;
    bytes[16 .. 48] = address(0);
    bytes[48 .. 80] = tool.core[304 .. 336];
    bytes[80 .. 112] = key(91);
    writeLE(bytes, 112, 1, 8);
    writeLE(bytes, 120, 1, 8);
    foreach (i; 0 .. count)
    {
        auto entry = bytes[128 + i * 608 .. 128 + (i + 1) * 608];
        entry[0 .. 32] = i == selected ? tool.capability[320 .. 352] : key(cast(ubyte)(180 + i));
        entry[32 .. 64] = sha256Of(domain("AEA-H2-RESULT1") ~ tool.reply)[];
        writeLE(entry, 64, 200, 8);
        entry[72] = tool.snapshot[11];
        entry[73] = cast(ubyte) types.length;
        writeLE(entry, 74, tool.arguments[1 .. $].length, 2);
        entry[80 .. 80 + types.length] = types;
        entry[96 .. 95 + tool.arguments.length] = tool.arguments[1 .. $];
        foreach (j; 0 .. entry[72])
        {
            entry[352 + j * 64 .. 384 + j * 64] = tool.accounts.keys[tool.inputIndex + j];
            entry[384 + j * 64 .. 416 + j * 64] = tool.accounts.owners[tool.inputIndex + j];
        }
    }
    return bytes;
}

ubyte[] manifestHash(const(ubyte)[] menu)
{
    return sha256Of(domain("AEA-H2-CHOICES1") ~ key(42) ~ menu).dup;
}

ubyte[] choiceAdvice(ref const ToolFixture tool, const(ubyte)[] types, const(ubyte)[] menu)
{
    auto bytes = adviceBytes(2, types, tool.arguments[1 .. $]);
    writeLE(bytes, 8, 1, 8);
    writeLE(bytes, 16, 1, 8);
    bytes[24 .. 56] = manifestHash(menu);
    bytes[56 .. 88] = tool.capability[320 .. 352];
    return bytes;
}

string choiceAnswer(ref const ToolFixture tool, const(ubyte)[] types, const(ubyte)[] menu)
{
    static immutable names = ["", "bool", "u8", "u16", "u32", "u64", "i64", "pubkey"];
    static immutable widths = [0, 1, 1, 2, 4, 8, 8, 32];
    string args;
    size_t at = 1;
    foreach (type; types)
    {
        if (args.length)
            args ~= ",";
        const width = widths[type];
        string value;
        switch (type)
        {
        case 1:
            value = tool.arguments[at] ? "true" : "false";
            break;
        case 7:
            value = JSONValue(hex(tool.arguments[at .. at + 32])).toString;
            break;
        default:
            const number = readLE(tool.arguments, at, width);
            value = JSONValue(type == 6 ? to!string(cast(long) number) : to!string(number)).toString;
            break;
        }
        args ~= `{"type":"` ~ names[type] ~ `","value":` ~ value ~ `}`;
        at += width;
    }
    return `{"v":1,"request_nonce":"1","policy_epoch":"1","candidate_set_hash":"`
        ~ hex(manifestHash(
                menu)) ~ `","decision":"call","reason":"Bounded action","evidence":["`
        ~ hex(
                key(15)) ~ `"],"capability_id":"` ~ hex(tool.capability[320 .. 352]) ~ `","args":[` ~ args ~ `]}`;
}

/// Pure decoder tests use synthetic authenticated state, separately from public lifecycles.
ubyte[] choiceRecord(ref const ToolFixture tool, const(ubyte)[] types, const(ubyte)[] menu)
{
    auto bytes = retainedBytes(choiceAdvice(tool, types, menu));
    bytes[28 .. 60] = address(0);
    bytes[64 .. 96] = address(1);
    bytes[224 .. 256] = tool.core[304 .. 336];
    writeLE(bytes, 288, 1, 8);
    writeLE(bytes, 296, 1, 8);
    bytes[337] = 1;
    return bytes;
}

/// Core/action/receipts/treasury come from an actual archived inference invocation.
ReadFixture choiceAdmission(ToolFixture tool, const(ubyte)[] saved, const(size_t)[] offsets,
        const(ubyte)[] decision, const(ubyte)[] menu, ubyte selected = 0)
{
    ReadFixture f;
    f.tool = tool;
    f.bytes = little(8);
    foreach (i; 0 .. 4)
    {
        const at = offsets[i];
        const length = cast(size_t) readLE(saved, at - 8, 8);
        account(f, saved[at - 80 .. at - 48], saved[at - 48 .. at - 16],
                saved[at .. at + length], cast(ubyte)(i < 2 ? 2 : 0), readLE(saved, at - 16, 8));
    }
    account(f, capabilityAddress(), key(42), tool.capability);
    target(f);
    account(f, decisionPda(1), key(42), decision, 0, 80_640);
    auto wire = [cast(ubyte) 10, cast(ubyte) 1] ~ little(27 + menu.length, 2)
        ~ little(readLE(saved, offsets[0] + 20, 8)) ~ little(readLE(saved, offsets[1] + 20, 8))
        ~ little(1) ~ [selected] ~ little(menu.length, 2) ~ menu;
    seal(f, wire);
    return f;
}

ubyte[] admittedChoiceExpected(ref const ReadFixture f, const(ubyte)[] menu, ubyte selected)
{
    auto bytes = f.bytes.dup;
    const c = f.offsets[0], a = f.offsets[1];
    const sequence = readLE(bytes, c + 200, 8);
    const revision = readLE(bytes, a + 20, 8) + 1;
    const entry = menu[128 + selected * 608 .. 128 + (selected + 1) * 608];
    auto snapshot = f.tool.snapshot.dup;
    snapshot[304 .. 336] = menu[80 .. 112];
    snapshot[336 .. 368] = manifestHash(menu);
    snapshot[368 .. 400] = 0;
    enum tag = "AEA-H2-CHOICE-READ1";
    snapshot[368 .. 368 + tag.length] = cast(const(ubyte)[]) tag;
    snapshot[400 .. 432] = entry[32 .. 64];
    const d = f.offsets[7];
    snapshot[432 .. 464] = sha256Of(domain("AEA-H2-DECISION1") ~ key(42)
            ~ decisionPda(1) ~ bytes[d .. d + 1024])[];
    foreach (i, value; [sequence, 1UL, 151UL, 152UL, 200UL])
        writeLE(snapshot, 464 + i * 8, value, 8);
    writeLE(snapshot, 528, 200, 8);
    const digest = sha256Of(domain("AEA-H2-INTENT1") ~ key(42) ~ snapshot);
    writeLE(bytes, c + 20, readLE(bytes, c + 20, 8) + 1, 8);
    writeLE(bytes, c + 200, sequence + 1, 8);
    writeLE(bytes, c + 288, sequence, 8);
    bytes[c + 210] = 1;
    --bytes[c + 211];
    auto action = header(1440, 4, revision);
    auto journal = header(288, 2, revision);
    journal[64] = 1;
    foreach (i, value; [sequence, 1UL, 151UL, 152UL, 200UL])
        writeLE(journal, 72 + i * 8, value, 8);
    journal[144 .. 176] = digest[];
    journal[176 .. 208] = bytes[c + 304 .. c + 336];
    journal[208 .. 240] = f.tool.capability[320 .. 352];
    action[64 .. 352] = journal;
    action[352 .. $] = snapshot;
    bytes[a .. a + 1440] = action;
    return bytes;
}
