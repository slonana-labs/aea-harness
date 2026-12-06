/// Independent public action wires and durable postimages. No production imports.
module host.read_action_fixtures;

import host.capability_fixtures;
import host.creation_fixtures : address;
import host.executable_fixtures : key;
import host.elf : little, readLE, writeLE;
import host.tool_fixtures;
import std.digest.sha : sha256Of;

struct ReadFixture
{
    ToolFixture tool;
    ubyte[] bytes;
    size_t[] offsets;
    size_t instruction;
    bool executing;
}

ubyte[] domain(string name)
{
    auto bytes = new ubyte[16];
    bytes[0 .. name.length] = cast(const(ubyte)[]) name;
    return bytes;
}

ubyte[] header(size_t length, ubyte kind, ulong revision)
{
    auto bytes = new ubyte[length];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = kind;
    bytes[12] = 64;
    writeLE(bytes, 16, length - 64, 4);
    writeLE(bytes, 20, revision, 8);
    bytes[28 .. 60] = address(0);
    return bytes;
}

ubyte[] emptyAction()
{
    auto action = header(1440, 4, 1);
    action[64 .. 352] = header(288, 2, 1);
    return action;
}

package(host) void account(ref ReadFixture f, const(ubyte)[] key, const(ubyte)[] owner,
        const(ubyte)[] data, ubyte flags = 0, ulong balance = 2_000_000)
{
    const at = f.bytes.length;
    f.offsets ~= at + 88;
    f.bytes.length += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    f.bytes[at] = 255;
    f.bytes[at + 1] = flags & 1;
    f.bytes[at + 2] = (flags >> 1) & 1;
    f.bytes[at + 3] = (flags >> 2) & 1;
    f.bytes[at + 8 .. at + 40] = key;
    f.bytes[at + 40 .. at + 72] = owner;
    writeLE(f.bytes, at + 72, balance, 8);
    writeLE(f.bytes, at + 80, data.length, 8);
    f.bytes[at + 88 .. at + 88 + data.length] = data;
}

private void duplicate(ref ReadFixture f, ubyte canonical)
{
    f.offsets ~= f.offsets[canonical];
    f.bytes ~= [canonical] ~ new ubyte[7];
}

package(host) void target(ref ReadFixture f)
{
    const index = f.executing ? 3 : 5;
    ref const t = f.tool;
    account(f, t.accounts.keys[0], t.accounts.owners[0], t.accounts.data[0], 4, 777);
    if (t.inputIndex == 2)
        account(f, t.accounts.keys[1], t.accounts.owners[1], t.accounts.data[1], 0, 777);
    else
        duplicate(f, cast(ubyte) index);
}

package(host) void seal(ref ReadFixture f, const(ubyte)[] wire)
{
    f.instruction = f.bytes.length + 8;
    f.bytes ~= little(wire.length) ~ wire ~ key(42);
}

ReadFixture prepareFixture(ToolFixture tool)
{
    ReadFixture f;
    f.tool = tool;
    f.bytes = little(8);
    account(f, address(0), key(42), tool.core, 2);
    account(f, address(1), key(42), emptyAction(), 2);
    account(f, address(2), key(42), header(9136, 5, 1));
    account(f, address(3), key(0), null);
    account(f, capabilityAddress(), key(42), tool.capability);
    target(f);
    // A controller PDA may have a non-System owner. The runtime supplies its signature.
    account(f, tool.core[64 .. 96], key(55), null, 1);
    const hash = sha256Of(domain("AEA-H2-RESULT1") ~ tool.reply);
    ubyte[] bindings;
    foreach (i; 0 .. tool.snapshot[11])
        bindings ~= tool.accounts.keys[tool.inputIndex + i] ~ tool.accounts.owners[tool.inputIndex + i];
    ubyte[] wire = [5, 1];
    wire ~= little(68 + tool.arguments.length + bindings.length, 2)
        ~ little(2) ~ little(1) ~ little(
                1) ~ little(120) ~ hash[]
        ~ little(tool.arguments.length, 2) ~ [tool.snapshot[11], cast(ubyte) 0] ~ tool.arguments ~ bindings;
    seal(f, wire);
    return f;
}

ubyte[] preparedExpected(ref const ReadFixture f)
{
    auto bytes = f.bytes.dup;
    auto snapshot = f.tool.snapshot.dup;
    snapshot[368 .. 400] = 0;
    const tag = cast(const(ubyte)[]) "AEA-H2-EXACT-RETURN1";
    snapshot[368 .. 368 + tag.length] = tag;
    snapshot[400 .. 432] = bytes[f.instruction + 36 .. f.instruction + 68];
    const digest = sha256Of(domain("AEA-H2-INTENT1") ~ key(42) ~ snapshot);
    auto core = bytes[f.offsets[0] .. f.offsets[0] + 352];
    writeLE(core, 20, 3, 8);
    writeLE(core, 200, 2, 8);
    core[210] = 1;
    --core[211];
    writeLE(core, 288, 1, 8);
    auto action = header(1440, 4, 2);
    auto journal = header(288, 2, 2);
    journal[64] = 1;
    foreach (i, value; [1UL, 1, 110, 111, 120])
        writeLE(journal, 72 + i * 8, value, 8);
    journal[144 .. 176] = digest[];
    journal[176 .. 208] = core[304 .. 336];
    journal[208 .. 240] = f.tool.capability[320 .. 352];
    action[64 .. 352] = journal;
    action[352 .. $] = snapshot;
    bytes[f.offsets[1] .. f.offsets[1] + 1440] = action;
    return bytes;
}

/// Builds the next transaction from actual account bytes returned by the prior VM run.
ReadFixture executeFixture(ref ReadFixture prepared, const(ubyte)[] actual)
{
    ReadFixture f;
    f.tool = prepared.tool;
    f.executing = true;
    f.bytes = little(9);
    foreach (i; 0 .. 2)
    {
        const length = i == 0 ? 352 : 1440;
        account(f, address(i), key(42), actual[prepared.offsets[i] .. prepared.offsets[i] + length], 2);
    }
    account(f, capabilityAddress(), key(42), f.tool.capability);
    target(f);
    foreach (i; 0 .. 4)
    {
        const index = f.tool.inputIndex + i;
        if (i < f.tool.snapshot[11])
            account(f, f.tool.accounts.keys[index], f.tool.accounts.owners[index], f.tool.accounts
                    .data[index], 0, 777);
        else
            duplicate(f, 3);
    }
    ubyte[] prefix = [6, 1, 24, 0];
    seal(f, prefix ~ little(readLE(actual, prepared.offsets[0] + 20, 8))
            ~ little(readLE(actual, prepared.offsets[1] + 20, 8)) ~ little(1));
    return f;
}

ubyte[] completedExpected(ref const ReadFixture f, ulong slot = 111)
{
    auto bytes = f.bytes.dup;
    const c = f.offsets[0], a = f.offsets[1], j = a + 64;
    writeLE(bytes, c + 20, readLE(bytes, c + 20, 8) + 1, 8);
    bytes[c + 210] = 2;
    writeLE(bytes, a + 20, readLE(bytes, a + 20, 8) + 1, 8);
    writeLE(bytes, j + 20, readLE(bytes, j + 20, 8) + 1, 8);
    bytes[j + 64] = 2;
    bytes[j + 272] = 1;
    writeLE(bytes, j + 280, slot, 8);
    const result = sha256Of(domain("AEA-H2-RESULT1") ~ f.tool.reply);
    const completion = sha256Of(domain("AEA-H2-DONE1") ~ bytes[j + 144 .. j + 176] ~ little(slot) ~ result[]);
    bytes[j + 240 .. j + 272] = completion[];
    return bytes;
}

ReadFixture maintenanceFixture(ref ReadFixture previous, const(ubyte)[] actual, ubyte opcode)
{
    ReadFixture f;
    f.tool = previous.tool;
    f.bytes = little(4);
    foreach (i; 0 .. 2)
    {
        const length = i == 0 ? 352 : 1440;
        account(f, address(i), key(42), actual[previous.offsets[i] .. previous.offsets[i] + length], 2);
    }
    account(f, address(2), key(42), header(9136, 5, 1), 2);
    account(f, address(3), key(0), null);
    ubyte[] prefix = [opcode, 1, 16, 0];
    seal(f, prefix ~ little(readLE(actual, previous.offsets[0] + 20, 8))
            ~ little(readLE(actual, previous.offsets[1] + 20, 8)));
    return f;
}

ubyte[] archivedExpected(ref const ReadFixture f)
{
    auto bytes = f.bytes.dup;
    const c = f.offsets[0], a = f.offsets[1], r = f.offsets[2];
    auto receipt = bytes[r .. r + 9136];
    writeLE(receipt, 20, 2, 8);
    writeLE(receipt, 64, 1, 8);
    writeLE(receipt, 72, 1, 8);
    receipt[112 .. 1552] = bytes[a .. a + 1440];
    const hash = sha256Of(domain("AEA-H2-RECEIPT2") ~ key(42) ~ address(2) ~ little(0)
            ~ bytes[a .. a + 1440] ~ key(0));
    receipt[80 .. 112] = hash[];
    receipt[1584 .. 1616] = hash[];
    writeLE(bytes, c + 20, readLE(bytes, c + 20, 8) + 1, 8);
    bytes[c + 210] = 0;
    writeLE(bytes, c + 288, 0, 8);
    writeLE(bytes, c + 296, 1, 8);
    const revision = readLE(bytes, a + 20, 8) + 1;
    bytes[a .. a + 1440] = header(1440, 4, revision);
    bytes[a + 64 .. a + 352] = header(288, 2, revision);
    return bytes;
}
