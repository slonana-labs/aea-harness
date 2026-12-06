module vm_test;
import host.vm;
import host.elf;
import std.exception : assertThrown;
import std.stdio : writeln;
import std.file : read;

ubyte[] ins(ubyte op, ubyte dst = 0, ubyte src = 0, short off = 0, int imm = 0)
{
    return [op, cast(ubyte)(dst | (src << 4))] ~ little(cast(ushort) off, 2) ~ little(cast(uint) imm, 4);
}

ElfImage program(ubyte[] bytes)
{
    ElfImage i;
    i.bytes = bytes;
    i.text.size = bytes.length;
    i.starts.length = bytes.length / 8;
    i.starts[] = true;
    for (size_t p; p < bytes.length; p += 8)
        if (bytes[p] == 0x18)
        {
            i.starts[p / 8 + 1] = false;
            p += 8;
        }
    return i;
}

ulong run(ubyte[] code)
{
    auto i = program(code ~ ins(0x95));
    return execute(i, [], false, 0).status;
}

int main()
{
    // Signed and unsigned branches must disagree at the sign boundary. Check
    // both register and immediate forms against explicit expected outcomes.
    foreach (pair; [
            [0x15, 0], [0x25, 1], [0x35, 1], [0x45, 1], [0x55, 1],
            [0x65, 0], [0x75, 0], [0xa5, 0], [0xb5, 0], [0xc5, 1], [0xd5, 1]
        ])
        foreach (registerOperand; [false, true])
        {
            const opcode = cast(ubyte)(pair[0] | (registerOperand ? 8 : 0));
            auto branch = ins(0xb7, 1, 0, 0, -1) ~ ins(0xb7, 2, 0, 0, 1)
                ~ ins(opcode, 1, registerOperand ? 2 : 0, 1, registerOperand ? 0 : 1)
                ~ ins(0xb7, 0, 0, 0, 1);
            assert(run(branch) == (pair[1] ? 0 : 1), "signed/unsigned branch semantics");
        }
    foreach (width; [0, 8, 15, 17, 31, 33, 63, 65])
        assertThrown!Exception(run(ins(0xdc, 0, 0, 0, width)));
    foreach (offset; [size_t.max, 9UL])
    {
        auto buffer = new ubyte[8];
        assertThrown!Exception(readLE(buffer, offset, 1));
        assertThrown!Exception(writeLE(buffer, offset, 0, 1));
    }
    assert(run(ins(0xb4, 0, 0, 0, -1)) == uint.max); // MOV32 zero extends
    assert(run(ins(0x04, 0, 0, 0, -1)) == ulong.max); // ADD32 sign extends on v0
    assert(run(ins(0x14, 0, 0, 0, 1)) == ulong.max);
    assert(run(ins(0xb4, 0, 0, 0, -1) ~ ins(0x24, 0, 0, 0, 1)) == ulong.max);
    assert(run(ins(0xb4, 0, 0, 0, -1) ~ ins(0xc4, 0, 0, 0, 1)) == uint.max);
    assert(run(ins(0xb7, 0, 0, 0, -1) ~ ins(0x77, 0, 0, 0, 63)) == 1);
    assert(run(ins(0xb7, 0, 0, 0, -1) ~ ins(0xc7, 0, 0, 0, 63)) == ulong.max);
    assert(run(ins(0xb7, 0, 0, 0, 0x1234) ~ ins(0xdc, 0, 0, 0, 16)) == 0x3412);
    assertThrown!Exception(run(ins(0x37, 0, 0, 0, 0)));
    assertThrown!Exception(run(ins(0xb7, 10, 0, 0, 0)));
    // Every memory width dispatches consistently for immediate/register stores
    // and loads. Unsupported instruction classes and addressing modes reject.
    foreach (width, mask; [0UL, 8UL, 16UL, 24UL])
    {
        enum ulong[4] values = [uint.max, ushort.max, ubyte.max, ulong.max];
        const load = cast(ubyte)(0x61 | mask);
        foreach (store; [cast(ubyte)(0x62 | mask), cast(ubyte)(0x63 | mask)])
        {
            auto memoryProgram = program(ins(0xb7, 2, 0, 0, -1)
                    ~ ins(store, 1, 2, 0, -1) ~ ins(load, 0, 1) ~ ins(0x95));
            assert(execute(memoryProgram, new ubyte[8], true, 0).status == values[width]);
        }
    }
    foreach (opcode; [0x00, 0x01, 0x02, 0x03, 0x06])
        assertThrown!Exception(run(ins(cast(ubyte) opcode)));
    // Call/return, caller-saved versus callee-saved, and bounded stack memory.
    auto code = ins(0xb7, 6, 0, 0, 77) ~ ins(0x85, 0, 1, 0, 2) ~ ins(0xbf, 0,
            6) ~ ins(0x95) ~ ins(0xb7, 6, 0, 0, 99) ~ ins(0x95);
    auto i = program(code);
    assert(execute(i, [], false, 0).status == 77);
    i = program(ins(0x79, 0, 10, 0) ~ ins(0x95)); // r10 itself is a stack gap
    assertThrown!Exception(execute(i, [], false, 0));
    i = program(ins(0x05, 0, 0, -1));
    assertThrown!Exception(execute(i, [], false, 0, 10));
    i = program(ins(0x72, 1, 0, 0, 1) ~ ins(0x95));
    assertThrown!Exception(execute(i, [cast(ubyte) 0], false, 0));
    assert(execute(i, [cast(ubyte) 0], true, 0).input == [1]);
    i = program(ins(0x05, 0, 0, 1) ~ ins(0x18) ~ ins(0) ~ ins(0x95));
    assertThrown!Exception(execute(i, [], false, 0));
    // Real ELF controls: architecture, import identity and executable writability.
    auto bytes = cast(ubyte[]) read("build/sbf/aggregate_entry.so");
    auto bad = bytes.dup;
    writeLE(bad, 18, 247, 2);
    assertThrown!Exception(inspectElf(bad));
    auto image = inspectElf(bytes);
    bad = bytes.dup;
    foreach (s; image.sections)
        if (s.name == ".dynstr")
        {
            foreach (p; s.offset .. s.offset + s.size - 19)
                if (cast(char[]) bad[p .. p + 19] == "sol_set_return_data")
                    bad[p] = 'x';
        }
    assertThrown!Exception(inspectElf(bad));
    bad = bytes.dup;
    const table = readLE(bytes, 40, 8);
    foreach (n, s; image.sections)
        if (s.name == ".text")
            writeLE(bad, cast(size_t) table + n * 64 + 8, s.flags | 1, 8);
    assertThrown!Exception(inspectElf(bad));
    writeln("PASS D VM semantic vectors, memory faults, budget and ELF rejection controls");
    return 0;
}
