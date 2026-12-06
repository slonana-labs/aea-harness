module mcp_test;

import aea.mcp;
import host.elf : little;
import host.mcp_fixtures : fnv, names, opcodes;
import std.stdio : writeln;

private ubyte[1024] published;
private size_t length, calls;
private bool failReturn;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong size) nothrow @nogc
{
    assert(size > 0 && size <= published.length);
    published[0 .. cast(size_t) size] = data[0 .. cast(size_t) size];
    length = cast(size_t) size;
    ++calls;
    return failReturn ? 1 : 0;
}

int main()
{
    size_t checks;
    CommandView command;
    assert(!commandView(null, command));
    foreach (i, name; names)
    {
        const payload = little(12_345) ~ little(999);
        const wire = little(fnv(name)) ~ payload;
        assert(commandView(wire, command));
        assert(command.variant == opcodes[i]);
        const canonical = canonicalOpcode(opcodes[i]);
        assert(command.opcode == canonical);
        assert(command.wire[1 .. $] == payload);
        assert(command.wire.ptr == wire.ptr + 7);
        const wallet = [opcodes[i]] ~ payload;
        assert(commandView(wallet, command));
        assert(command.opcode == canonical && command.variant == opcodes[i]);
        assert(command.wire == wallet);
        ++checks;
    }
    foreach (hash; [fnv("tools/list"), fnv("tools/detail")])
        foreach (size_t count; 1 .. 11)
        {
            const wire = little(hash) ~ (hash == fnv("tools/detail") ? [cast(ubyte) 0] : []);
            calls = 0;
            assert(describe(wire, count) == 742 && calls == 0);
            ++checks;
        }
    foreach (size_t size; 0 .. 8)
    {
        calls = 0;
        assert(describe(little(fnv("tools/list"))[0 .. size], 0) == 740);
        assert(calls == 0);
        ++checks;
    }
    foreach (fail; [false, true])
    {
        failReturn = fail;
        foreach (opcode; opcodes)
        {
            calls = length = 0;
            assert(describe(little(fnv("tools/detail")) ~ [opcode], 0) == (fail ? 743 : 0));
            assert(calls == 1 && length > 0 && length <= 1024);
            ++checks;
        }
    }
    writeln("PASS ", checks, " MCP selection and publication checks");
    return 0;
}

private ubyte canonicalOpcode(ubyte opcode)
{
    switch (opcode)
    {
    case 0x30:
        return 0;
    case 0x31:
        return 3;
    case 0x32: .. case 0x3b:
        return 4;
    default:
        return opcode;
    }
}
