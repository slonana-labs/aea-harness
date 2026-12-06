module worker_mcp_test;

import aea.mcp;
import host.elf : little;
import std.json : parseJSON;
import std.stdio : writeln;
import std.string : indexOf;

private __gshared ubyte[1024] published;
private __gshared size_t length;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong size) nothrow @nogc
{
    assert(size <= published.length);
    published[0 .. cast(size_t) size] = data[0 .. cast(size_t) size];
    length = cast(size_t) size;
    return 0;
}

int main()
{
    assert(toolNames.length == 30);
    assert(indexDocument!().length <= 1024);
    const prepare = parseJSON(detailDocument!0x10)["tools"][0];
    const execute = parseJSON(detailDocument!0x11)["tools"][0];
    assert(prepare["n"].str == "prepare_worker" && execute["n"].str == "execute_worker");
    const fields = prepare["p"].object;
    foreach (name; [
        "core_w", "action_w", "receipts_r", "kernel_r", "programdata_r",
        "treasury_r", "job_r", "worker_r", "admin_s", "terms_hash"
    ])
        assert(fields[name].str == "pubkey");
    foreach (name; ["job_revision", "deadline", "minimum_profit", "maximum_cost", "minimum_slack"])
        assert(fields[name].str == "u64");
    assert(fields["minimum_margin_bps"].str == "u16" && fields["reserved_zero"].str == "u16");
    ptrdiff_t previous = -1;
    foreach (name; [
        "core_revision", "action_revision", "job_revision", "deadline",
        "minimum_profit", "maximum_cost", "minimum_slack", "minimum_margin_bps", "reserved_zero",
        "terms_hash"
    ])
    {
        const at = detailDocument!0x10.indexOf(`"` ~ name ~ `":`);
        assert(at > previous);
        previous = at;
    }
    foreach (name; [
        "core_w", "action_w", "treasury_w", "kernel_r", "programdata_r", "job_w", "worker_r"
    ])
        assert(execute["p"][name].str == "pubkey");
    foreach (ubyte opcode; [0x10, 0x11])
    {
        const name = opcode == 0x10 ? "prepare_worker" : "execute_worker";
        const payload = new ubyte[opcode == 0x10 ? 95 : 19];
        foreach (wire; [[opcode] ~ payload, little(nameSelector(name)) ~ payload])
        {
            CommandView selected;
            assert(commandView(wire, selected) && selected.opcode == opcode);
            assert(selected.wire.length == payload.length + 1 && selected.wire[1 .. $] == payload);
        }
        assert(describe(little(toolsDetail) ~ opcode, 0) == 0);
        assert(length <= 1024);
        assert(parseJSON(cast(string) published[0 .. length])["tools"][0]["n"].str == name);
    }
    writeln("PASS worker MCP wire fields and selectors; list=", indexDocument!().length,
            ", prepare=", detailDocument!0x10.length, ", execute=", detailDocument!0x11.length, " bytes");
    return 0;
}
