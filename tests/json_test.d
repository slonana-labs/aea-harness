module json_test;

import aea.json;
import aea.slonad;
import host.json_fixtures;
import probes.json_entry : query;
import aea.mcp : indexDocument, detailDocument, toolOpcodes;
import std.conv : to;
import std.array : replicate;
import std.stdio : writeln;

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "native parser tests never publish return data");
}

private size_t accessors()
{
    auto input = cast(ubyte[]) `{"outer":{"fee":7},"fee":8,"name":"x\u0080"}`.dup;
    Result!JsonView result;
    parseJson(input, result);
    size_t checks;
    result.match!((SlonError error) { assert(false, to!string(error.detail)); }, (ref const JsonView view) {
        size_t outer, fee, name;
        assert(member(view, 0, "outer", outer) == JsonStatus.ok);
        assert(member(view, outer, "fee", fee) == JsonStatus.ok);
        ulong amount;
        assert(unsignedNumber(view, fee, amount) == JsonStatus.ok && amount == 7);
        assert(member(view, 0, "fee", fee) == JsonStatus.ok);
        assert(unsignedNumber(view, fee, amount) == JsonStatus.ok && amount == 8);
        assert(member(view, 0, "name", name) == JsonStatus.ok);
        foreach (size_t capacity; 0 .. 4)
        {
            ubyte[8] destination;
            destination[] = 165;
            size_t written = 99;
            const status = stringValue(view, name, destination[2 .. 2 + capacity], written);
            if (capacity < 3)
            {
                assert(status == JsonStatus.shortOutput && written == 0);
                foreach (b; destination)
                    assert(b == 165);
            }
            else
            {
                assert(status == JsonStatus.ok && written == 3);
                assert(destination[2 .. 5] == [cast(ubyte) 'x', 0xc2, 0x80]);
                assert(destination[0] == 165 && destination[1] == 165 && destination[5] == 165);
            }
            ++checks;
        }
        size_t written;
        const before = input.dup;
        assert(stringValue(view, name, input, written) == JsonStatus.overlap);
        assert(written == 0 && input == before);
        amount = 99;
        assert(unsignedNumber(view, size_t.max, amount) == JsonStatus.type && amount == 0);
        JsonNode node;
        assert(!view.node(view.count, node));
        assert(member(view, 0, "absent", name) == JsonStatus.missing && name == size_t.max);
        checks += 5;
    });
    // Failed parsing must replace a prior success, not leave a usable old tape.
    parseJson(cast(const(ubyte)[]) "{", result);
    assert(result.match!((SlonError e) => e.detail == 760, (ref const JsonView v) => false));
    return checks + 1;
}

private string[] descriptions()
{
    string[] values = [indexDocument!()];
    static foreach (opcode; toolOpcodes)
        values ~= detailDocument!opcode;
    return values;
}

private size_t tokenBoundaries()
{
    static assert((Result!JsonView).sizeof <= 1024);
    Result!JsonView parsed;
    foreach (count; 160 .. 164)
    {
        const text = "[" ~ "0,".replicate(count - 2) ~ "7]";
        parseJson(cast(const(ubyte)[]) text, parsed);
        parsed.match!((SlonError error) { assert(false, to!string(error.detail)); },
                (ref const JsonView view) {
            JsonNode root, last;
            assert(view.count == count && view.node(0, root));
            assert(root.next == count && root.parent == 255 && root.end == text.length);
            assert(view.node(count - 1, last));
            assert(last.next == count && last.parent == 0 && last.kind == JsonKind.number);
            ulong value;
            assert(unsignedNumber(view, count - 1, value) == JsonStatus.ok && value == 7);
            assert(!view.node(count, last));
        });
    }
    const excess = "[" ~ "0,".replicate(162) ~ "0]";
    parseJson(cast(const(ubyte)[]) excess, parsed);
    assert(parsed.match!((SlonError error) => error.detail == JsonStatus.limit,
            (ref const JsonView view) => false));
    return 5;
}

private size_t catalog()
{
    Result!JsonView parsed;
    enum text = indexDocument!();
    assert(text.length <= jsonBytes);
    parseJson(cast(const(ubyte)[]) text, parsed);
    parsed.match!((SlonError error) { assert(false, to!string(error.detail)); },
            (ref const JsonView view) {
        // Canonical index fields and each {n,d} entry remain represented.
        assert(view.count == 11 + 5 * toolOpcodes.length);
        size_t index;
        assert(member(view, 0, "tools", index) == JsonStatus.ok);
        JsonNode tools;
        assert(view.node(index, tools) && tools.kind == JsonKind.array);
        size_t at = index + 1, count;
        while (at < tools.next)
        {
            JsonNode tool;
            assert(view.node(at, tool) && tool.kind == JsonKind.object);
            assert(member(view, at, "n", index) == JsonStatus.ok);
            assert(member(view, at, "d", index) == JsonStatus.ok);
            at = tool.next;
            ++count;
        }
        assert(count == toolOpcodes.length);
    });
    return 1;
}

int main()
{
    size_t checks;
    Result!JsonView result;
    foreach (test; jsonCases())
    {
        const before = test.input.dup;
        parseJson(test.input, result);
        ubyte[1024] output;
        output[] = 165;
        size_t written;
        const status = result.match!((SlonError error) => error.detail,
                (ref const JsonView view) => query(view, test.mode, output[], written));
        assert(status == test.status, test.name ~ ": status " ~ to!string(status));
        assert(output[0 .. written] == test.output, test.name ~ ": output");
        foreach (b; output[written .. $])
            assert(b == 165, test.name ~ ": output tail");
        assert(test.input == before, test.name ~ ": input unchanged");
        ++checks;
    }
    checks += accessors() + tokenBoundaries() + catalog();
    foreach (text; descriptions())
    {
        parseJson(cast(const(ubyte)[]) text, result);
        assert(result.match!((SlonError e) => e.detail,
                (ref const JsonView v) => v.count > 0 ? 0UL : 760UL) == 0, text);
        ++checks;
    }
    writeln("PASS ", checks, " bounded JSON checks; syntax, Unicode, duplicate keys and exact integers");
    return 0;
}
