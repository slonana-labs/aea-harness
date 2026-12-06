module json_test;

import aea.json;
import aea.slonad;
import host.json_fixtures;
import probes.json_entry : query;
import aea.mcp : indexDocument, detailDocument, toolOpcodes;
import std.conv : to;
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
    checks += accessors();
    foreach (text; descriptions())
    {
        parseJson(cast(const(ubyte)[]) text, result);
        assert(result.match!((SlonError e) => e.detail,
                (ref const JsonView v) => v.count > 0 ? 0UL : 760UL) == 0);
        ++checks;
    }
    writeln("PASS ", checks, " bounded JSON checks; syntax, Unicode, duplicate keys and exact integers");
    return 0;
}
