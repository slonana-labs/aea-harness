module aggregate_test;
import aea.aggregate;
import std.file : readText;
import std.string : split, splitLines;
import std.conv : to;
import std.stdio : writeln;

ubyte[] unhex(string text)
{
    if (text == "-")
        return [];
    assert(text.length % 2 == 0);
    auto result = new ubyte[text.length / 2];
    foreach (size_t i; 0 .. result.length)
        result[i] = to!ubyte(text[2 * i .. 2 * i + 2], 16);
    return result;
}

void main(string[] args)
{
    assert(args.length == 2);
    size_t cases;
    size_t mutations;
    foreach (line; readText(args[1]).splitLines)
    {
        const fields = line.split("\t");
        assert(fields.length == 4);
        auto input = unhex(fields[1]);
        const expectedStatus = cast(Status) to!ulong(fields[2]);
        const expected = unhex(fields[3]);
        ubyte[maxOutputBytes + 2] storage;
        storage[] = 0xa5;
        size_t written = 999;
        const status = aggregate(input, storage[1 .. $ - 1], written);
        assert(status == expectedStatus, fields[0]);
        assert(storage[0] == 0xa5 && storage[$ - 1] == 0xa5, "guard bytes");
        if (status == Status.ok)
        {
            assert(written == expected.length, fields[0]);
            assert(storage[1 .. 1 + written] == expected, fields[0]);
            foreach (b; storage[1 + written .. $])
                assert(b == 0xa5);
            assert(accepts(input, expected), fields[0]);
            assert(!accepts(input, expected[0 .. $ - 1]));
            assert(!accepts(input, expected ~ cast(ubyte) 0));
            // Overlap at either offset, as well as exact in-place operation.
            foreach (size_t offset; 0 .. 3)
            {
                ubyte[maxOutputBytes + 4] overlap;
                const size_t sourceOffset = offset == 2 ? 1 : 0;
                const size_t targetOffset = offset == 1 ? 1 : 0;
                overlap[sourceOffset .. sourceOffset + input.length] = input[];
                size_t size;
                assert(aggregate(overlap[sourceOffset .. sourceOffset + input.length],
                        overlap[targetOffset .. targetOffset + maxOutputBytes], size) == Status.ok);
                assert(overlap[targetOffset .. targetOffset + size] == expected);
            }
            foreach (size_t length; 0 .. expected.length)
            {
                storage[] = 0xa5;
                written = 999;
                assert(aggregate(input, storage[0 .. length], written) == Status.shortOutput);
                assert(written == 0);
                foreach (b; storage[])
                    assert(b == 0xa5);
            }
            if (fields[0] == "reference" || fields[0] == "maximum-payload")
            {
                foreach (size_t i; 0 .. expected.length)
                {
                    auto changed = expected.dup;
                    changed[i] ^= 1;
                    assert(!accepts(input, changed), "changed byte accepted");
                    ++mutations;
                }
            }
        }
        else
        {
            assert(written == 0);
            foreach (b; storage[])
                assert(b == 0xa5, "failure changed output");
            assert(!accepts(input, expected));
        }
        ++cases;
    }
    writeln("PASS ", cases, " independent fixtures; ", mutations,
            " output mutations; exact/truncated output, guard bytes and overlapping buffers");
}
