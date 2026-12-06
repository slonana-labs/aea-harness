/// Additional independent aggregate fixtures. No production-module imports.
module host.corpus;
import host.elf : little;
import std.bigint : BigInt;
import std.algorithm : sort, min, max;
import std.conv : to;
import std.digest : toHexString;
import std.string : toLower;

string generatedAggregate()
{
    struct Record
    {
        ubyte[32] id;
        ulong value;
    }

    uint seed = 0xaead2026;
    uint random()
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        return seed;
    }

    string result;
    foreach (test; 0 .. 128)
    {
        Record[] records;
        const count = 1 + random() % 8;
        ubyte[] input = [1, cast(ubyte)(test % 2), cast(ubyte) count];
        BigInt sum = BigInt(0);
        ulong low = ulong.max, high;
        foreach (n; 0 .. count)
        {
            Record r;
            foreach (ref b; r.id)
                b = cast(ubyte) random();
            r.id[0] = cast(ubyte) n;
            r.value = (cast(ulong) random() << 20) + random();
            records ~= r;
            input ~= r.id[];
            input ~= little(r.value);
            sum += BigInt(r.value);
            low = min(low, r.value);
            high = max(high, r.value);
        }
        records.sort!((a, b) => a.id[] < b.id[]);
        ubyte[] expected = input[0 .. 3].dup;
        foreach (r; records)
        {
            expected ~= r.id[];
            expected ~= little(r.value);
        }
        expected ~= little(sum.to!ulong);
        expected ~= little(low);
        expected ~= little(high);
        result ~= "d-generated-" ~ to!string(test) ~ "\t" ~ toHexString(input)
            .toLower ~ "\t0\t" ~ toHexString(expected).toLower ~ "\n";
    }
    return result;
}
