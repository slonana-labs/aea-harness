/// Independent strict-JSON cases. No production parser or schema imports.
module host.json_fixtures;

import host.elf : little;
import std.array : replicate;
import std.conv : to;
import std.string : format;

struct JsonCase
{
    string name;
    ubyte mode;
    ubyte[] input;
    ulong status;
    ubyte[] output;
}

private JsonCase item(string text, ulong status, ubyte mode = 0, ubyte[] output = null)
{
    return JsonCase(text, mode, cast(ubyte[]) text.dup, status, output);
}

private JsonCase summary(string text, ubyte kind, size_t nodes, size_t span = 0)
{
    return item(text, 0, 0, [kind] ~ little(nodes, 2) ~ little(span ? span : text.length, 2));
}

private JsonCase[] numbers()
{
    JsonCase[] cases;
    foreach (text; ["0", "-0", "1", "-1", "123", "1.0", "-0.25", "1e99", "1E+2", "1e-2"])
        cases ~= summary(text, 5, 1);
    foreach (text; ["+1", "01", "-01", ".1", "1.", "1e", "1e+", "--1", "NaN", "Infinity", "0x10"])
        cases ~= item(text, 760);
    foreach (ulong n; [
        0UL, 1UL, 9UL, 10UL, 255UL, 65_535UL, 4_294_967_295UL,
        9_007_199_254_740_993UL, ulong.max
    ])
        cases ~= item(to!string(n), 0, 1, little(n));
    foreach (long n; [long.min, -1L, 0L, 1L, long.max])
        cases ~= item(to!string(n), 0, 2, little(cast(ulong) n));
    foreach (text; ["1.0", "1e0", "-0.0", "\"1\"", "null", "true"])
        foreach (mode; [cast(ubyte) 1, cast(ubyte) 2])
            cases ~= item(text, 764, mode);
    cases ~= item("-0", 764, 1);
    cases ~= item("-1", 764, 1);
    cases ~= item("-0", 0, 2, little(0));
    cases ~= item("18446744073709551616", 765, 1);
    cases ~= item("9223372036854775808", 765, 2);
    cases ~= item("-9223372036854775809", 765, 2);
    cases ~= summary("9".replicate(1024), 5, 1);
    cases ~= item("9".replicate(1024), 765, 1);
    return cases;
}

private JsonCase[] strings()
{
    JsonCase[] cases;
    cases ~= item(`""`, 0, 3, []);
    cases ~= item(`"a\"b\\c\/d\b\f\n\r\t"`, 0, 3,
            cast(ubyte[]) "a\"b\\c/d\b\f\n\r\t".dup);
    cases ~= item(`"\u0000\u007f\u0080\u07ff\u0800\uffff"`, 0, 3,
            [0, 127, 0xc2, 0x80, 0xdf, 0xbf, 0xe0, 0xa0, 0x80, 0xef, 0xbf, 0xbf]);
    cases ~= item(`"\uD800\uDC00\uDBFF\uDFFF"`, 0, 3,
            [0xf0, 0x90, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf]);
    cases ~= item(`"` ~ `\u0061`.replicate(170) ~ `"`, 0, 3,
            cast(ubyte[]) "a".replicate(170));
    cases ~= item(`"` ~ `\ud83d\ude00`.replicate(85) ~ `"`, 0, 3,
            cast(ubyte[]) "😀".replicate(85));
    foreach (text; [
        `"\ud800"`, `"\udfff"`, `"\ud800\u0000"`, `"\u000g"`,
        `"\x20"`, `"\a"`, `"\U0000"`
    ])
        cases ~= item(text, 761);
    foreach (value; 0 .. 256)
    {
        if (value == '"' || value == '\\')
            continue;
        auto input = [cast(ubyte) '"', cast(ubyte) value, cast(ubyte) '"'];
        const valid = value >= 0x20 && value < 0x80;
        cases ~= JsonCase("single string byte " ~ to!string(value), 3, input,
                valid ? 0 : 761, valid ? [cast(ubyte) value] : null);
    }
    ubyte[][] invalid = [
        [0xc0, 0xaf], [0xc1, 0xbf], [0xe0, 0x80, 0x80], [0xed, 0xa0, 0x80],
        [0xf0, 0x80, 0x80, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xf5, 0x80, 0x80, 0x80],
        [0xff], [0xc2], [0xe0, 0xa0], [0xf0, 0x90, 0x80], [0xc2, 0x20], [0xe2, 0x28, 0xa1]
    ];
    foreach (bytes; invalid)
        cases ~= JsonCase("invalid UTF-8 sequence", 0, [cast(ubyte) '"'] ~ bytes ~
                [cast(ubyte) '"'], 761);
    ubyte[][] valid = [
        [0xc2, 0x80], [0xdf, 0xbf], [0xe0, 0xa0, 0x80], [0xed, 0x9f, 0xbf],
        [0xee, 0x80, 0x80], [0xef, 0xbf, 0xbf], [0xf0, 0x90, 0x80, 0x80], [0xf4, 0x8f, 0xbf, 0xbf]
    ];
    foreach (bytes; valid)
        cases ~= JsonCase("UTF-8 boundary", 3, [cast(ubyte) '"'] ~ bytes ~ [cast(ubyte) '"'], 0, bytes);
    return cases;
}

private JsonCase[] objects()
{
    JsonCase[] cases;
    cases ~= summary(`{}`, 1, 1);
    cases ~= summary(`[]`, 2, 1);
    cases ~= summary(`{"a":[1,true],"b":null}`, 1, 7);
    cases ~= summary(" \n[{}]\r\t", 2, 2, 4);
    cases ~= item(`{"outer":{"fee":7},"fee":8}`, 0, 4, little(8));
    cases ~= item(`{"\u0066ee":9}`, 0, 4, little(9));
    cases ~= item(`{"outer":{"fee":7}}`, 768, 4);
    cases ~= item(`{"name":"\ud83d\ude00"}`, 0, 6, [0xf0, 0x9f, 0x98, 0x80]);
    foreach (text; [
        `{"a":1,"a":2}`, `{"fee":1,"\u0066ee":2}`,
        `{"a":1,"\u0061":1}`, `{"/":0,"\/":1}`, `{"":0,"":1}`,
        `{"é":0,"\u00e9":1}`, `{"😀":0,"\ud83d\ude00":1}`
    ])
        cases ~= item(text, 762);
    cases ~= summary(`{"a":{"a":1},"b":{"a":2}}`, 1, 9);
    foreach (text; [
        "", " ", "[", "{", "[1,]", "{\"a\":1,}", "[1 2]", "{a:1}",
        "{\"a\" 1}", "{\"a\":}", "true false", "{}[]", "[}", "{]", "[1:2]",
        "{\"a\":1 \"b\":2}", "\"unterminated", "//comment\n1", "/*x*/1", "\xef\xbb\xbf{}"
    ])
        cases ~= item(text, 760);
    foreach (depth; 1 .. 10)
        cases ~= depth <= 8 ? summary("[".replicate(depth) ~ "0" ~ "]".replicate(depth), 2, depth + 1) : item(
                "[".replicate(depth) ~ "0" ~ "]".replicate(depth), 763);
    cases ~= summary("[" ~ "0,".replicate(126) ~ "0]", 2, 128);
    const maximum = "[" ~ "0,".replicate(126) ~ "0]";
    ubyte[] tape = [2, 255];
    tape ~= little(128, 2) ~ little(0, 2) ~ little(maximum.length, 2);
    foreach (i; 0 .. 127)
        tape ~= [cast(ubyte) 5, cast(ubyte) 0] ~ little(i + 2, 2)
            ~ little(2 * i + 1, 2) ~ little(2 * i + 2, 2);
    cases ~= item(maximum, 0, 7, tape);
    cases ~= summary("[" ~ "0,".replicate(127) ~ "0]", 2, 129);
    const limit = "[" ~ "0,".replicate(134) ~ "0]";
    cases ~= summary(limit, 2, 136);
    cases ~= item(limit, 766, 7); // Full test tape exceeds the return-data capacity.
    cases ~= summary("[" ~ "0,".replicate(135) ~ "0]", 2, 137);
    cases ~= summary("[" ~ "0,".replicate(158) ~ "0]", 2, 160);
    cases ~= summary("[" ~ "0,".replicate(159) ~ "0]", 2, 161);
    cases ~= summary("[" ~ "0,".replicate(160) ~ "0]", 2, 162);
    cases ~= summary("[" ~ "0,".replicate(161) ~ "0]", 2, 163);
    cases ~= item("[" ~ "0,".replicate(162) ~ "0]", 763);
    cases ~= item("\"" ~ "a".replicate(1022) ~ "\"", 0, 3,
            cast(ubyte[]) "a".replicate(1022));
    cases ~= item("\"" ~ "a".replicate(1023) ~ "\"", 763);
    cases ~= item("true", 0, 5, [1]);
    cases ~= item("false", 0, 5, [0]);
    cases ~= item("1", 764, 5);
    return cases;
}

private string escapedKey(string key)
{
    string result;
    foreach (dchar point; key)
        if (point <= 0xffff)
            result ~= format("\\u%04x", cast(uint) point);
        else
        {
            const value = point - 0x10000;
            result ~= format("\\u%04x\\u%04x", 0xd800 + (value >> 10), 0xdc00 + (value & 1023));
        }
    return result;
}

private JsonCase[] keyWork()
{
    JsonCase[] cases;
    string common;
    foreach (i; 0 .. 47)
        common ~= (i ? "," : "") ~ `"aaaaaaaaaaa_` ~ to!string(i) ~ `":0`;
    cases ~= summary("{" ~ common ~ "}", 1, 95);

    // Two-scalar keys with the same 32-bit hash. Invert the second FNV step;
    // exact decoded comparison, rather than a hash match, must decide equality.
    enum uint prime = 0x01000193, inverse = 0x359c449b, target = 0x12345678;
    static assert(cast(uint)(prime * inverse) == 1);
    string[] keys;
    foreach (uint first; 128 .. 0x110000)
    {
        if (first >= 0xd800 && first <= 0xdfff)
            continue;
        const uint second = ((0x811c9dc5U ^ first) * prime) ^ (target * inverse);
        if (second < 128 || second > 0x10ffff)
            continue;
        if (second >= 0xd800 && second <= 0xdfff)
            continue;
        keys ~= to!string([cast(dchar) first, cast(dchar) second]);
        if (keys.length == 24)
            break;
    }
    assert(keys.length == 24, "independent collision corpus");
    string fields, escaped;
    foreach (i, key; keys)
    {
        fields ~= (i ? "," : "") ~ `"` ~ key ~ `":0`;
        escaped ~= (i ? "," : "") ~ `"` ~ escapedKey(key) ~ `":0`;
        if (i == 22)
        {
            cases ~= summary("{" ~ fields ~ "}", 1, 47);
            cases ~= summary("{" ~ escaped ~ "}", 1, 47);
        }
    }
    assert(fields.length + 2 <= 1024);
    assert(escaped.length + 2 <= 1024);
    cases ~= item("{" ~ fields ~ "}", 763);
    cases ~= item("{" ~ escaped ~ "}", 763);
    foreach (size_t length; [256, 257])
    {
        const key = "a".replicate(length);
        cases ~= item(`{"` ~ key ~ `":0,"` ~ key ~ `":1}`, length == 256 ? 762 : 763);
    }
    return cases;
}

private JsonCase goldenTape()
{
    ubyte[] output;
    foreach (row; [
            [1, 255, 7, 0, 23], [3, 0, 2, 1, 4], [2, 0, 5, 5, 13],
            [5, 2, 4, 6, 7], [6, 2, 5, 8, 12], [3, 0, 6, 14, 17], [7, 0, 7, 18, 22]
        ])
        output ~= [cast(ubyte) row[0], cast(ubyte) row[1]] ~ little(row[2], 2) ~
            little(row[3], 2) ~ little(row[4], 2);
    return item(`{"a":[1,true],"b":null}`, 0, 7, output);
}

JsonCase[] jsonCases()
{
    auto cases = numbers() ~ strings() ~ objects() ~ keyWork() ~ [goldenTape()];
    foreach (text; ["true", "false", "null", `{"fee":123,"name":"work"}`, `["x",1,false]`])
        foreach (size_t length; 0 .. text.length)
            cases ~= item(text[0 .. length], 760);
    foreach (uint ch; 0 .. 256)
    {
        const isSpace = ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
        const text = to!string([cast(char) ch]);
        cases ~= isSpace ? summary(text ~ "{}", 1, 1, 2) : item(text ~ "{}", 760);
        cases ~= isSpace ? summary("{}" ~ text, 1, 1, 2) : item("{}" ~ text, 760);
    }
    return cases;
}
