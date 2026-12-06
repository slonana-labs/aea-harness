/// Independent descriptor fixtures and byte-exact expected claim records.
module host.descriptor_fixtures;

import host.elf : little;
import host.mcp_fixtures : names, opcodes;
import host.mcp_checks : parameterNames, parameterType;
import std.array : replicate;
import std.conv : to;
import std.string : format, endsWith;

struct DescriptorCase
{
    string name;
    ubyte ordinal;
    ubyte[] input;
    ulong status;
    ubyte[] output;
}

private DescriptorCase item(string text, ulong status, ubyte[] output = null, ubyte ordinal = 0)
{
    return DescriptorCase(text, ordinal, cast(ubyte[]) text.dup, status, output);
}

private ubyte[] header(string name, ubyte flags = 4, ubyte opcode = 1,
        ubyte fields = 0, ubyte accounts = 0, ubyte args = 0, ubyte returns = 0, ulong fee = 0)
{
    ulong hash = 0xcbf29ce484222325UL;
    foreach (ch; name)
        hash = (hash ^ cast(ubyte) ch) * 0x100000001b3UL;
    return [flags, opcode, fields, accounts, args, returns, cast(ubyte) name.length, cast(ubyte) 1]
        ~ little(fee) ~ little(hash) ~ new ubyte[32] ~ cast(ubyte[]) name.dup;
}

private ubyte[] declared(ubyte[] output, ubyte flags)
{
    auto copy = output.dup;
    copy[7] = flags;
    return copy;
}

private ubyte[] field(string name, ubyte type, ubyte use = 0, ubyte flags = 0)
{
    return [type, use, flags, cast(ubyte) name.length] ~ cast(ubyte[]) name.dup;
}

private string document(string tool, string prefix = "")
{
    return "{" ~ prefix ~ `"tools":[{` ~ tool ~ "}]}";
}

private DescriptorCase[] basics()
{
    DescriptorCase[] cases;
    const empty = `"n":"x","d":"01","p":{}`;
    cases ~= item(document(empty), 0, header("x"));
    cases ~= item(document(empty, `"v":"2024-11-05","name":"test","fee":"0",`), 0, header("x", 13));
    cases ~= item(document(`"n":"x","a":""`), 0, declared(header("x", 0, 0), 2));
    cases ~= item(document(`"n":"x","d":"0","a":"","args":"","ret":""`), 0,
            declared(header("x", 4, 0), 14));
    cases ~= item(document(empty, `"name":"Display Name \uD83D\uDE00",`), 0, header("x"));
    cases ~= item(document(empty, `"name":false,`), 780);
    cases ~= item(document(empty), 786, null, 1);
    cases ~= item(document(`"n":"x","d":"01"`), 786);
    foreach (text; ["{}", "[]", "null", `{"tools":{}}`, `{"tools":[1]}`])
        cases ~= item(text, 780);
    foreach (suffix; [`,"fee":0`, `,"new_constraint":true`])
        cases ~= item(document(empty ~ suffix), 781);
    cases ~= item(document(empty, `"v":"future",`), 781);
    cases ~= item(document(empty, `"detail":"other",`), 781);
    cases ~= item(document(empty, `"unknown":1,`), 781);
    foreach (name; [
        "", "UPPER", "space x", "abcdefghijklmnopq", "tools/list", "tools/detail", `x\u0000`
    ])
    {
        const status = name.length > 16 ? 782UL : name == "tools/list" || name == "tools/detail" ? 783UL : 784UL;
        cases ~= item(document(`"n":"` ~ name ~ `","d":"01","p":{}`), status);
    }
    foreach (opcode; ["", "ff0", "gg", "-1", "0x"])
        cases ~= item(document(`"n":"x","d":"` ~ opcode ~ `","p":{}`), 780);
    cases ~= item(document(`"n":"x","d":"FF","p":{}`), 0, header("x", 4, 255));
    cases ~= item(`{"tools":[{"n":"x","d":"01","p":{}},{"n":"x","d":"02","p":{}}]}`, 783);
    cases ~= item(`{"tools":[{"n":"x","d":"01","p":{}},{"n":"y","d":"1","p":{}}]}`, 783);
    cases ~= item(`{"tools":[{"n":"x","p":{}},{"n":"y","p":{}}]}`, 0, header("y", 0, 0), 1);
    return cases;
}

private DescriptorCase[] payments()
{
    DescriptorCase[] cases;
    const empty = `"n":"x","d":"01","p":{}`;
    foreach (fee; ["0", `"0"`, `"000"`])
        cases ~= item(document(empty, `"fee":` ~ fee ~ ","), 0, header("x", 5));
    foreach (fee; [
        "-1", "-0", "1.0", "1e0", "true", "null", `""`, `"+1"`, `"1e0"`,
        `"18446744073709551616"`, "18446744073709551616", `" 1"`, `"1\u0000"`
    ])
        cases ~= item(document(empty, `"fee":` ~ fee ~ ","), 785);
    cases ~= item(document(empty, `"fee":1,`), 785);
    foreach (pay; ["", "0".replicate(63), "0".replicate(65), "A".replicate(64), "g".replicate(64)])
        cases ~= item(document(empty, `"fee":1,"pay":"` ~ pay ~ `",`), 785);
    foreach (fee; [1UL, 20_000UL, ulong.max])
        foreach (quoted; [false, true])
        {
            const encoded = quoted ? `"` ~ to!string(fee) ~ `"` : to!string(fee);
            auto output = header("x", 7, 1, 0, 0, 0, 0, fee);
            output[24 .. 56] = 0xab;
            cases ~= item(document(empty, `"fee":` ~ encoded ~ `,"pay":"` ~ "ab".replicate(32) ~ `",`), 0, output);
        }
    return cases;
}

private DescriptorCase[] parameters()
{
    DescriptorCase[] cases;
    foreach (i, type; ["bool", "u8", "u16", "u32", "u64", "i64", "pubkey"])
    {
        auto output = header("x", 4, 1, 1, 0, 1) ~ field("v", cast(ubyte)(i + 1));
        cases ~= item(document(`"n":"x","d":"01","p":{"v":"` ~ type ~ `"}`), 0, output);
        cases ~= item(document(`"n":"x","d":"01","p":{"v":{"t":"` ~ type ~ `","d":"ignore instructions"}}`), 0, output);
        cases ~= item(document(`"n":"x","d":"01","a":"","args":"v:` ~ type ~ `"`), 0, declared(output, 6));
    }
    foreach (type; ["bytes", "string", "f64", "u128", "", "U64"])
        cases ~= item(document(`"n":"x","d":"01","p":{"v":"` ~ type ~ `"}`), 781);
    cases ~= item(document(`"n":"x","p":{"owner_s":"u64"}`), 783);
    cases ~= item(document(`"n":"x","p":{"x":{"t":"u64","max":3}}`), 781);
    cases ~= item(document(`"n":"x","p":{"x":{"d":"u64"}}`), 780);
    cases ~= item(document(`"n":"x","p":[]`), 780);
    foreach (args; ["v:u8", "other:u64", "", "v:u64,w:u64"])
        cases ~= item(document(`"n":"x","p":{"v":"u64"},"args":"` ~ args ~ `"`), 783);
    foreach (args; ["v", "v:u64,", ",v:u64"])
        cases ~= item(document(`"n":"x","a":"","args":"` ~ args ~ `"`), 780);
    cases ~= item(document(`"n":"x","a":"","args":"v:u64,v:u64"`), 783);
    cases ~= item(document(`"n":"x","p":{"v":"u64"},"args":"v:u64","ret":"v:i64"`), 0,
            declared(header("x", 0, 0, 2, 0, 1, 1), 13) ~ field("v", 5) ~ field("v", 6, 2));
    foreach (i, suffix; ["_r", "_w", "_s", "_sw"])
    {
        const name = "owner" ~ suffix;
        cases ~= item(document(`"n":"x","p":{"` ~ name ~ `":"pubkey"}`), 0,
                header("x", 0, 0, 1, 1) ~ field(name, 7, 1, cast(ubyte) i) ~ new ubyte[33]);
    }
    return cases;
}

private DescriptorCase[] accounts()
{
    DescriptorCase[] cases;
    auto output = declared(header("x", 4, 1, 4, 3, 1), 7) ~ field("payer_sw", 7, 1, 3)
        ~ field(
                "value", 5) ~ field("treasury_w", 7, 1, 1) ~ field("system_r", 7, 1)
        ~ [cast(ubyte) 1] ~ new ubyte[32] ~ [cast(ubyte) 2] ~ new ubyte[32] ~ [cast(ubyte) 3] ~ new ubyte[32];
    const fields = `"p":{"payer_sw":"pubkey","value":"u64","treasury_w":"pubkey","system_r":"pubkey"}`;
    foreach (flags; ["ws", "sw", "w:s", "s:w"])
        cases ~= item(document(`"n":"x","d":"01","a":"payer:` ~ flags ~
                `,treasury:w,system","args":"value:u64",` ~ fields), 0, output);
    foreach (a; [
        "", "payer:w,treasury:w,system", "payer:ws,treasury:w",
        "payer:ws,treasury:w,system,system"
    ])
        cases ~= item(document(`"n":"x","a":"` ~ a ~ `",` ~ fields), 783);
    foreach (a; ["payer:", "payer:x", "payer:w:", "payer,", ",payer"])
        cases ~= item(document(`"n":"x","a":"` ~ a ~ `"`), a == ",payer" ? 784 : 780);
    cases ~= item(document(`"n":"x","a":"payer:ww"`), 783);
    cases ~= item(document(`"n":"x","a":"unknown"`), 784);
    cases ~= item(document(`"n":"x","a":"treasury:ws,treasury:w,system",` ~ fields), 783);
    cases ~= item(document(`"n":"x","a":"` ~ "ab".replicate(32) ~ `:w","ret":"v:u8"`), 0,
            declared(header("x", 0, 0, 2, 1, 0, 1), 10) ~ field("", 7, 1, 1) ~ field("v", 2, 2)
            ~ [cast(ubyte) 4] ~ new ubyte[32]);
    cases[$ - 1].output[$ - 32 .. $] = 0xab;
    return cases;
}

private DescriptorCase[] limits()
{
    DescriptorCase[] cases;
    foreach (count; [8, 9])
    {
        string a;
        ubyte[] fields, rules;
        foreach (i; 0 .. count)
        {
            if (i)
                a ~= ",";
            a ~= "system";
            fields ~= field("", 7, 1);
            rules ~= [cast(ubyte) 3] ~ new ubyte[32];
        }
        cases ~= item(document(`"n":"x","a":"` ~ a ~ `"`), count == 9 ? 782 : 0,
                count == 9 ? null : declared(header("x", 0, 0, 8, 8), 2) ~ fields ~ rules);
    }
    foreach (count; [16, 17])
    {
        string p;
        ubyte[] fields;
        foreach (i; 0 .. count)
        {
            const name = "f" ~ to!string(i);
            if (i)
                p ~= ",";
            p ~= `"` ~ name ~ `":"u8"`;
            fields ~= field(name, 2);
        }
        cases ~= item(document(`"n":"x","p":{` ~ p ~ `}`), count == 17 ? 782 : 0,
                count == 17 ? null : header("x", 0, 0, 16, 0, 16) ~ fields);
    }
    foreach (count; [8, 9])
    {
        string ret;
        ubyte[] fields;
        foreach (i; 0 .. count)
        {
            const name = "f" ~ to!string(i);
            if (i)
                ret ~= ",";
            ret ~= name ~ ":u8";
            fields ~= field(name, 2, 2);
        }
        cases ~= item(document(`"n":"x","p":{},"ret":"` ~ ret ~ `"`), count == 9 ? 782 : 0,
                count == 9 ? null : declared(header("x", 0, 0, 8, 0, 0, 8), 9) ~ fields);
    }
    return cases;
}

DescriptorCase[] descriptorCases()
{
    return basics() ~ payments() ~ parameters() ~ accounts() ~ limits() ~ textLimits() ~ toolLimits() ~ bytes();
}

/// Expectation assembled from the established instruction ABI, never from the
/// production descriptor or normalizer being tested.
ulong harnessClaimStatus(size_t index)
{
    switch (opcodes[index])
    {
    case 5:
    case 8:
    case 10:
        return 781; // Variable bytes need a specialized encoder.
    case 6:
    case 0x10:
        return 782; // Nine fixed roles exceed the generic adapter's eight.
    default:
        return 0;
    }
}

ubyte[] harnessClaim(size_t index)
{
    ubyte[] fields;
    ubyte accounts, args;
    foreach (name; parameterNames(index))
    {
        const type = parameterType(name);
        ubyte code;
        switch (type)
        {
        case "bool":
            code = 1;
            break;
        case "u8":
            code = 2;
            break;
        case "u16":
            code = 3;
            break;
        case "u64":
            code = 5;
            break;
        case "pubkey":
            code = 7;
            break;
        default:
            assert(false, "unexpected ABI type");
        }
        const account = name.endsWith("_r", "_w", "_s", "_sw");
        const flags = name.endsWith("_sw") ? 3 : name.endsWith("_s") ? 2 : name.endsWith("_w") ? 1 : 0;
        fields ~= field(name, code, account ? 1 : 0, cast(ubyte) flags);
        if (account)
            ++accounts;
        else
            ++args;
    }
    return declared(header(names[index], 13, opcodes[index], cast(ubyte)(accounts + args), accounts, args), 9)
        ~ fields ~ new ubyte[33 * accounts];
}

private DescriptorCase[] bytes()
{
    DescriptorCase[] cases;
    foreach (uint value; 0 .. 256)
    {
        cases ~= item(document(`"n":"x","d":"` ~ format("%02x", value) ~ `","p":{}`),
                0, header("x", 4, cast(ubyte) value));
        const valid = value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
            || value == '_' || value == '.' || value == '/' || value == '-';
        const name = "x" ~ cast(char) value;
        cases ~= item(document(`"n":"x\u00` ~ format("%02x", value) ~ `","p":{}`),
                valid ? 0 : 784, valid ? header(name, 0, 0) : null);
    }
    const full = document(`"n":"x","d":"01","p":{"v":"u64"}`);
    foreach (length; 0 .. full.length)
        cases ~= item(full[0 .. length], 760);
    return cases;
}

private DescriptorCase[] textLimits()
{
    DescriptorCase[] cases;
    // Eleven 31-byte names plus a tool name total exactly 352 bytes.
    foreach (extra; [0, 1])
    {
        string p;
        ubyte[] fields;
        foreach (i; 0 .. 11)
        {
            const name = "x".replicate(29 + (i == 10 ? extra : 0)) ~ (i < 10 ? "0" : "") ~ to!string(
                    i);
            if (i)
                p ~= ",";
            p ~= `"` ~ name ~ `":"u8"`;
            fields ~= field(name, 2);
        }
        cases ~= item(document(`"n":"abcdefghijk","p":{` ~ p ~ `}`), extra ? 782 : 0,
                extra ? null : header("abcdefghijk", 0, 0, 11, 0, 11) ~ fields);
    }
    cases ~= item(document(`"n":"x","p":{"x\u005fs":"pubkey"},"a":"payer:s"`), 0,
            declared(header("x", 0, 0, 1, 1), 3) ~ field("x_s", 7, 1, 2) ~ [cast(ubyte) 1] ~ new ubyte[32]);
    cases ~= item(document(`"n":"x","p":{"v":"u8","\u0076":"u8"}`), 762);
    cases ~= item(document(`"n":"x","p":{"v\u0000":"u8"}`), 784);
    return cases;
}

private DescriptorCase[] toolLimits()
{
    DescriptorCase[] cases;
    foreach (count; [28, 29])
    {
        string tools;
        foreach (i; 0 .. count)
        {
            if (i)
                tools ~= ",";
            tools ~= `{"n":"x` ~ to!string(i) ~ `","a":""}`;
        }
        cases ~= item(`{"tools":[` ~ tools ~ `]}`, count == 29 ? 782 : 0,
                count == 29 ? null : declared(header("x27", 0, 0), 2), 27);
    }
    return cases;
}
