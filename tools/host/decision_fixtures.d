/// Independent model JSON and canonical byte records; no production imports.
module host.decision_fixtures;

import host.elf : little, writeLE;
import host.executable_fixtures : key;
import std.array : replicate;
import std.conv : to;
import std.json : JSONValue;
import std.string : replace;

struct DecisionCase
{
    string name;
    ubyte[] input;
    const(ubyte)[] output;
    ulong status;
}

string model(string kind = "wait", string fields = "", string reason = "Bounded action")
{
    return `{"v":1,"request_nonce":"7","policy_epoch":"3","candidate_set_hash":"`
        ~ "0c".replicate(
                32) ~ `","decision":"` ~ kind ~ `","reason":`
        ~ JSONValue(reason)
            .toString ~ `,"evidence":["` ~ "0f".replicate(32) ~ `"]` ~ fields ~ `}`;
}

private string identity(string name, string value = "0d")
{
    return `,"` ~ name ~ `":"` ~ value.replicate(32) ~ `"`;
}

ubyte[] decisionInput(string text, ubyte format = 0, ubyte mode = 0)
{
    return [mode, format] ~ little(7) ~ little(3) ~ key(12) ~ cast(const(ubyte)[]) text;
}

ubyte[] adviceBytes(ubyte kind = 1, const(ubyte)[] types = null,
        const(ubyte)[] arguments = null, string reason = "Bounded action")
{
    auto bytes = new ubyte[672];
    bytes[0] = 1;
    bytes[1] = kind;
    bytes[2] = cast(ubyte) types.length;
    bytes[3] = 1;
    writeLE(bytes, 4, reason.length, 2);
    writeLE(bytes, 6, arguments.length, 2);
    writeLE(bytes, 8, 7, 8);
    writeLE(bytes, 16, 3, 8);
    bytes[24 .. 56] = key(12);
    if (kind != 1)
        bytes[56 .. 88] = key(13);
    if (kind == 4 || kind == 5)
        bytes[88 .. 120] = key(14);
    bytes[120 .. 120 + types.length] = types;
    bytes[136 .. 136 + arguments.length] = arguments;
    bytes[392 .. 392 + reason.length] = cast(const(ubyte)[]) reason;
    bytes[520 .. 552] = key(15);
    return bytes;
}

ubyte[] retainedBytes(const(ubyte)[] advice, ubyte format = 0, ulong parseStatus = 0)
{
    auto bytes = new ubyte[1024];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = 10;
    bytes[12] = 64;
    writeLE(bytes, 16, 960, 4);
    writeLE(bytes, 20, 1, 8);
    bytes[28 .. 60] = key(1);
    foreach (i; 0 .. 7)
        bytes[64 + i * 32 .. 96 + i * 32] = key(cast(ubyte)(i + 2));
    foreach (i, value; [7UL, 3UL, 150UL, 120UL, 80_640UL, parseStatus])
        writeLE(bytes, 288 + i * 8, value, 8);
    bytes[336] = format;
    if (parseStatus == 0)
        bytes[352 .. $] = advice;
    return bytes;
}

private DecisionCase[] validCases()
{
    DecisionCase[] cases;
    void add(string text, ubyte[] advice)
    {
        foreach (ubyte format; [0, 1])
        {
            const

            

            body = format ? JSONValue(text).toString : text;
            cases ~= DecisionCase("parse " ~ text, decisionInput(body, format), advice, 0);
            auto record = retainedBytes(advice, format);
            cases ~= DecisionCase("retain " ~ text, decisionInput(body, format, 1), record, 0);
            cases ~= DecisionCase("reload retained advice", [cast(ubyte) 2] ~ record, record, 0);
            cases ~= DecisionCase("read retained advice", [cast(ubyte) 4] ~ record, advice, 0);
        }
        cases ~= DecisionCase("reload advice", [cast(ubyte) 3] ~ advice, advice, 0);
    }

    add(model(), adviceBytes());
    add(model("inspect", identity("capability_id")), adviceBytes(3));
    add(model("call", identity("capability_id") ~ `,"args":[]`), adviceBytes(2));
    add(model("offer", identity("job_id") ~ identity("capability_id", "0e") ~ `,"args":[]`), adviceBytes(
            4));
    add(model("propose_swarm", identity("goal_id") ~ identity("agreement_id", "0e")), adviceBytes(5));
    foreach (i, type; ["bool", "u8", "u16", "u32", "u64", "i64", "pubkey"])
    {
        const values = [
            "true", `"255"`, `"65535"`, `"4294967295"`, `"18446744073709551615"`,
            `"-9223372036854775808"`, `"` ~ "00".replicate(32) ~ `"`
        ];
        const widths = [1, 1, 2, 4, 8, 8, 32];
        auto data = new ubyte[widths[i]];
        if (i == 0)
            data[0] = 1;
        else if (i < 5)
            data[] = 255;
        else if (i == 5)
            data[7] = 128;
        const args = `,"args":[{"type":"` ~ type ~ `","value":` ~ values[i] ~ `}]`;
        add(model("call", identity("capability_id") ~ args), adviceBytes(2, [cast(ubyte)(i + 1)], data));
    }
    foreach (reason; [`Quotes " and slash \`, "Survival 🌱", "x".replicate(128)])
        add(model("wait", "", reason), adviceBytes(1, null, null, reason));
    auto emptyEvidence = adviceBytes();
    emptyEvidence[3] = 0;
    emptyEvidence[520 .. 552] = 0;
    add(model().replace(`["` ~ "0f".replicate(32) ~ `"]`, "[]"), emptyEvidence);
    const sixteen = `{"type":"bool","value":false},`.replicate(15)
        ~ `{"type":"bool","value":true}`;
    auto data = new ubyte[16];
    data[15] = 1;
    add(model("call", identity("capability_id") ~ `,"args":[` ~ sixteen ~ `]`), adviceBytes(2, key(1)[0 .. 16], data));
    return cases;
}

private DecisionCase[] rejectedCases()
{
    DecisionCase[] cases;
    void reject(string text, ulong status, ubyte format = 0)
    {
        cases ~= DecisionCase("reject " ~ text, decisionInput(text, format), null, status);
        const retained = retainedBytes(null, format, status);
        cases ~= DecisionCase("retain rejected body", decisionInput(text, format, 1), retained, 0);
        cases ~= DecisionCase("reload rejection", [cast(ubyte) 2] ~ retained, retained, 0);
        cases ~= DecisionCase("rejection exposes no advice", [cast(ubyte) 4] ~ retained, null, status);
    }

    const base = model();
    reject("[]", 1161);
    reject(base.replace(`"v":1`, `"v":2`), 1161);
    reject(base.replace(`"v":1`, `"v":"1"`), 1161);
    reject(base.replace(`"request_nonce":"7"`, `"request_nonce":"8"`), 1162);
    reject(base.replace(`"policy_epoch":"3"`, `"policy_epoch":"4"`), 1162);
    reject(base.replace("0c".replicate(32), "0d".replicate(32)), 1162);
    reject(base.replace(`"request_nonce":"7"`, `"request_nonce":"07"`), 1161);
    reject(base.replace(`"request_nonce":"7"`, `"request_nonce":7`), 1161);
    reject(base.replace(`"request_nonce":"7"`, `"request_nonce":"18446744073709551616"`), 1161);
    reject(base.replace(`"decision":"wait"`, `"decision":"execute"`), 1161);
    reject(base.replace(`"v":1`, `"v":1,"price":"0"`), 1161);
    reject(base.replace(`"v":1`, `"v":1,"question_id":"x"`), 1161);
    reject(base.replace(`"v":1`, `"v":1,"v":1`), 762);
    reject(base.replace(`"v":1`, `"v":1,"\u0076":1`), 762);
    reject(base.replace("0c".replicate(32), "0C".replicate(32)), 1161);
    reject(base.replace("0c".replicate(32), "00".replicate(32)), 1161);
    foreach (reason; ["", "\n", "\0", "x".replicate(129)])
        reject(model("wait", "", reason), 1165);
    reject(model("wait", identity("capability_id")), 1161);
    reject(model("inspect"), 1161);
    reject(model("inspect", identity("capability_id", "00")), 1161);
    reject(model("call", identity("capability_id")), 1161);
    reject(model("offer", identity("job_id") ~ `,"args":[]`), 1161);
    reject(model("propose_swarm", identity("goal_id")), 1161);
    foreach (value; ["0", `"-0"`, `"00"`, `"256"`, `"1.0"`, `"1e1"`, `" 1"`, `"+1"`])
        reject(model("call", identity("capability_id") ~ `,"args":[{"type":"u8","value":` ~ value ~ `}]`), 1163);
    foreach (value; ["true", `"9223372036854775808"`, `"-9223372036854775809"`, `"-0"`])
        reject(model("call", identity("capability_id") ~ `,"args":[{"type":"i64","value":` ~ value ~ `}]`), 1163);
    foreach (args; [
        "{}", "null", `[false]`, `[{"type":"u128","value":"1"}]`,
        `[{"type":"bool","value":"true"}]`, `[{"type":"u8","value":"1","signer":true}]`
    ])
        reject(model("call", identity("capability_id") ~ `,"args":` ~ args), 1163);
    reject(base.replace(`"evidence":[`, `"evidence":["` ~ "0f".replicate(32) ~ `",`), 1161);
    reject(base.replace(`"evidence":[`, `"evidence":["` ~ "00".replicate(32) ~ `",`), 1161);
    string manyEvidence;
    foreach (pair; ["01", "02", "03", "04"])
        manyEvidence ~= `"` ~ pair.replicate(32) ~ `",`;
    reject(base.replace(`"evidence":[`, `"evidence":[` ~ manyEvidence), 1164);
    const seventeen = `{"type":"bool","value":false},`.replicate(16)
        ~ `{"type":"bool","value":true}`;
    reject(model("call", identity("capability_id") ~ `,"args":[` ~ seventeen ~ `]`), 1164);
    reject(base ~ " false", 760);
    reject("```json\n" ~ base ~ "\n```", 760);
    reject(JSONValue(base).toString, 1161); // No implicit string unwrapping.
    reject(base, 1166, 1); // No fallback from quoted-object to direct object.
    reject(JSONValue(JSONValue(base).toString).toString, 1161, 1);
    reject(`"\ud800"`, 761, 1);
    reject(JSONValue(" ".replicate(1025)).toString, 1164, 1);
    reject(" ".replicate(4097), 1164);
    reject(" ".replicate(1025), 763);
    foreach (tag; 2 .. 256)
        cases ~= DecisionCase("unknown format", decisionInput(base, cast(ubyte) tag), null, 1166);
    foreach (range; [[2, 10], [10, 18], [18, 50]])
    {
        auto input = decisionInput(base);
        input[range[0] .. range[1]] = 0;
        cases ~= DecisionCase("invalid trusted binding", input, null, 1162);
        auto retaining = input.dup;
        retaining[0] = 1;
        cases ~= DecisionCase("invalid trusted context cannot blame model", retaining, null,
                range[0] == 18 ? 1162 : 1167);
    }
    return cases;
}

private DecisionCase[] recordCases()
{
    DecisionCase[] cases;
    const advice = adviceBytes();
    const record = retainedBytes(advice);
    foreach (mode; [cast(ubyte) 2, cast(ubyte) 3])
    {
        const bytes = mode == 2 ? record : advice;
        foreach (length; 0 .. bytes.length)
            cases ~= DecisionCase("record truncation " ~ to!string(length), [mode] ~ bytes[0 .. length], null, 1167);
        cases ~= DecisionCase("record extra byte", [mode] ~ bytes ~ [cast(ubyte) 0], null, 1167);
    }
    foreach (at; [1, 2, 4, 6, 8, 16, 120, 136, 519, 552, 648, 671])
    {
        auto bad = advice.dup;
        bad[at] = 255;
        if (at == 8 || at == 16)
            bad[at .. at + 8] = 0;
        cases ~= DecisionCase("invalid advice field " ~ to!string(at), [cast(ubyte) 3] ~ bad, null, 1167);
    }
    foreach (at; [8, 9, 10, 12, 16, 20, 60, 328, 336, 337, 351])
    {
        auto bad = record.dup;
        bad[at] = 255;
        cases ~= DecisionCase("noncanonical record header", [cast(ubyte) 2] ~ bad, null, 1167);
    }
    auto mismatch = record.dup;
    writeLE(mismatch, 352 + 8, 8, 8);
    cases ~= DecisionCase("record advice nonce mismatch", [cast(ubyte) 2] ~ mismatch, null, 1162);
    auto rejected = retainedBytes(null, 0, 1161);
    rejected[352] = 1;
    cases ~= DecisionCase("rejected record cannot contain advice", [cast(ubyte) 2] ~ rejected, null, 1167);
    return cases;
}

DecisionCase[] decisionCases()
{
    return validCases() ~ rejectedCases() ~ recordCases();
}
