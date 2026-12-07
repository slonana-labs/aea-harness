module loader_survey_test;

import host.loader_survey;
import std.base64 : Base64;
import std.json : JSONValue, parseJSON;
import std.stdio : writeln;

private JSONValue program(string pubkey, const(ubyte)[] key)
{
    const(ubyte)[] tag = [2, 0, 0, 0];
    return JSONValue([
        "pubkey": JSONValue(pubkey),
        "account": JSONValue(["data": JSONValue([Base64.encode(tag ~ key), "base64"])])
    ]);
}

private JSONValue header(bool executable, ubyte option, string owner = upgradeableLoader, uint tag = 3)
{
    const(ubyte)[] bytes = [cast(ubyte) tag, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, option];
    return JSONValue([
        "owner": JSONValue(owner),
        "executable": JSONValue(executable),
        "data": JSONValue([Base64.encode(bytes), "base64"])
    ]);
}

void main()
{
    const ubyte[32] zero;
    assert(base58(zero[]) == "11111111111111111111111111111111");
    const ubyte[32] loader = [
        0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0, 0xe2, 0x10, 0x15, 0x3e, 0xf7, 0x63, 0xae,
        0x2b, 0x00, 0xc2, 0xb9, 0x3d, 0x16, 0xc1, 0x24, 0xd2, 0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80,
        0x00, 0x00
    ];
    assert(base58(loader[]) == upgradeableLoader);
    // Captured from the AEA registry Program account on Slonana.
    const registry = parseJSON(
            `{"pubkey":"AEAiB9bRrKYU5PtqEHbMHHVNC21tmbVJ5DfoS2pu8jZX","account":`
            ~ `{"data":["AgAAABNgwTNSFoDYfue3XtPPIpLSV4kgO8+tkBX7A0R9xRFe","base64"]}}`);
    assert(programDataAddress(registry) == "2JeKN2XMMZWXP7TaR6TC4jkZzzr3TET6wY4F2pzR5ziH");

    ubyte[32] a = 1, b = 2, c = 3, d = 4;
    auto programs = [program("A", a[]), program("B", b[]), program("C", c[]), program("D", d[])];
    const agave = loaderSurvey(programs, [
        header(false, 1), header(false, 0), header(false, 1), header(false, 1)
    ]);
    assert(brokenAssumptions(agave).length == 0);
    assert(agave["immutablePrograms"].array.length == 1 && agave["immutablePrograms"][0].str == "B");
    assert(agave["deploySlotRange"][0].get!ulong == 7 && agave["deploySlotRange"][1].get!ulong == 7);

    // One executable ProgramData breaks the rule; foreign and missing accounts are set aside.
    const mixed = loaderSurvey(programs, [
        header(true, 1), header(false, 1), header(true, 1, "11111111111111111111111111111111"),
        JSONValue(null)
    ]);
    assert(mixed["validProgramDataCount"].get!ulong == 2);
    assert(mixed["missingOrMalformed"].array.length == 2);
    assert(mixed["executableProgramData"].array.length == 1 && mixed["executableProgramData"][0].str == "A");
    const broken = brokenAssumptions(mixed);
    assert(broken.length == 1);
    assert(broken[0] == "ProgramData is nonexecutable (1 of 2 deployed programs disagree)");

    const untagged = loaderSurvey(programs[0 .. 1], [header(true, 1, upgradeableLoader, 1)]);
    assert(untagged["validProgramDataCount"].get!ulong == 0 && brokenAssumptions(untagged).length == 0);
    writeln("PASS loader survey: base58, ProgramData binding and the nonexecutable assumption can fail");
}
