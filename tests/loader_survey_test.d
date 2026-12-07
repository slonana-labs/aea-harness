module loader_survey_test;

import host.loader_survey;
import std.base64 : Base64;
import std.json : JSONValue, parseJSON;
import std.stdio : writeln;

private JSONValue program(string pubkey, const(ubyte)[] key, bool executable = true)
{
    const(ubyte)[] tag = [2, 0, 0, 0];
    return JSONValue([
        "pubkey": JSONValue(pubkey),
        "account": JSONValue([
            "executable": JSONValue(executable),
            "data": JSONValue([Base64.encode(tag ~ key), "base64"])
        ])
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
    // The ProgramData flag differs between networks and is reported, never required.
    const flagged = loaderSurvey(programs, [
        header(true, 1), header(false, 0), header(true, 1), header(false, 1)
    ]);
    assert(brokenAssumptions(flagged).length == 0);
    assert(flagged["executableProgramData"].array.length == 2);
    assert(flagged["immutablePrograms"].array.length == 1 && flagged["immutablePrograms"][0].str == "B");
    assert(flagged["deploySlotRange"][0].get!ulong == 7 && flagged["deploySlotRange"][1].get!ulong == 7);

    // A foreign owner, a wrong tag and a missing account each break the ProgramData binding.
    const unbound = loaderSurvey(programs, [
        header(false, 1), header(false, 1, "11111111111111111111111111111111"),
        header(false, 1, upgradeableLoader, 1), JSONValue(null)
    ]);
    assert(unbound["validProgramDataCount"].get!ulong == 1);
    assert(unbound["missingOrMalformed"].array.length == 3);
    assert(brokenAssumptions(unbound) == [
        "ProgramData is loader-owned with tag 3 (3 of 4 deployed programs disagree)"
    ]);

    auto idle = [program("A", a[], false), program("B", b[])];
    assert(brokenAssumptions(loaderSurvey(idle, [header(true, 1), header(true, 1)])) == [
        "Program accounts are executable (1 of 2 deployed programs disagree)"
    ]);
    writeln("PASS loader survey: base58, ProgramData binding and both network assumptions can fail");
}
