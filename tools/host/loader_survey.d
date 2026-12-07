/// Pure reading of upgradeable-loader accounts as RPC returns them. No network access.
module host.loader_survey;

import host.elf : readLE;
import std.algorithm : filter, fold, map, max, min, until;
import std.array : array;
import std.base64 : Base64;
import std.bigint : BigInt;
import std.conv : to;
import std.exception : enforce;
import std.json : JSONType, JSONValue;
import std.range : chain, recurrence, repeat, retro, walkLength, zip;

enum upgradeableLoader = "BPFLoaderUpgradeab1e11111111111111111111111";

string base58(const(ubyte)[] bytes)
{
    enum alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const zeroes = bytes.until!(b => b != 0).walkLength;
    auto value = bytes.fold!((total, b) => total * 256 + b)(BigInt(0));
    const digits = recurrence!((state, n) => state[n - 1] / 58)(value).until!(v => v == 0)
        .map!(v => alphabet[cast(size_t)(v % 58)])
        .array;
    return chain('1'.repeat(zeroes), digits.retro).to!string;
}

struct ProgramData
{
    string program;
    string address;
    bool programExecutable;
    bool found;
    bool loaderOwned;
    bool tagged;
    bool executable;
    bool immutableCode;
    ulong deploySlot;
}

/// A Program account is LE32 tag 2 followed by the ProgramData key.
string programDataAddress(JSONValue program)
{
    const data = Base64.decode(program["account"]["data"][0].str);
    enforce(data.length == 36 && readLE(data, 0, 4) == 2,
            "malformed Program account: " ~ program["pubkey"].str);
    return base58(data[4 .. 36]);
}

private ProgramData observed(string program, string address, bool programExecutable, JSONValue account)
{
    const header = Base64.decode(account["data"][0].str);
    const complete = header.length >= 13;
    return ProgramData(program, address, programExecutable, true,
            account["owner"].str == upgradeableLoader,
            complete && readLE(header, 0, 4) == 3, account["executable"].boolean,
            complete && header[12] == 0, complete ? readLE(header, 4, 8) : 0);
}

ProgramData programData(JSONValue program, JSONValue account)
{
    const key = program["pubkey"].str, address = programDataAddress(program);
    const flagged = program["account"]["executable"].boolean;
    return account.type == JSONType.object ? observed(key, address, flagged,
            account) : ProgramData(key, address, flagged);
}

private JSONValue programs(const ProgramData[] facts)
{
    return JSONValue(facts.map!(fact => fact.program).array);
}

private JSONValue assumption(string name, string[] requiredBy, size_t counterexamples, size_t outOf)
{
    return JSONValue([
        "name": JSONValue(name),
        "requiredBy": JSONValue(requiredBy),
        "holds": JSONValue(counterexamples == 0),
        "counterexamples": JSONValue(counterexamples),
        "outOf": JSONValue(outOf)
    ]);
}

/// Compares deployed programs with what the harness still requires of them.
JSONValue loaderSurvey(JSONValue[] programAccounts, JSONValue[] headers)
{
    enforce(programAccounts.length == headers.length, "one ProgramData header per program");
    const every = zip(programAccounts, headers).map!(pair => programData(pair[0], pair[1])).array;
    const valid = every.filter!(fact => fact.found && fact.loaderOwned && fact.tagged).array;
    const executable = valid.filter!(fact => fact.executable).array;
    const unbound = every.filter!(fact => !(fact.found && fact.loaderOwned && fact.tagged)).array;
    const inert = every.filter!(fact => !fact.programExecutable).array;
    const slots = valid.map!(fact => fact.deploySlot).array;
    return JSONValue([
        "loader": JSONValue(upgradeableLoader),
        "programCount": JSONValue(every.length),
        "validProgramDataCount": JSONValue(valid.length),
        "missingOrMalformed": programs(unbound),
        "executableProgramData": programs(executable),
        "nonexecutableProgramData": programs(valid.filter!(fact => !fact.executable).array),
        "immutablePrograms": programs(valid.filter!(fact => fact.immutableCode).array),
        "deploySlotRange": JSONValue([slots.fold!min(ulong.max), slots.fold!max(0UL)]),
        "assumptions": JSONValue([
            assumption("Program accounts are executable", [
                "source/aea/executable.d", "source/aea/job_deployment.d"
            ], inert.length, every.length),
            assumption("ProgramData is loader-owned with tag 3", [
                "source/aea/executable.d", "source/aea/job_deployment.d",
                "source/aea/worker_job_trust.d"
            ], unbound.length, every.length)
        ])
    ]);
}

string[] brokenAssumptions(JSONValue survey)
{
    return survey["assumptions"].array
        .filter!(entry => !entry["holds"].boolean)
        .map!(entry => entry["name"].str ~ " (" ~ entry["counterexamples"].toString
                ~ " of " ~ entry["outOf"].toString ~ " deployed programs disagree)")
        .array;
}
