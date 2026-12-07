/// Read-only RPC inspection. No key access, signatures or transaction methods.
module host.network;
import host.elf : readLE;
import host.deploy : Artifact, fundingPlan;
import host.loader_survey : loaderSurvey, programDataAddress, upgradeableLoader;
import std.algorithm : map;
import std.array : array, join;
import std.range : chunks;
import std.net.curl : HTTP, post;
import std.json : JSONValue, JSONType, parseJSON, toJSON;
import std.exception : enforce;
import std.base64 : Base64;
import std.datetime.systime : Clock;
import core.time : dur;
import std.digest.sha : sha256Of;
import std.digest : toHexString;
import std.string : toLower;
import std.conv : to;

private ulong unsignedNumber(JSONValue value)
{
    if (value.type == JSONType.integer)
    {
        enforce(value.integer >= 0, "negative RPC integer");
        return cast(ulong) value.integer;
    }
    enforce(value.type == JSONType.uinteger, "noninteger RPC value");
    return value.uinteger;
}

enum slonanaGenesis = "91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n";

/// One endpoint, numbered requests and a record of every exchange.
struct RpcSession
{
    string endpoint;
    JSONValue[] observations;
    ulong id;

    JSONValue call(string method, JSONValue[] params = [])
    {
        auto request = parseJSON("{}");
        request["jsonrpc"] = "2.0";
        request["id"] = ++id;
        request["method"] = method;
        request["params"] = JSONValue(params);
        auto client = HTTP();
        client.addRequestHeader("Content-Type", "application/json");
        client.operationTimeout = dur!"seconds"(20);
        client.connectTimeout = dur!"seconds"(10);
        const raw = post(endpoint, toJSON(request), client);
        enforce(client.statusLine.code == 200, "HTTP status " ~ to!string(client.statusLine.code));
        auto response = parseJSON(raw);
        enforce(unsignedNumber(response["id"]) == id, "RPC response ID mismatch: " ~ method);
        enforce("result" in response.object, "RPC result missing: " ~ method);
        enforce(!("error" in response.object), "RPC returned an error: " ~ method);
        auto observation = parseJSON("{}");
        observation["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
        observation["request"] = request;
        observation["response"] = response;
        observation["responseSha256"] = toHexString(sha256Of(cast(const(ubyte)[]) raw)).toLower;
        observations ~= observation;
        return response["result"];
    }
}

/// Every upgradeable program on the network, checked against what the harness requires.
JSONValue surveyLoader(ref RpcSession session)
{
    auto programs = session.call("getProgramAccounts", [
        JSONValue(upgradeableLoader),
        parseJSON(`{"commitment":"finalized","encoding":"base64","filters":[{"dataSize":36}]}`)
    ]).array;
    const headerSlice = parseJSON(
            `{"commitment":"finalized","encoding":"base64","dataSlice":{"offset":0,"length":45}}`);
    // Each chunk is one RPC call, so the calls are made once, eagerly, before joining.
    auto headers = programs.map!(program => JSONValue(programDataAddress(program)))
        .array
        .chunks(100)
        .map!(keys => session.call("getMultipleAccounts", [
            JSONValue(keys), headerSlice
    ])["value"].array)
        .array
        .join;
    return loaderSurvey(programs, headers);
}

/// Rent and fee facts plus the deployer's balance, turned into a funding plan.
JSONValue deployPreflight(string endpoint, string deployer, Artifact[] artifacts)
{
    auto session = RpcSession(endpoint);
    enforce(session.call("getGenesisHash").str == slonanaGenesis, "wrong network genesis");
    const commitment = parseJSON(`{"commitment":"finalized"}`);
    ulong rent(ulong bytes)
    {
        return unsignedNumber(session.call("getMinimumBalanceForRentExemption",
                [JSONValue(bytes), commitment]));
    }

    const fee = unsignedNumber(session.call("getRecentBlockhash")["value"]["feeCalculator"]["lamportsPerSignature"]);
    const balance = unsignedNumber(session.call("getBalance", [
        JSONValue(deployer), commitment
    ])["value"]);
    auto report = parseJSON("{}");
    report["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    report["endpoint"] = endpoint;
    report["genesis"] = slonanaGenesis;
    report["deployer"] = deployer;
    report["funding"] = fundingPlan(artifacts, &rent, fee, balance);
    report["upgradeableLoader"] = surveyLoader(session);
    return report;
}

JSONValue inspectNetwork(string endpoint)
{
    enum genesis = slonanaGenesis;
    string[2][] features = [
        ["http_oracle", "Cu7EepxcnvNv6ZihdcrMCwsdWT7mFcTXd82rd59d1K8H"],
        ["timer_program_cpi", "9qgq7EnBgo5puGuD17BtFgePqcH382jv9XumY6LoeLrk"],
        ["http_oracle_cpi", "F3BhLzYCdNHxVhNiKKc4HnCgfvfe3jveEyy7TK8RVbSM"],
        ["http_oracle_post_4k", "CqNpvsa5G9fpdkj51W1EopWTgcEX4wL2CoNdM1n1xFQM"],
        ["cpi_caller_account_sync", "2Xv46iJBCSKE4mGVTW2p4UWC79sM4PqHHiZUmkvXpzrM"]
    ];
    auto session = RpcSession(endpoint);
    JSONValue rpc(string method, JSONValue[] params = [])
    {
        return session.call(method, params);
    }

    enforce(rpc("getGenesisHash").str == genesis, "wrong network genesis");
    const versionInfo = rpc("getVersion"), commitment = parseJSON(`{"commitment":"finalized"}`);
    const slot = unsignedNumber(rpc("getSlot", [commitment]));
    JSONValue[] keys;
    foreach (f; features)
        keys ~= JSONValue(f[1]);
    auto accounts = rpc("getMultipleAccounts", [
        JSONValue(keys), parseJSON(`{"commitment":"finalized","encoding":"base64"}`)
    ])["value"].array;
    enforce(accounts.length == features.length, "feature count");
    JSONValue[] checks;
    foreach (i, f; features)
    {
        const account = accounts[i];
        enforce(account["owner"].str == "Feature111111111111111111111111111111111111",
                "feature owner: " ~ f[0]);
        enforce(!account["executable"].boolean, "executable feature account: " ~ f[0]);
        enforce(account["data"][1].str == "base64", "feature encoding: " ~ f[0]);
        auto data = Base64.decode(account["data"][0].str);
        enforce(data.length == 9, "feature account length: " ~ f[0]);
        enforce(data[0] == 1, "feature inactive: " ~ f[0]);
        enforce(readLE(data, 1, 8) <= slot, "feature activation in future: " ~ f[0]);
        auto check = parseJSON("{}");
        check["name"] = f[0];
        check["address"] = f[1];
        check["owner"] = account["owner"];
        check["activeAt"] = readLE(data, 1, 8);
        check["valid"] = true;
        checks ~= check;
    }
    JSONValue[] rents;
    foreach (size; [64, 323, 347, 4096, 8192])
    {
        auto r = parseJSON("{}");
        r["bytes"] = size;
        r["lamports"] = rpc("getMinimumBalanceForRentExemption", [JSONValue(size), commitment]);
        rents ~= r;
    }
    auto report = parseJSON("{}");
    report["upgradeableLoader"] = surveyLoader(session);
    report["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    report["endpoint"] = endpoint;
    report["genesis"] = genesis;
    report["version"] = versionInfo;
    report["finalizedSlot"] = slot;
    report["atomicSnapshot"] = false;
    report["runtimeExecutionProven"] = false;
    report["features"] = JSONValue(checks);
    report["rentExamples"] = JSONValue(rents);
    report["observations"] = JSONValue(session.observations);
    return report;
}
