/// Read-only probe of a deployed kernel. Builds an unsigned offer and only simulates it; it never signs or sends.
module live_kernel_probe;

import host.base58 : decode58, encode58;
import host.elf : little;
import host.job_fixtures : jobInput;
import std.base64 : Base64;
import std.conv : to;
import std.exception : enforce;
import std.json : JSONOptions, JSONValue, parseJSON;
import std.net.curl : HTTP, post;
import std.process : execute;
import std.stdio : writeln;

private enum systemKey = "11111111111111111111111111111111";
private enum budgetKey = "ComputeBudget111111111111111111111111111111";
private enum ulong price = 2_000_000;

private JSONValue rpc(string endpoint, string method, JSONValue[] params)
{
    auto request = JSONValue([
        "jsonrpc": JSONValue("2.0"),
        "id": JSONValue(1),
        "method": JSONValue(method)
    ]);
    request["params"] = JSONValue(params);
    auto http = HTTP(endpoint);
    http.addRequestHeader("Content-Type", "application/json");
    auto response = parseJSON(post(endpoint, request.toString(JSONOptions.doNotEscapeSlashes), http)
            .idup);
    enforce(!("error" in response.object), method ~ ": " ~ response.toString);
    return response["result"];
}

private ubyte[] accountBytes(string endpoint, string key)
{
    const options = parseJSON(`{"commitment":"confirmed","encoding":"base64"}`);
    const value = rpc(endpoint, "getAccountInfo", [JSONValue(key), options])["value"];
    enforce(!value.isNull, "no such account: " ~ key);
    return Base64.decode(value["data"][0].str);
}

private string derivedAddress(string program, string payer, ulong nonce)
{
    const result = execute([
        "solana", "--config", "/dev/null", "find-program-derived-address", "--output", "json", program,
        "hex:6165612d6b312d6a6f62000000000000", "pubkey:" ~ payer, "u64le:" ~ nonce.to!string
    ]);
    enforce(result.status == 0, "PDA derivation failed: " ~ result.output);
    return parseJSON(result.output)["address"].str;
}

private ubyte[] repeated(ubyte value)
{
    auto bytes = new ubyte[32];
    bytes[] = value;
    return bytes;
}

private ubyte[] offerWire(ulong nonce, ulong slot)
{
    ubyte[] payload;
    foreach (value; [nonce, price, slot + 10_000, slot + 20_000, 20_000_000UL, 25_000_000UL])
        payload ~= little(value);
    const input = jobInput(true);
    payload ~= repeated(9) ~ repeated(4) ~ repeated(5) ~ little(input.length)[0 .. 2] ~ input;
    return [cast(ubyte) 0, cast(ubyte) 1] ~ little(payload.length)[0 .. 2] ~ payload;
}

private ubyte[] compact(size_t value)
{
    return value < 128 ? [cast(ubyte) value] : [
        cast(ubyte)(value & 127 | 128), cast(ubyte)(value >> 7)
    ];
}

private string unsignedOffer(string payer, string job, string program, string programData, ulong slot, ulong nonce)
{
    // Fee payer first, then writable, then read-only accounts; one signature slot left empty.
    const keys = [payer, job, program, programData, systemKey, budgetKey];
    const instruction = offerWire(nonce, slot);
    ubyte[] message = cast(ubyte[])[1, 0, 4] ~ compact(keys.length);
    foreach (key; keys)
        message ~= decode58(key);
    message ~= new ubyte[32] ~ [cast(ubyte) 2];
    message ~= cast(ubyte[])[5, 0, 5, 2] ~ little(1_400_000)[0 .. 4];
    message ~= cast(ubyte[])[2] ~ compact(6) ~ cast(ubyte[])[1, 0, 0, 2, 3, 4];
    message ~= compact(instruction.length) ~ instruction;
    return Base64.encode(compact(1) ~ new ubyte[64] ~ message);
}

int main(string[] args)
{
    enforce(args.length == 6 && args[1] == "simulate-offer",
            "usage: live_kernel_probe simulate-offer RPC KERNEL_PROGRAM PAYER_ADDRESS NONCE");
    const endpoint = args[2], program = args[3], payer = args[4], nonce = args[5].to!ulong;
    const header = accountBytes(endpoint, program);
    enforce(header.length == 36 && header[0] == 2, "not an upgradeable-loader program account");
    const programData = encode58(header[4 .. 36]);
    const slot = rpc(endpoint, "getSlot", [parseJSON(`{"commitment":"confirmed"}`)]).integer;
    const job = derivedAddress(program, payer, nonce);
    const options = parseJSON(`{"commitment":"confirmed","encoding":"base64",`
            ~ `"replaceRecentBlockhash":true,"sigVerify":false}`);
    const wire = unsignedOffer(payer, job, program, programData, slot, nonce);
    auto result = rpc(endpoint, "simulateTransaction", [JSONValue(wire), options]);
    const outcome = JSONValue([
        "job": JSONValue(job),
        "slot": JSONValue(slot),
        "err": result["value"]["err"],
        "unitsConsumed": result["value"]["unitsConsumed"],
        "logs": result["value"]["logs"]
    ]);
    writeln(outcome.toPrettyString);
    return result["value"]["err"].isNull ? 0 : 1;
}
