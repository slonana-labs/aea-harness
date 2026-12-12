/// Probe of a deployed kernel: simulates an unsigned offer, or sends one signed by a throwaway seed file.
module live_kernel_probe;

import core.thread : Thread;
import core.time : dur;
import host.base58 : decode58, encode58;
import host.elf : little;
import host.job_fixtures : jobInput;
import std.base64 : Base64;
import std.conv : to;
import std.digest : toHexString;
import std.exception : enforce;
import std.file : read;
import std.json : JSONOptions, JSONValue, parseJSON;
import std.net.curl : HTTP, post;
import std.process : execute;
import std.stdio : stderr, writeln;

extern (C) int sodium_init();
extern (C) int crypto_sign_seed_keypair(ubyte* publicKey, ubyte* secretKey, const(ubyte)* seed);
extern (C) int crypto_sign_detached(ubyte* signature, ulong* signatureLength,
        const(ubyte)* message, ulong messageLength, const(ubyte)* secretKey);

private enum systemKey = "11111111111111111111111111111111";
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

private ubyte[] offerMessage(string payer, string job, string program, string programData,
        ulong slot, ulong nonce, const(ubyte)[] blockhash)
{
    // Fee payer first, then writable, then read-only accounts.
    const keys = [payer, job, program, programData, systemKey];
    const instruction = offerWire(nonce, slot);
    ubyte[] message = cast(ubyte[])[1, 0, 3] ~ compact(keys.length);
    foreach (key; keys)
        message ~= decode58(key);
    message ~= blockhash ~ [cast(ubyte) 1];
    message ~= cast(ubyte[])[2] ~ compact(6) ~ cast(ubyte[])[1, 0, 0, 2, 3, 4];
    message ~= compact(instruction.length) ~ instruction;
    return message;
}

private string wireOf(const(ubyte)[] signature, const(ubyte)[] message)
{
    return Base64.encode(compact(1) ~ signature ~ message);
}

private struct Chain
{
    string endpoint, program, programData;
    ulong slot;
}

private Chain observe(string endpoint, string program)
{
    const header = accountBytes(endpoint, program);
    enforce(header.length == 36 && header[0] == 2, "not an upgradeable-loader program account");
    const slot = rpc(endpoint, "getSlot", [parseJSON(`{"commitment":"confirmed"}`)]).integer;
    return Chain(endpoint, program, encode58(header[4 .. 36]), slot);
}

private int simulate(string endpoint, string program, string payer, ulong nonce)
{
    const chain = observe(endpoint, program);
    const job = derivedAddress(program, payer, nonce);
    const options = parseJSON(`{"commitment":"confirmed","encoding":"base64",`
            ~ `"replaceRecentBlockhash":true,"sigVerify":false}`);
    const message = offerMessage(payer, job, program, chain.programData, chain.slot, nonce, new ubyte[32]);
    auto result = rpc(endpoint, "simulateTransaction", [
        JSONValue(wireOf(new ubyte[64], message)), options
    ]);
    const outcome = JSONValue([
        "job": JSONValue(job),
        "slot": JSONValue(chain.slot),
        "err": result["value"]["err"],
        "unitsConsumed": result["value"]["unitsConsumed"],
        "logs": result["value"]["logs"]
    ]);
    writeln(outcome.toPrettyString);
    return result["value"]["err"].isNull ? 0 : 1;
}

private JSONValue awaitStatus(string endpoint, string signature)
{
    foreach (_; 0 .. 120)
    {
        const statuses = rpc(endpoint, "getSignatureStatuses", [
            JSONValue([JSONValue(signature)])
        ])["value"][0];
        if (!statuses.isNull)
            return statuses;
        Thread.sleep(dur!"msecs"(500));
    }
    throw new Exception("no status for " ~ signature);
}

/// Signs with a throwaway seed file that holds only this run's dust; never the deploy key.
private int send(string endpoint, string program, string seedFile, ulong nonce)
{
    const seed = cast(const(ubyte)[]) read(seedFile);
    enforce(seed.length == 32, "seed file must hold exactly 32 bytes");
    enforce(sodium_init() >= 0, "sodium_init");
    ubyte[32] publicKey;
    ubyte[64] secretKey;
    enforce(crypto_sign_seed_keypair(publicKey.ptr, secretKey.ptr, seed.ptr) == 0, "key derivation");
    const payer = encode58(publicKey[]);
    const chain = observe(endpoint, program);
    const job = derivedAddress(program, payer, nonce);
    const hash = decode58(rpc(endpoint, "getLatestBlockhash", [])["value"]["blockhash"].str);
    const message = offerMessage(payer, job, program, chain.programData, chain.slot, nonce, hash);
    ubyte[64] signature;
    ulong length;
    enforce(crypto_sign_detached(signature.ptr, &length, message.ptr, message.length,
            secretKey.ptr) == 0 && length == 64, "signing");
    const wire = wireOf(signature[], message);
    const check = rpc(endpoint, "simulateTransaction", [
        JSONValue(wire), parseJSON(`{"commitment":"confirmed","encoding":"base64","sigVerify":true}`)
    ])["value"];
    stderr.writeln("signed simulation: err=", check["err"], " units=", check["unitsConsumed"]);
    const options = parseJSON(`{"encoding":"base64","skipPreflight":true}`);
    const sent = rpc(endpoint, "sendTransaction", [JSONValue(wire), options]).str;
    auto status = awaitStatus(endpoint, sent);
    auto account = rpc(endpoint, "getAccountInfo", [
        JSONValue(job), parseJSON(`{"commitment":"confirmed","encoding":"base64"}`)
    ])["value"];
    auto outcome = JSONValue([
        "payer": JSONValue(payer),
        "job": JSONValue(job),
        "signature": JSONValue(sent),
        "status": status,
        "jobAccount": account.isNull ? JSONValue(null) : JSONValue([
            "owner": account["owner"],
            "lamports": account["lamports"],
            "dataLength": JSONValue(Base64.decode(account["data"][0].str).length)
        ])
    ]);
    writeln(outcome.toPrettyString);
    return status["err"].isNull ? 0 : 1;
}

/// Prints the offer instruction bytes in hex, for tools that build their own transaction.
private int printWire(string endpoint, string program, ulong nonce)
{
    const chain = observe(endpoint, program);
    writeln(offerWire(nonce, chain.slot).toHexString);
    return 0;
}

int main(string[] args)
{
    enforce(args.length == 6 && (args[1] == "simulate-offer" || args[1] == "send-offer"
            || args[1] == "offer-wire"),
            "usage: live_kernel_probe simulate-offer RPC KERNEL PAYER_ADDRESS NONCE\n"
            ~ "       live_kernel_probe send-offer RPC KERNEL SEED_FILE NONCE\n"
            ~ "       live_kernel_probe offer-wire RPC KERNEL - NONCE");
    const nonce = args[5].to!ulong;
    switch (args[1])
    {
    case "simulate-offer":
        return simulate(args[2], args[3], args[4], nonce);
    case "offer-wire":
        return printWire(args[2], args[3], nonce);
    default:
        return send(args[2], args[3], args[4], nonce);
    }
}
