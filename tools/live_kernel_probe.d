/// Probe of a deployed kernel: simulates an unsigned offer, or runs the good path with throwaway seed files.
module live_kernel_probe;

import core.thread : Thread;
import core.time : dur;
import host.base58 : decode58, encode58;
import host.elf : little;
import host.job_fixtures : jobInput, jobOutput;
import std.base64 : Base64;
import std.conv : to;
import std.digest : toHexString;
import std.digest.sha : sha256Of;
import std.string : toLower;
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

private struct Key
{
    ubyte[32] publicKey;
    ubyte[64] secretKey;

    string address() const
    {
        return encode58(publicKey[]);
    }
}

private struct Role
{
    string key;
    bool signer, writable;
}

private Key keyFromSeed(string file)
{
    const seed = cast(const(ubyte)[]) read(file);
    enforce(seed.length == 32, "seed file must hold exactly 32 bytes");
    Key key;
    enforce(crypto_sign_seed_keypair(key.publicKey.ptr, key.secretKey.ptr, seed.ptr) == 0,
            "key derivation");
    return key;
}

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

private JSONValue accountInfo(string endpoint, string key)
{
    const options = parseJSON(`{"commitment":"confirmed","encoding":"base64"}`);
    return rpc(endpoint, "getAccountInfo", [JSONValue(key), options])["value"];
}

private ubyte[] accountBytes(string endpoint, string key)
{
    const value = accountInfo(endpoint, key);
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

private ubyte[] framed(ubyte opcode, const(ubyte)[] payload)
{
    return [opcode, cast(ubyte) 1] ~ little(payload.length)[0 .. 2] ~ payload;
}

private ubyte[] offerWire(ulong nonce, ulong slot, const(ubyte)[] worker, const(ubyte)[] beneficiary,
        const(ubyte)[] refund)
{
    ubyte[] payload;
    foreach (value; [nonce, price, slot + 10_000, slot + 20_000, 20_000_000UL, 25_000_000UL])
        payload ~= little(value);
    const input = jobInput(true);
    payload ~= worker ~ beneficiary ~ refund ~ little(input.length)[0 .. 2] ~ input;
    return framed(0, payload);
}

/// Accept, submit, pay and cancel carry the job's nonce and terms hash, copied from the stored record.
private ubyte[] transitionWire(ubyte opcode, const(ubyte)[] record)
{
    auto payload = record[20 .. 28].dup ~ record[224 .. 256];
    if (opcode == 2)
    {
        const output = jobOutput(true);
        payload ~= little(output.length)[0 .. 2] ~ output;
    }
    return framed(opcode, payload);
}

private ubyte[] compact(size_t value)
{
    return value < 128 ? [cast(ubyte) value] : [
        cast(ubyte)(value & 127 | 128), cast(ubyte)(value >> 7)
    ];
}

/// Sorts the roles into Solana's four account groups, fee payer first, and returns the message.
private ubyte[] message(string payer, const(Role)[] roles, string program, const(ubyte)[] instruction,
        const(ubyte)[] blockhash, out string[] signers)
{
    Role[] merged;
    foreach (role; [Role(payer, true, true)] ~ roles ~ [Role(program)])
    {
        size_t found = merged.length;
        foreach (i, previous; merged)
            if (previous.key == role.key)
                found = i;
        if (found == merged.length)
            merged ~= role;
        else
        {
            merged[found].signer |= role.signer;
            merged[found].writable |= role.writable;
        }
    }
    Role[] ordered;
    foreach (category; 0 .. 4)
        foreach (role; merged)
            if ((role.signer ? 0 : 2) + (role.writable ? 0 : 1) == category)
                ordered ~= role;
    enforce(ordered[0].signer && ordered[0].writable, "the fee payer must come first");
    ubyte indexOf(string key)
    {
        foreach (i, role; ordered)
            if (role.key == key)
                return cast(ubyte) i;
        throw new Exception("missing role " ~ key);
    }

    ubyte signerCount, readonlySigners, readonlyOthers;
    foreach (role; ordered)
    {
        signerCount += role.signer;
        readonlySigners += role.signer && !role.writable;
        readonlyOthers += !role.signer && !role.writable;
        if (role.signer)
            signers ~= role.key;
    }
    ubyte[] bytes = [signerCount, readonlySigners, readonlyOthers] ~ compact(ordered.length);
    foreach (role; ordered)
        bytes ~= decode58(role.key);
    // One instruction, no ComputeBudget: the default 200000 units cover every kernel step.
    bytes ~= blockhash ~ [cast(ubyte) 1, indexOf(program)] ~ compact(roles.length);
    foreach (role; roles)
        bytes ~= indexOf(role.key);
    return bytes ~ compact(instruction.length) ~ instruction;
}

private string wireOf(const(ubyte)[][] signatures, const(ubyte)[] bytes)
{
    ubyte[] all = compact(signatures.length);
    foreach (signature; signatures)
        all ~= signature;
    return Base64.encode(all ~ bytes);
}

private string programDataOf(string endpoint, string program)
{
    const header = accountBytes(endpoint, program);
    enforce(header.length == 36 && header[0] == 2, "not an upgradeable-loader program account");
    return encode58(header[4 .. 36]);
}

private ulong currentSlot(string endpoint)
{
    return rpc(endpoint, "getSlot", [parseJSON(`{"commitment":"confirmed"}`)]).integer;
}

private Role[] offerRoles(string job, string payer, string program, string programData)
{
    return [
        Role(job, false, true), Role(payer, true), Role(payer, true, true), Role(program),
        Role(programData), Role(systemKey)
    ];
}

private int simulate(string endpoint, string program, string payer, ulong nonce)
{
    const slot = currentSlot(endpoint);
    const job = derivedAddress(program, payer, nonce);
    const options = parseJSON(`{"commitment":"confirmed","encoding":"base64",`
            ~ `"replaceRecentBlockhash":true,"sigVerify":false}`);
    string[] signers;
    const bytes = message(payer, offerRoles(job, payer, program, programDataOf(endpoint, program)), program,
            offerWire(nonce, slot, repeated(9), repeated(4), repeated(5)), new ubyte[32], signers);
    auto result = rpc(endpoint, "simulateTransaction", [
        JSONValue(wireOf([new ubyte[64]], bytes)), options
    ]);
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

private struct Step
{
    string name, payer;
    Role[] roles;
    ubyte[] instruction;
}

/// Signs with the named throwaway keys, checks the signed bytes in simulation, then sends and waits.
private JSONValue send(string endpoint, string program, const(Key)[] keys, Step step)
{
    const hash = decode58(rpc(endpoint, "getLatestBlockhash", [])["value"]["blockhash"].str);
    string[] signers;
    const bytes = message(step.payer, step.roles, program, step.instruction, hash, signers);
    const(ubyte)[][] signatures;
    foreach (signer; signers)
    {
        bool found;
        foreach (key; keys)
            if (key.address == signer)
            {
                ubyte[64] signature;
                ulong length;
                enforce(crypto_sign_detached(signature.ptr, &length, bytes.ptr, bytes.length,
                        key.secretKey.ptr) == 0 && length == 64, "signing");
                signatures ~= signature.dup;
                found = true;
            }
        enforce(found, "no throwaway key for signer " ~ signer);
    }
    const wire = wireOf(signatures, bytes);
    auto check = rpc(endpoint, "simulateTransaction", [
        JSONValue(wire),
        parseJSON(`{"commitment":"confirmed","encoding":"base64","sigVerify":true}`)
    ])["value"];
    enforce(check["err"].isNull, step.name ~ " fails in simulation: " ~ check["err"].toString);
    const sent = rpc(endpoint, "sendTransaction", [
        JSONValue(wire), parseJSON(`{"encoding":"base64","skipPreflight":true}`)
    ]).str;
    auto status = awaitStatus(endpoint, sent);
    enforce(status["err"].isNull, step.name ~ " failed on chain: " ~ status["err"].toString);
    return JSONValue([
        "step": JSONValue(step.name),
        "signature": JSONValue(sent),
        "confirmation": status["confirmationStatus"],
        "units": check["unitsConsumed"]
    ]);
}

private ubyte[] jobRecord(string endpoint, string job, ubyte phase)
{
    const bytes = accountBytes(endpoint, job);
    enforce(bytes.length == 1280 && bytes[0 .. 8] == cast(const(ubyte)[]) "AEAOBL01"
            && bytes[8] == 1 && bytes[9] == phase, "job is not in phase " ~ phase.to!string);
    return bytes.dup;
}

private JSONValue snapshot(string endpoint, string label, string job, string payer)
{
    auto account = accountInfo(endpoint, job);
    const bytes = Base64.decode(account["data"][0].str);
    return JSONValue([
        "after": JSONValue(label),
        "phase": JSONValue(bytes[9]),
        "jobLamports": account["lamports"],
        "payerLamports": accountInfo(endpoint, payer)["lamports"]
    ]);
}

/// One kernel, one throwaway customer and worker. The customer is also the beneficiary and refund
/// address, so every escrow comes back to a key this run owns.
private struct Session
{
    string endpoint, program, programData;
    Key payer, worker;

    const(Key)[] keys() const
    {
        return [payer, worker];
    }

    string me() const
    {
        return payer.address;
    }

    string job(ulong nonce) const
    {
        return derivedAddress(program, me, nonce);
    }
}

private Session session(string endpoint, string program, string payerSeed, string workerSeed)
{
    enforce(sodium_init() >= 0, "sodium_init");
    return Session(endpoint, program, programDataOf(endpoint, program), keyFromSeed(payerSeed),
            workerSeed.length ? keyFromSeed(workerSeed) : Key.init);
}

private JSONValue offerJob(const Session s, ulong nonce, ref JSONValue[] report)
{
    auto offer = Step("offer", s.me, offerRoles(s.job(nonce), s.me, s.program, s.programData),
            offerWire(nonce, currentSlot(s.endpoint), s.worker.publicKey[], s.payer.publicKey[],
            s.payer.publicKey[]));
    report ~= send(s.endpoint, s.program, s.keys, offer);
    report ~= snapshot(s.endpoint, "offer", s.job(nonce), s.me);
    return JSONValue(jobRecord(s.endpoint, s.job(nonce), 1).length);
}

private void cancelJob(const Session s, ulong nonce, ref JSONValue[] report)
{
    const job = s.job(nonce);
    const offered = jobRecord(s.endpoint, job, 1);
    report ~= send(s.endpoint, s.program, s.keys, Step("cancel", s.me,
            [Role(job, false, true), Role(s.me, false, true), Role(s.me, true)],
            transitionWire(5, offered)));
    report ~= snapshot(s.endpoint, "cancel", job, s.me);
    enforce(jobRecord(s.endpoint, job, 5).length == 1280, "the cancelled job record");
}

private int goodPath(string endpoint, string program, string payerSeed, string workerSeed, ulong nonce)
{
    const s = session(endpoint, program, payerSeed, workerSeed);
    const job = s.job(nonce);
    JSONValue[] report;
    offerJob(s, nonce, report);
    const offered = jobRecord(endpoint, job, 1);
    report ~= send(endpoint, program, s.keys, Step("accept", s.me,
            [Role(job, false, true), Role(s.worker.address, true)], transitionWire(1, offered)));
    report ~= snapshot(endpoint, "accept", job, s.me);
    const accepted = jobRecord(endpoint, job, 2);
    report ~= send(endpoint, program, s.keys, Step("submit", s.me, [Role(job, false, true)],
            transitionWire(2, accepted)));
    report ~= snapshot(endpoint, "submit", job, s.me);
    const earned = jobRecord(endpoint, job, 3);
    report ~= send(endpoint, program, s.keys, Step("pay", s.me,
            [Role(job, false, true), Role(s.me, false, true)], transitionWire(3, earned)));
    report ~= snapshot(endpoint, "pay", job, s.me);
    enforce(jobRecord(endpoint, job, 4).length == 1280, "the paid job record");
    writeln(JSONValue(report).toPrettyString);
    return 0;
}

private int offerThenCancel(string endpoint, string program, string payerSeed, string workerSeed,
        ulong nonce)
{
    const s = session(endpoint, program, payerSeed, workerSeed);
    JSONValue[] report;
    offerJob(s, nonce, report);
    cancelJob(s, nonce, report);
    writeln(JSONValue(report).toPrettyString);
    return 0;
}

private int cancelExisting(string endpoint, string program, string payerSeed, ulong nonce)
{
    const s = session(endpoint, program, payerSeed, null);
    JSONValue[] report;
    cancelJob(s, nonce, report);
    writeln(JSONValue(report).toPrettyString);
    return 0;
}

/// Reads a kernel's ProgramData back: length, hash of the ELF after the 45-byte header, authority.
private int verify(string endpoint, string program)
{
    const programData = programDataOf(endpoint, program);
    const bytes = accountBytes(endpoint, programData);
    enforce(bytes.length > 45 && bytes[0] == 3, "not an upgradeable-loader ProgramData account");
    const digest = sha256Of(bytes[45 .. $]);
    const outcome = JSONValue([
        "program": JSONValue(program),
        "programData": JSONValue(programData),
        "length": JSONValue(bytes.length),
        "sha256AfterHeader": JSONValue(digest.toHexString.idup.toLower),
        "authorityRemoved": JSONValue(bytes[12] == 0)
    ]);
    writeln(outcome.toPrettyString);
    return 0;
}

/// Prints the buffer account a deploy created, given the signature the CLI printed for it.
private int bufferOf(string endpoint, string signature)
{
    const transaction = rpc(endpoint, "getTransaction", [
        JSONValue(signature), parseJSON(`{"encoding":"json","maxSupportedTransactionVersion":0}`)
    ]);
    enforce(!transaction.isNull, "no such transaction: " ~ signature);
    writeln(transaction["transaction"]["message"]["accountKeys"][1].str);
    return 0;
}

/// Prints the offer instruction bytes in hex, for tools that build their own transaction.
private int printWire(string endpoint, ulong nonce)
{
    writeln(offerWire(nonce, currentSlot(endpoint), repeated(9), repeated(4), repeated(5))
            .toHexString);
    return 0;
}

private enum usage = "usage: live_kernel_probe simulate-offer RPC KERNEL PAYER_ADDRESS NONCE\n"
    ~ "       live_kernel_probe offer-wire RPC KERNEL - NONCE\n"
    ~ "       live_kernel_probe lifecycle RPC KERNEL PAYER_SEED WORKER_SEED NONCE\n"
    ~ "       live_kernel_probe offer-cancel RPC KERNEL PAYER_SEED WORKER_SEED NONCE\n"
    ~ "       live_kernel_probe cancel RPC KERNEL PAYER_SEED NONCE\n"
    ~ "       live_kernel_probe verify RPC KERNEL - 0\n"
    ~ "       live_kernel_probe buffer-of RPC SIGNATURE - 0";

int main(string[] args)
{
    enforce(args.length >= 6, usage);
    const nonce = args[$ - 1].to!ulong;
    switch (args[1])
    {
    case "simulate-offer":
        return simulate(args[2], args[3], args[4], nonce);
    case "offer-wire":
        return printWire(args[2], nonce);
    case "buffer-of":
        return bufferOf(args[2], args[3]);
    case "verify":
        return verify(args[2], args[3]);
    case "cancel":
        return cancelExisting(args[2], args[3], args[4], nonce);
    case "lifecycle":
        enforce(args.length == 7, usage);
        return goodPath(args[2], args[3], args[4], args[5], nonce);
    case "offer-cancel":
        enforce(args.length == 7, usage);
        return offerThenCancel(args[2], args[3], args[4], args[5], nonce);
    default:
        throw new Exception(usage);
    }
}
