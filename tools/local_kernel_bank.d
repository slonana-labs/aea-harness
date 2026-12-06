/// Local-bank integration driver. Public deterministic TEST keys only; never
/// reads a wallet. All RPC is restricted to numeric IPv4 loopback, with proxy
/// and redirects disabled, a pinned genesis and an explicit fixture marker.
module local_kernel_bank;

import core.thread : Thread;
import core.time : dur;
import host.elf : little, readLE;
import host.job_fixtures : jobInput, jobOutput, bindJobTerms, jobContentDigest;
import std.algorithm : startsWith;
import std.base64 : Base64;
import std.conv : to;
import std.exception : enforce;
import std.file : mkdirRecurse, write;
import std.format : format;
import std.json : JSONValue, JSONType, parseJSON;
import std.net.curl : HTTP;
import std.path : buildPath;
import std.process : execute;
import std.stdio : writeln;

extern (C) int sodium_init();
extern (C) int crypto_sign_seed_keypair(ubyte* publicKey, ubyte* secretKey, const(ubyte)* seed);
extern (C) int crypto_sign_detached(ubyte* signature, ulong* signatureLength,
        const(ubyte)* message, ulong messageLength, const(ubyte)* secretKey);

private enum alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
private enum programKey = "QWmroo4YnnMqYW3cnxWkFdaTxGD3P7vMSzwMHGbUzwF"; // [6;32]
private enum harnessKey = "YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf"; // [8;32]
private enum systemKey = "11111111111111111111111111111111";
private enum loaderKey = "BPFLoaderUpgradeab1e11111111111111111111111";
private enum budgetKey = "ComputeBudget111111111111111111111111111111";
private enum markerText = "aea-kernel-local-bank-v1";
private enum ulong price = 2_000_000;

private string encode58(const(ubyte)[] bytes)
{
    uint[] digits = [0];
    foreach (value; bytes)
    {
        uint carry = value;
        foreach (ref digit; digits)
        {
            carry += digit * 256;
            digit = carry % 58;
            carry /= 58;
        }
        while (carry)
        {
            digits ~= carry % 58;
            carry /= 58;
        }
    }
    string result;
    size_t zeroes;
    while (zeroes < bytes.length && bytes[zeroes] == 0)
    {
        result ~= '1';
        ++zeroes;
    }
    if (zeroes != bytes.length)
        foreach_reverse (digit; digits)
            result ~= alphabet[digit];
    return result;
}

private ubyte[] decode58(string text)
{
    enforce(text.length >= 32 && text.length <= 44, "invalid public key/base58 hash length");
    auto bytes = new ubyte[32];
    foreach (ch; text)
    {
        uint carry = 58;
        foreach (i, candidate; alphabet)
            if (ch == candidate)
                carry = cast(uint) i;
        enforce(carry < 58, "invalid base58 digit");
        foreach_reverse (ref value; bytes)
        {
            carry += cast(uint) value * 58;
            value = cast(ubyte) carry;
            carry >>= 8;
        }
        enforce(carry == 0, "base58 key overflow");
    }
    enforce(encode58(bytes) == text, "noncanonical base58 key");
    return bytes;
}

private struct TestKey
{
    ubyte[32] publicKey;
    ubyte[64] secretKey;
}

private TestKey testKey(ubyte seedByte)
{
    // These seeds are intentionally public and have no value outside fixtures.
    ubyte[32] seed;
    seed[] = seedByte;
    TestKey key;
    enforce(crypto_sign_seed_keypair(key.publicKey.ptr, key.secretKey.ptr, seed.ptr) == 0,
            "test key generation failed");
    return key;
}

private string repeatedKey(ubyte value)
{
    ubyte[32] key;
    key[] = value;
    return encode58(key[]);
}

private ulong unsignedValue(JSONValue value)
{
    switch (value.type)
    {
    case JSONType.uinteger:
        return value.uinteger;
    case JSONType.integer:
        enforce(value.integer >= 0, "negative RPC integer");
        return cast(ulong) value.integer;
    default:
        throw new Exception("expected RPC integer");
    }
}

private JSONValue accountDump(string key, ulong balance, const(ubyte)[] data = null)
{
    auto value = parseJSON(`{"pubkey":"","account":{"lamports":0,"data":["","base64"],` ~
            `"owner":"11111111111111111111111111111111","executable":false,"rentEpoch":0}}`);
    value["pubkey"] = key;
    value["account"]["lamports"] = balance;
    value["account"]["data"][0] = Base64.encode(data);
    return value;
}

private void fixture(string directory)
{
    mkdirRecurse(directory);
    const payer = testKey(0x31), worker = testKey(0x32);
    auto manifest = parseJSON(`{"fixture":"aea-kernel-local-bank-v1","program":"","accounts":[]}`);
    manifest["program"] = programKey;
    string[] names = ["payer", "worker", "beneficiary", "refund", "marker"];
    string[] keys = [
        encode58(payer.publicKey[]), encode58(worker.publicKey[]),
        repeatedKey(4), repeatedKey(5), repeatedKey(7)
    ];
    JSONValue[] accounts;
    foreach (i, name; names)
    {
        const data = name == "marker" ? cast(const(ubyte)[]) markerText : null;
        const path = buildPath(directory, name ~ ".json");
        auto dump = accountDump(keys[i], i == 0 ? 10_000_000_000UL : 10_000_000UL, data);
        if (name == "refund")
        {
            dump["account"]["owner"] = repeatedKey(17);
            dump["account"]["data"][0] = Base64.encode(cast(const(ubyte)[]) "DAO treasury fixture");
        }
        write(path, dump.toPrettyString);
        auto record = parseJSON(`{"role":"","pubkey":"","file":""}`);
        record["role"] = name;
        record["pubkey"] = keys[i];
        record["file"] = path;
        accounts ~= record;
    }
    manifest["accounts"] = JSONValue(accounts);
    write(buildPath(directory, "manifest.json"), manifest.toPrettyString);
    writeln(manifest.toPrettyString);
}

private class LocalBank
{
    private string endpoint;
    private ulong requestId;

    this(string url)
    {
        enum prefix = "http://127.0.0.1:";
        enforce(url.startsWith(prefix), "only http://127.0.0.1:PORT is allowed");
        const port = url[prefix.length .. $];
        enforce(port.length >= 4 && port.length <= 5, "invalid loopback port");
        foreach (ch; port)
            enforce(ch >= '0' && ch <= '9', "numeric port required");
        enforce(to!uint(port) >= 1024 && to!uint(port) <= 65_535, "invalid loopback port");
        endpoint = url;
    }

    JSONValue rpc(string method, JSONValue[] params = [])
    {
        auto request = parseJSON(`{"jsonrpc":"2.0","id":0,"method":"","params":[]}`);
        request["id"] = ++requestId;
        request["method"] = method;
        request["params"] = JSONValue(params);
        auto client = HTTP(endpoint);
        client.proxy = "";
        client.maxRedirects = 0;
        client.connectTimeout = dur!"seconds"(2);
        client.operationTimeout = dur!"seconds"(10);
        client.addRequestHeader("Content-Type", "application/json");
        client.method = HTTP.Method.post;
        client.postData = request.toString;
        ubyte[] body;
        client.onReceive = (ubyte[] part) {
            if (part.length > 2 * 1024 * 1024 - body.length)
                return cast(size_t) 0;
            body ~= part;
            return part.length;
        };
        client.perform();
        enforce(client.statusLine.code == 200, "non-200 local RPC response");
        auto response = parseJSON(cast(string)
                body);
        enforce(unsignedValue(response["id"]) == requestId, "RPC ID mismatch");
        enforce(!("error" in response.object), method ~ ": " ~ response.toString);
        enforce("result" in response.object, "missing RPC result");
        return response["result"];
    }

    JSONValue account(string key, bool metadataOnly = false)
    {
        auto options = parseJSON(`{"commitment":"confirmed","encoding":"base64"}`);
        if (metadataOnly)
            options["dataSlice"] = parseJSON(`{"offset":0,"length":45}`);
        return rpc("getAccountInfo", [JSONValue(key), options])["value"];
    }
}

private ubyte[] dataOf(JSONValue account)
{
    enforce(account.type == JSONType.object && account["data"][1].str == "base64", "missing account");
    return Base64.decode(account["data"][0].str);
}

private ubyte[] compact(size_t value)
{
    enforce(value <= 65_535, "shortvec bound");
    ubyte[] result;
    do
    {
        result ~= cast(ubyte)((value & 127) | (value > 127 ? 128 : 0));
        value >>= 7;
    }
    while (value);
    return result;
}

private struct Role
{
    string key;
    bool signer, writable;
}

private struct Transaction
{
    string wire, signature;
}

private Transaction transaction(ref const TestKey payer, ref const TestKey worker,
        const(Role)[] roles, const(ubyte)[] instruction, string blockhash, uint sequence,
        bool rollback, string target = programKey)
{
    const payerKey = encode58(payer.publicKey[]), workerKey = encode58(worker.publicKey[]);
    Role[] merged = [Role(payerKey, true, true)];
    foreach (role; roles ~ [Role(target), Role(budgetKey)])
    {
        size_t found = merged.length;
        foreach (i, previous; merged)
            if (role.key == previous.key)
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
    enforce(ordered.length <= 16 && ordered[0].key == payerKey, "transaction account bound");
    ubyte indexOf(string key)
    {
        foreach (i, role; ordered)
            if (role.key == key)
                return cast(ubyte) i;
        throw new Exception("missing transaction role");
    }

    ubyte signers, readonlySigners, readonlyOthers;
    foreach (role; ordered)
    {
        signers += role.signer;
        readonlySigners += role.signer && !role.writable;
        readonlyOthers += !role.signer && !role.writable;
    }
    enforce(signers <= 2, "unexpected signer");
    ubyte[] message = [signers, readonlySigners, readonlyOthers];
    message ~= compact(ordered.length);
    foreach (role; ordered)
        message ~= decode58(role.key);
    message ~= decode58(blockhash);
    message ~= cast(ubyte)(rollback ? 3 : 2);
    // A distinct CU limit makes each deliberate replay a distinct transaction,
    // even when the latest blockhash and kernel instruction are unchanged.
    message ~= [indexOf(budgetKey), cast(ubyte) 0, cast(ubyte) 5, cast(ubyte) 2];
    message ~= little(1_400_000 - sequence)[0 .. 4];
    message ~= indexOf(target);
    message ~= compact(roles.length);
    foreach (role; roles)
        message ~= indexOf(role.key);
    message ~= compact(instruction.length);
    message ~= instruction;
    if (rollback)
        message ~= [indexOf(target), cast(ubyte) 0, cast(ubyte) 1, cast(ubyte) 255];
    ubyte[] signatures;
    foreach (i; 0 .. signers)
    {
        const secret = ordered[i].key == payerKey ? payer.secretKey[] : worker.secretKey[];
        enforce(ordered[i].key == payerKey || ordered[i].key == workerKey, "non-fixture signer");
        ubyte[64] signature;
        ulong length;
        enforce(crypto_sign_detached(signature.ptr, &length, message.ptr, message.length, secret.ptr) == 0
                && length == 64, "signature failure");
        signatures ~= signature[];
    }
    const wire = compact(signers) ~ signatures ~ message;
    enforce(wire.length <= 1232, "transaction exceeds packet limit");
    return Transaction(Base64.encode(wire), encode58(signatures[0 .. 64]));
}

private string derivedAddress(string[] seeds, string target = programKey)
{
    const result = execute([
        "solana", "--config", "/dev/null", "find-program-derived-address",
        "--output", "json", target
    ] ~ seeds);
    enforce(result.status == 0, "offline PDA derivation failed: " ~ result.output);
    const address = parseJSON(result.output)["address"].str;
    enforce(decode58(address).length == 32, "PDA length");
    return address;
}

private string jobAddress(string payer, ulong nonce)
{
    return derivedAddress([
        "hex:6165612d6b312d6a6f62000000000000", "pubkey:" ~ payer, "u64le:" ~ to!string(nonce)
    ]);
}

private ubyte[] framed(ubyte opcode, const(ubyte)[] payload)
{
    enforce(payload.length <= 65_535, "instruction payload bound");
    return [opcode, cast(ubyte) 1] ~ little(payload.length)[0 .. 2] ~ payload;
}

private ubyte[] offerWire(ulong nonce, ulong slot, string worker, string beneficiary = null,
        string refund = null)
{
    ubyte[] payload;
    foreach (value; [nonce, price, slot + 10_000, slot + 20_000, 20_000_000UL, 25_000_000UL])
        payload ~= little(value);
    payload ~= decode58(worker) ~ decode58(beneficiary.length ? beneficiary
            : repeatedKey(4))
        ~ decode58(refund.length ? refund : repeatedKey(5));
    const input = jobInput(true);
    return framed(0, payload ~ little(input.length)[0 .. 2] ~ input);
}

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

private const(ubyte)[] jobRecord(LocalBank bank, string job, ubyte phase)
{
    const account = bank.account(job);
    enforce(account["owner"].str == programKey && !account["executable"].boolean, "job owner");
    const bytes = dataOf(account);
    enforce(bytes.length == 1280 && bytes[0 .. 8] == cast(const(ubyte)[]) "AEAOBL01"
            && bytes[8] == 1 && bytes[9] == phase, "job state/shape");
    enforce(bytes[28 .. 60] == decode58(job) && bytes[192 .. 224] == decode58(programKey), "job binding");
    auto rebound = bytes.dup;
    bindJobTerms(rebound);
    enforce(rebound[224 .. 288] == bytes[224 .. 288], "terms/input hash");
    enforce(readLE(bytes, 360, 8) == price && bytes[480 .. 803] == jobInput(true), "job contract");
    if (phase == 3 || phase == 4)
    {
        enforce(readLE(bytes, 450, 2) == 347 && bytes[808 .. 1155] == jobOutput(true), "complete result");
        enforce(bytes[288 .. 320] == jobContentDigest("AEA-K1-OUTPUT1", jobOutput(true)), "output hash");
    }
    return bytes;
}

private alias Transact = ulong delegate(string, const(Role)[], const(ubyte)[], bool, bool);

private const(ubyte)[] harnessRecord(LocalBank bank, string address, size_t size)
{
    const account = bank.account(address);
    const bytes = dataOf(account);
    enforce(account["owner"].str == harnessKey && !account["executable"].boolean
            && bytes.length == size && bytes[0 .. 8] == cast(const(ubyte)[]) "AEAHARN2",
            "harness account binding/shape");
    return bytes;
}

private ubyte[] maintenance(ubyte opcode, const(ubyte)[] core, const(ubyte)[] action,
        const(ubyte)[] arguments = null)
{
    return framed(opcode, core[20 .. 28] ~ action[20 .. 28] ~ arguments);
}

private void verifyHarnessDeployment(LocalBank bank)
{
    // Public test addresses are separate, so the real runtime must perform CPI
    // into the independently finalized kernel rather than recurse into itself.
    const harnessProgram = bank.account(harnessKey);
    const executable = dataOf(harnessProgram);
    enforce(harnessProgram["owner"].str == loaderKey && harnessProgram["executable"].boolean
            && executable.length == 36 && readLE(executable, 0, 4) == 2, "harness loader binding");
    const header = dataOf(bank.account(encode58(executable[4 .. 36]), true));
    enforce(header.length == 45 && readLE(header, 0, 4) == 3 && header[12] == 0,
            "harness must be immutable in local worker proof");
}

private void waitForWorkerSlot(LocalBank bank, ulong earliest, size_t attempts = 100)
{
    foreach (_; 0 .. attempts)
    {
        if (unsignedValue(bank.rpc("getSlot", [parseJSON(`{"commitment":"confirmed"}`)])) >= earliest)
            return;
        Thread.sleep(dur!"msecs"(100));
    }
    throw new Exception("worker earliest slot timeout");
}

private void verifyWorkerPayment(const(ubyte)[] completed, const(ubyte)[] terminalAction,
        ulong treasuryBefore, ulong treasuryAfter, ulong escrowBefore, ulong escrowAfter)
{
    enforce(completed[210] == 2 && readLE(completed, 344, 8) == price
            && readLE(completed, 336, 8) == 0 && readLE(completed, 280, 8) == 0, "earned harness accounting");
    enforce(terminalAction[128] == 2 && terminalAction[336] == 1
            && readLE(terminalAction, 192, 8) == 0 && readLE(terminalAction, 200, 8) == price,
            "terminal successVerified action");
    enforce(treasuryAfter == treasuryBefore + price && escrowAfter == escrowBefore - price,
            "fixed-price CPI conservation");
}

private void verifyWorkerArchive(const(ubyte)[] archived, const(ubyte)[] cleared,
        const(ubyte)[] receipts, const(ubyte)[] terminalAction)
{
    enforce(archived[210] == 0 && readLE(archived, 296, 8) == 1
            && readLE(archived, 344, 8) == price && cleared[128] == 0, "archived worker state");
    enforce(readLE(receipts, 64, 8) == 1 && receipts[112 .. 1552] == terminalAction,
            "receipt must retain complete paid worker action");
}

private JSONValue cancelledWorker(LocalBank bank, string payerKey, string kernelData,
        const(string)[] keys, Transact kernelTransaction, Transact harnessTransaction)
{
    const agent = keys[0], action = keys[1], receipts = keys[2], treasury = keys[3], worker = keys[4];
    const job = jobAddress(payerKey, 2002);
    enforce(bank.account(job).type == JSONType.null_, "fresh cancellation job required");
    const offeredAt = unsignedValue(bank.rpc("getSlot"));
    const offerRoles = [
        Role(job, false, true), Role(payerKey, true), Role(payerKey, true, true),
        Role(programKey), Role(kernelData), Role(systemKey)
    ];
    kernelTransaction("cancelled-worker-offer", offerRoles,
            offerWire(2002, offeredAt, worker, treasury, payerKey), true, false);
    const offered = jobRecord(bank, job, 1);
    const coreBefore = harnessRecord(bank, agent, 352);
    const actionBefore = harnessRecord(bank, action, 1440);
    const receiptBefore = harnessRecord(bank, receipts, 9136);
    const deadline = unsignedValue(bank.rpc("getSlot")) + 60;
    ubyte[] payload = coreBefore[20 .. 28].dup ~ actionBefore[20 .. 28] ~ offered[20 .. 28];
    foreach (value; [deadline, 1_500_000UL, 100_000UL, 1UL])
        payload ~= little(value);
    payload ~= little(1000)[0 .. 2] ~ little(0)[0 .. 2] ~ offered[224 .. 256];
    const prepareRoles = [
        Role(agent, false, true), Role(action, false, true), Role(receipts), Role(programKey),
        Role(kernelData), Role(treasury), Role(job), Role(worker), Role(payerKey, true)
    ];
    harnessTransaction("cancelled-worker-prepare", prepareRoles, framed(0x10, payload), true, false);
    const prepared = harnessRecord(bank, agent, 352);
    const preparedAction = harnessRecord(bank, action, 1440);
    const treasuryBefore = unsignedValue(bank.account(treasury)["lamports"]);
    // The customer is also the fixed refund recipient. Runtime privilege
    // merging exercises the legitimate signer/writable duplicate alias.
    kernelTransaction("cancelled-worker-customer-cancel",
            [Role(job, false, true), Role(payerKey, false, true), Role(payerKey, true)],
            transitionWire(5, offered), true, false);
    const cancelled = jobRecord(bank, job, 5);
    enforce(cancelled[452] == 3, "customer cancellation reason");
    waitForWorkerSlot(bank, readLE(preparedAction, 160, 8));
    const executeRoles = [
        Role(agent, false, true), Role(action, false, true), Role(treasury, false, true),
        Role(programKey), Role(kernelData), Role(job, false, true), Role(worker)
    ];
    enforce(unsignedValue(bank.rpc("getSlot")) <= deadline, "cancellation refusal must precede deadline");
    harnessTransaction("cancelled-worker-execute", executeRoles,
            maintenance(0x11, prepared, preparedAction), false, false);
    enforce(harnessRecord(bank, agent, 352) == prepared
            && harnessRecord(bank, action, 1440) == preparedAction
            && harnessRecord(bank, receipts, 9136) == receiptBefore
            && jobRecord(bank, job, 5) == cancelled
            && unsignedValue(bank.account(treasury)["lamports"]) == treasuryBefore,
            "refused cancelled work must not credit treasury or persist completion evidence");
    waitForWorkerSlot(bank, deadline + 1, 600);
    const maintenanceRoles = [
        Role(agent, false, true), Role(action, false, true), Role(receipts, false, true),
        Role(treasury)
    ];
    harnessTransaction("cancelled-worker-expire", maintenanceRoles,
            maintenance(7, prepared, preparedAction), true, false);
    const expired = harnessRecord(bank, agent, 352);
    const expiredAction = harnessRecord(bank, action, 1440);
    enforce(expired[210] == 2 && expiredAction[336] == 2
            && readLE(expiredAction, 200, 8) == 0 && readLE(
                expiredAction, 192, 8) == 0,
            "expiry must record no revenue or expense for refused work");
    harnessTransaction("cancelled-worker-archive", maintenanceRoles,
            maintenance(15, expired, expiredAction), true, false);
    const archived = harnessRecord(bank, agent, 352);
    const cleared = harnessRecord(bank, action, 1440);
    const history = harnessRecord(bank, receipts, 9136);
    enforce(archived[210] == 0 && readLE(archived, 296, 8) == 2 && readLE(archived, 344, 8) == price
            && readLE(archived, 336, 8) == 0 && cleared[128] == 0 && readLE(history, 64, 8) == 2,
            "expired worker intent must archive without changing previous earned income");
    // Receipt slots are a 1440-byte action record plus a 64-byte hash trailer.
    enforce(history[112 .. 1616] == receiptBefore[112 .. 1616], "recovery must preserve paid history");
    enforce(history[1616 .. 3056] == expiredAction, "recovery must archive the expired intent verbatim");
    const treasuryAfter = unsignedValue(bank.account(treasury)["lamports"]);
    enforce(treasuryAfter == treasuryBefore,
            format("recovery must not move treasury funds: %s -> %s", treasuryBefore, treasuryAfter));
    enforce(jobRecord(bank, job, 5) == cancelled, "recovery must preserve the refunded job");
    auto proof = parseJSON(`{"job":"","deadline":0,"recovered":true,"accounts":{}}`);
    proof["job"] = job;
    proof["deadline"] = deadline;
    foreach (key; [agent, action, receipts, treasury, job])
        proof["accounts"][key] = bank.account(key);
    return proof;
}

private JSONValue runWorker(LocalBank bank, string payerKey, string kernelData,
        Transact kernelTransaction, Transact harnessTransaction, Transact systemTransaction)
{
    verifyHarnessDeployment(bank);
    const agent = derivedAddress(["string:aea-h2-agent", "pubkey:" ~ payerKey, "u64le:101"], harnessKey);
    const seed = "pubkey:" ~ agent;
    const actionKey = derivedAddress(["string:aea-h2-action", seed], harnessKey);
    const receiptKey = derivedAddress(["string:aea-h2-log", seed, "u64le:0"], harnessKey);
    const treasury = derivedAddress(["string:aea-h2-vault", seed], harnessKey);
    const discovery = derivedAddress(["string:aea-h2-discovery", seed], harnessKey);
    const worker = derivedAddress(["string:aea-h2-worker", seed], harnessKey);
    foreach (key; [agent, actionKey, receiptKey, treasury, discovery, worker])
        enforce(bank.account(key).type == JSONType.null_, "fresh worker fixture requires absent PDAs");
    const slot = unsignedValue(bank.rpc("getSlot"));
    ubyte[] creation = [cast(ubyte) 0, 2, 112, 0];
    foreach (value; [
        101UL, 30_000_000, 250_000_000, 2_000_000, 10_000_000,
        20_000_000, 20, slot + 10_000, slot + 20_000
    ])
        creation ~= little(value);
    creation ~= decode58("CztdTavXgvQGpFD3yqmKEVE3GDHXkcgqtGv82oRbxJGk") ~ little(20);
    const createRoles = [
        Role(agent, false, true), Role(actionKey, false, true),
        Role(receiptKey, false, true), Role(treasury, false, true), Role(discovery, false, true),
        Role(payerKey, true, true), Role(systemKey)
    ];
    harnessTransaction("worker-create", createRoles, creation, true, false);
    const created = harnessRecord(bank, agent, 352);
    const emptyAction = harnessRecord(bank, actionKey, 1440);
    enforce(created[208] == 0 && created[210] == 0 && readLE(created, 344, 8) == 0, "fresh paused harness");
    const maintenanceRoles = [
        Role(agent, false, true), Role(actionKey, false, true),
        Role(receiptKey, false, true), Role(treasury), Role(payerKey, true)
    ];
    const resume = maintenance(11, created, emptyAction, [cast(ubyte) 0]);
    harnessTransaction("worker-resume", maintenanceRoles, resume, true, false);
    const resumed = harnessRecord(bank, agent, 352);
    enforce(resumed[208] == 1, "harness must resume active");

    const job = jobAddress(payerKey, 2001);
    enforce(bank.account(job).type == JSONType.null_, "fresh worker job required");
    const offeredAt = unsignedValue(bank.rpc("getSlot"));
    const offer = offerWire(2001, offeredAt, worker, treasury);
    const offerRoles = [
        Role(job, false, true), Role(payerKey, true), Role(payerKey, true, true),
        Role(programKey), Role(kernelData), Role(systemKey)
    ];
    kernelTransaction("worker-offer", offerRoles, offer, true, false);
    const offered = jobRecord(bank, job, 1);
    enforce(offered[96 .. 128] == decode58(worker) && offered[128 .. 160] == decode58(treasury),
            "worker and beneficiary terms");
    const actionBefore = harnessRecord(bank, actionKey, 1440);
    ubyte[] preparePayload = resumed[20 .. 28].dup ~ actionBefore[20 .. 28] ~ offered[20 .. 28];
    foreach (value; [offeredAt + 5000, 1_500_000UL, 100_000UL, 10UL])
        preparePayload ~= little(value);
    preparePayload ~= little(1000)[0 .. 2] ~ little(0)[0 .. 2] ~ offered[224 .. 256];
    enforce(preparePayload.length == 92, "worker preparation wire length");
    const prepare = framed(0x10, preparePayload);
    const prepareRoles = [
        Role(agent, false, true), Role(actionKey, false, true), Role(receiptKey),
        Role(programKey), Role(kernelData), Role(treasury), Role(job), Role(worker),
        Role(payerKey, true)
    ];
    harnessTransaction("worker-prepare", prepareRoles, prepare, true, false);
    const prepared = harnessRecord(bank, agent, 352);
    const preparedAction = harnessRecord(bank, actionKey, 1440);
    enforce(prepared[210] == 1 && preparedAction[128] == 1
            && preparedAction[362] == 3, "dedicated prepared worker snapshot");
    const escrowOriginal = unsignedValue(bank.account(job)["lamports"]);
    const treasuryOriginal = unsignedValue(bank.account(treasury)["lamports"]);
    enum ulong escrowDonation = 1_234_567, treasuryDonation = 2_345_678;
    foreach (donation; [Role(job), Role(treasury)])
    {
        const amount = donation.key == job ? escrowDonation : treasuryDonation;
        const transfer = little(2)[0 .. 4] ~ little(amount);
        systemTransaction("worker-donate-" ~ (donation.key == job ? "escrow" : "treasury"),
                [Role(payerKey, true, true), Role(donation.key, false, true)], transfer, true, false);
    }
    enforce(unsignedValue(bank.account(job)["lamports"]) == escrowOriginal + escrowDonation
            && unsignedValue(bank.account(treasury)["lamports"]) == treasuryOriginal + treasuryDonation,
            "signed System transfers must create both donation baselines");
    enforce(harnessRecord(bank, agent, 352) == prepared
            && harnessRecord(bank, actionKey, 1440) == preparedAction,
            "donations must not alter approved intent or earned accounting");
    waitForWorkerSlot(bank, readLE(preparedAction, 160, 8));
    const executeRoles = [
        Role(agent, false, true), Role(actionKey, false, true), Role(treasury, false, true),
        Role(programKey), Role(kernelData), Role(job, false, true), Role(worker)
    ];
    const executeWire = maintenance(0x11, prepared, preparedAction);
    const treasuryBefore = unsignedValue(bank.account(treasury)["lamports"]);
    const escrowBefore = unsignedValue(bank.account(job)["lamports"]);
    harnessTransaction("rollback-worker-execute", executeRoles, executeWire, false, true);
    enforce(harnessRecord(bank, agent, 352) == prepared
            && harnessRecord(bank, actionKey, 1440) == preparedAction && jobRecord(bank, job, 1) == offered,
            "transaction rollback must restore worker and kernel state");
    enforce(unsignedValue(bank.account(treasury)["lamports"]) == treasuryBefore
            && unsignedValue(
                bank.account(job)["lamports"]) == escrowBefore, "transaction rollback moved money");
    harnessTransaction("worker-execute", executeRoles, executeWire, true, false);
    const completed = harnessRecord(bank, agent, 352);
    const terminalAction = harnessRecord(bank, actionKey, 1440);
    const paid = jobRecord(bank, job, 4);
    verifyWorkerPayment(completed, terminalAction, treasuryBefore,
            unsignedValue(bank.account(
            treasury)["lamports"]), escrowBefore,
            unsignedValue(bank.account(job)["lamports"]));
    enforce(unsignedValue(bank.account(job)["lamports"]) == escrowOriginal - price + escrowDonation
            && unsignedValue(bank.account(treasury)["lamports"]) == treasuryOriginal + treasuryDonation + price,
            "paid job must retain escrow surplus and count only its fixed price as earnings");
    harnessTransaction("replay-worker-execute", executeRoles, executeWire, false, false);
    enforce(harnessRecord(bank, agent, 352) == completed
            && harnessRecord(bank, actionKey, 1440) == terminalAction && jobRecord(bank, job, 4) == paid,
            "worker replay changed durable state");
    const archive = maintenance(15, completed, terminalAction);
    harnessTransaction("worker-archive", maintenanceRoles[0 .. 4], archive, true, false);
    const archived = harnessRecord(bank, agent, 352);
    const cleared = harnessRecord(bank, actionKey, 1440);
    const receipts = harnessRecord(bank, receiptKey, 9136);
    verifyWorkerArchive(archived, cleared, receipts, terminalAction);
    harnessTransaction("replay-archived-worker", executeRoles, executeWire, false, false);
    enforce(harnessRecord(bank, agent, 352) == archived && harnessRecord(bank, receiptKey, 9136) == receipts
            && unsignedValue(bank.account(treasury)["lamports"]) == treasuryBefore + price,
            "archived worker replay changed history or funds");
    auto proof = parseJSON(`{"harness":"","kernel":"","worker":"","accounts":{}}`);
    proof["harness"] = harnessKey;
    proof["kernel"] = programKey;
    proof["worker"] = worker;
    foreach (key; [agent, actionKey, receiptKey, treasury, job, worker])
        proof["accounts"][key] = bank.account(key);
    proof["terminalActionBase64"] = Base64.encode(terminalAction);
    proof["escrowDonation"] = escrowDonation;
    proof["treasuryDonation"] = treasuryDonation;
    proof["cancelledPreparation"] = cancelledWorker(bank, payerKey, kernelData,
            [agent, actionKey, receiptKey, treasury, worker], kernelTransaction, harnessTransaction);
    proof["price"] = price;
    return proof;
}

private void createHarnesses(LocalBank bank, string payerKey, string workerKey, Transact transact)
{
    foreach (controller; [false, true])
    {
        const origin = controller ? workerKey : payerKey;
        const name = controller ? "create-control" : "create";
        const agent = derivedAddress(["string:aea-h2-agent", "pubkey:" ~ origin, "u64le:7"]);
        const seed = "pubkey:" ~ agent;
        const Role[] pdas = [
            Role(agent, false, true),
            Role(derivedAddress(["string:aea-h2-action", seed]), false, true),
            Role(derivedAddress(["string:aea-h2-log", seed, "u64le:0"]), false, true),
            Role(derivedAddress(["string:aea-h2-vault", seed]), false, true),
            Role(derivedAddress(["string:aea-h2-discovery", seed]), false, true)
        ];
        auto roles = pdas ~ Role(origin, true, !controller);
        if (controller)
            roles ~= Role(payerKey, true, true);
        roles ~= Role(systemKey);
        const slot = unsignedValue(bank.rpc("getSlot"));
        ubyte[] wire = [cast(ubyte)(controller ? 0x30 : 0), 2, 112, 0];
        foreach (value; [
            7UL, 30_000_000, 250_000_000, 2_000_000, 10_000_000,
            20_000_000, 20, slot + 10_000, slot + 20_000
        ])
            wire ~= little(value);
        wire ~= decode58("CztdTavXgvQGpFD3yqmKEVE3GDHXkcgqtGv82oRbxJGk") ~ little(20);
        transact("rollback-" ~ name, roles, wire, false, true);
        foreach (role; pdas)
            enforce(bank.account(role.key).type == JSONType.null_, "failed creation left a PDA");
        const before = unsignedValue(bank.account(payerKey)["lamports"]);
        const fee = transact(name, roles, wire, true, false);
        const sizes = [352, 1440, 9136, 0, 512];
        ulong deposited;
        foreach (i, role; pdas)
        {
            const account = bank.account(role.key);
            const bytes = dataOf(account);
            const treasury = i == 3;
            const balance = unsignedValue(account["lamports"]);
            enforce(account["owner"].str == (treasury ? systemKey : programKey)
                    && bytes.length == sizes[i] && !account["executable"].boolean, "created PDA layout");
            if (treasury)
                enforce(balance == 30_000_000, "treasury funding");
            else
                enforce(balance == unsignedValue(bank.rpc("getMinimumBalanceForRentExemption",
                        [JSONValue(sizes[i])])), "created PDA rent");
            if (i == 0)
                enforce(bytes[64 .. 96] == decode58(origin) && bytes[208] == 0,
                        "created core controller and paused mode");
            deposited += balance;
        }
        const after = unsignedValue(bank.account(payerKey)["lamports"]);
        enforce(before - after == deposited + fee, "creation debit must equal deposits and transaction fee");
        const replayFee = transact("replay-" ~ name, roles, wire, false, false);
        enforce(unsignedValue(bank.account(payerKey)["lamports"]) == after - replayFee, "creation replay debit");
    }

}

private void runBank(string endpoint, string genesis, string reportPath, string mode)
{
    enforce(decode58(genesis).length == 32, "genesis hash length");
    enforce(genesis != "91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n", "production genesis prohibited");
    auto bank = new LocalBank(endpoint);
    enforce(bank.rpc("getGenesisHash").str == genesis, "pinned test genesis mismatch");
    const marker = dataOf(bank.account(repeatedKey(7)));
    enforce(marker == cast(const(ubyte)[]) markerText, "missing explicit test fixture marker");
    const payer = testKey(0x31), worker = testKey(0x32);
    const payerKey = encode58(payer.publicKey[]), workerKey = encode58(worker.publicKey[]);
    const program = bank.account(programKey);
    const programBytes = dataOf(program);
    enforce(program["owner"].str == loaderKey && program["executable"].boolean
            && programBytes.length == 36 && readLE(programBytes, 0, 4) == 2, "test kernel loader identity");
    const programDataKey = encode58(programBytes[4 .. 36]);
    const programData = bank.account(programDataKey, true);
    const header = dataOf(programData);
    enforce(programData["owner"].str == loaderKey && !programData["executable"].boolean
            && header.length == 45 && readLE(header, 0, 4) == 3 && header[12] == 0, "test kernel must be immutable");
    enforce(unsignedValue(bank.account(payerKey)["lamports"]) >= 100_000_000, "fixture payer not funded");
    auto report = parseJSON(`{"fixture":"aea-kernel-local-bank-v1","genesis":"","endpoint":"",` ~
            `"program":"","transactions":[],"jobs":[]}`);
    report["genesis"] = genesis;
    report["endpoint"] = endpoint;
    report["program"] = programKey;
    JSONValue[] transactions, jobs;
    uint sequence;
    scope (exit)
    {
        report["transactions"] = JSONValue(transactions);
        report["jobs"] = JSONValue(jobs);
        write(reportPath, report.toPrettyString);
    }

    ulong transactProgram(string label, const(Role)[] roles, const(ubyte)[] instruction, bool expectSuccess,
            bool rollback, string target)
    {
        const latest = bank.rpc("getLatestBlockhash", [parseJSON(`{"commitment":"confirmed"}`)]);
        const blockhash = latest["value"]["blockhash"].str;
        const tx = transaction(payer, worker, roles, instruction, blockhash, ++sequence, rollback, target);
        const simulation = bank.rpc("simulateTransaction", [
            JSONValue(tx.wire),
            parseJSON(`{"encoding":"base64","commitment":"confirmed","sigVerify":true}`)
        ])["value"];
        auto evidence = parseJSON(`{"label":"","signature":"","expectedSuccess":false}`);
        evidence["label"] = label;
        evidence["program"] = target;
        evidence["signature"] = tx.signature;
        evidence["expectedSuccess"] = expectSuccess;
        evidence["simulation"] = simulation;
        transactions ~= evidence;
        enforce((simulation["err"].type == JSONType.null_) == expectSuccess, label ~ ": simulation result " ~ simulation
                .toString);
        const sent = bank.rpc("sendTransaction", [
            JSONValue(tx.wire),
            parseJSON(`{"encoding":"base64","skipPreflight":true,"preflightCommitment":"confirmed","maxRetries":3}`)
        ]).str;
        enforce(sent == tx.signature, "transaction signature mismatch");
        JSONValue included;
        foreach (_; 0 .. 100)
        {
            included = bank.rpc("getTransaction", [
                JSONValue(sent),
                parseJSON(`{"encoding":"json","commitment":"confirmed","maxSupportedTransactionVersion":0}`)
            ]);
            if (included.type != JSONType.null_)
                break;
            Thread.sleep(dur!"msecs"(100));
        }
        enforce(included.type != JSONType.null_, label ~ ": confirmation timeout");
        transactions[$ - 1]["transaction"] = included;
        if (rollback)
            enforce(included["meta"]["err"]["InstructionError"][0].integer == 2,
                    "target instruction must have succeeded before the later instruction failed");
        enforce((included["meta"]["err"].type == JSONType.null_) == expectSuccess, label ~ ": bank result " ~ included
                .toString);
        writeln(label, ": ", expectSuccess ? "accepted" : "rejected", "; CU=", included["meta"]["computeUnitsConsumed"]
                .toString);
        return unsignedValue(included["meta"]["fee"]);
    }

    ulong transact(string label, const(Role)[] roles, const(ubyte)[] instruction, bool expectSuccess,
            bool rollback = false)
    {
        return transactProgram(label, roles, instruction, expectSuccess, rollback, programKey);
    }

    ulong transactHarness(string label, const(Role)[] roles, const(ubyte)[] instruction, bool expectSuccess,
            bool rollback)
    {
        return transactProgram(label, roles, instruction, expectSuccess, rollback, harnessKey);
    }

    ulong transactSystem(string label, const(Role)[] roles, const(ubyte)[] instruction, bool expectSuccess,
            bool rollback)
    {
        return transactProgram(label, roles, instruction, expectSuccess, rollback, systemKey);
    }

    if (mode == "run-harness")
    {
        report["fixture"] = "aea-harness-local-creation-v1";
        createHarnesses(bank, payerKey, workerKey, &transact);
        report["passed"] = true;
        return;
    }
    if (mode == "run-worker")
    {
        report["fixture"] = "aea-harness-kernel-local-worker-v1";
        report["workerProof"] = runWorker(bank, payerKey, programDataKey, &transact, &transactHarness,
                &transactSystem);
        report["passed"] = true;
        return;
    }
    foreach (nonce; [1001UL, 1002UL])
    {
        const job = jobAddress(payerKey, nonce);
        enforce(bank.account(job).type == JSONType.null_, "job already exists; use a fresh test ledger");
        const slot = unsignedValue(bank.rpc("getSlot", [parseJSON(`{"commitment":"confirmed"}`)]));
        const offer = offerWire(nonce, slot, workerKey);
        const offerRoles = [
            Role(job, false, true), Role(payerKey, true), Role(payerKey, true, true),
            Role(programKey), Role(programDataKey), Role(systemKey)
        ];
        if (nonce == 1001)
        {
            const before = unsignedValue(bank.account(payerKey)["lamports"]);
            transact("rollback-after-offer", offerRoles, offer, false, true);
            const fee = unsignedValue(transactions[$ - 1]["transaction"]["meta"]["fee"]);
            enforce(bank.account(job).type == JSONType.null_
                    && unsignedValue(bank.account(payerKey)["lamports"]) == before - fee,
                    "bank must reverse funding, allocation and assignment while charging only the fee");
        }
        transact("offer-" ~ to!string(nonce), offerRoles, offer, true);
        const offered = jobRecord(bank, job, 1);
        const openedBalance = unsignedValue(bank.account(job)["lamports"]);
        enforce(openedBalance == readLE(offered, 416, 8) + price, "offer escrow funding");
        transact("duplicate-offer-" ~ to!string(nonce), offerRoles, offer, false);
        enforce(jobRecord(bank, job, 1) == offered && unsignedValue(
                bank.account(job)["lamports"]) == openedBalance,
                "duplicate offer mutated escrow");
        if (nonce == 1001)
        {
            const accept = transitionWire(1, offered);
            const acceptRoles = [Role(job, false, true), Role(workerKey, true)];
            transact("accept", acceptRoles, accept, true);
            const accepted = jobRecord(bank, job, 2);
            transact("duplicate-accept", acceptRoles, accept, false);
            enforce(jobRecord(bank, job, 2) == accepted, "duplicate accept changed state");
            const submit = transitionWire(2, accepted);
            transact("submit", [Role(job, false, true)], submit, true);
            const earned = jobRecord(bank, job, 3);
            transact("duplicate-submit", [Role(job, false, true)], submit, false);
            enforce(jobRecord(bank, job, 3) == earned, "duplicate submit changed state");
            const beneficiary = repeatedKey(4);
            const before = unsignedValue(bank.account(beneficiary)["lamports"]);
            const pay = transitionWire(3, earned);
            const payRoles = [Role(job, false, true), Role(beneficiary, false, true)];
            transact("pay", payRoles, pay, true);
            const paid = jobRecord(bank, job, 4);
            enforce(unsignedValue(bank.account(beneficiary)["lamports"]) == before + price
                    && unsignedValue(bank.account(job)["lamports"]) == openedBalance - price, "payment conservation");
            transact("duplicate-pay", payRoles, pay, false);
            enforce(jobRecord(bank, job, 4) == paid, "duplicate payment changed state");
            enforce(unsignedValue(bank.account(beneficiary)["lamports"]) == before + price,
                    "duplicate payment moved money");
        }
        else
        {
            const refund = repeatedKey(5);
            const treasury = bank.account(refund);
            enforce(treasury["owner"].str == repeatedKey(17) && dataOf(treasury).length > 0,
                    "refund belongs to a program-owned treasury with data");
            const before = unsignedValue(treasury["lamports"]);
            const cancel = transitionWire(5, offered);
            const cancelRoles = [
                Role(job, false, true), Role(refund, false, true), Role(payerKey, true)
            ];
            transact("cancel", cancelRoles, cancel, true);
            const refunded = jobRecord(bank, job, 5);
            const credited = bank.account(refund);
            enforce(credited["owner"].str == treasury["owner"].str && dataOf(credited) == dataOf(treasury),
                    "refund preserved the treasury owner and all account data");
            enforce(refunded[452] == 3 && unsignedValue(bank.account(refund)["lamports"]) == before + price
                    && unsignedValue(bank.account(job)["lamports"]) == openedBalance - price, "refund conservation");
            transact("duplicate-cancel", cancelRoles, cancel, false);
            enforce(jobRecord(bank, job, 5) == refunded, "duplicate refund changed state");
            enforce(unsignedValue(bank.account(refund)["lamports"]) == before + price,
                    "duplicate refund moved money");
        }
        auto snapshot = parseJSON(`{"address":"","account":null}`);
        snapshot["address"] = job;
        snapshot["account"] = bank.account(job);
        jobs ~= snapshot;
    }
    report["passed"] = true;
}

int main(string[] args)
{
    enforce(sodium_init() >= 0, "libsodium initialization failed");
    if (args.length == 3 && args[1] == "fixture")
    {
        fixture(args[2]);
        return 0;
    }
    enforce(args.length == 5 && (args[1] == "run" || args[1] == "run-harness" || args[1] == "run-worker"),
            "usage: local-kernel-bank fixture DIR | run|run-harness|run-worker LOOPBACK_URL GENESIS REPORT.json");
    runBank(args[2], args[3], args[4], args[1]);
    return 0;
}
