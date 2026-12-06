/// Optional local Agave proof runner. It never reads a user's wallet or connects
/// to an external RPC. Requires Agave 3.0.8 CLI/keygen/test-validator and the D
/// local_kernel_bank driver linked with libsodium.so.23.
module kernel_bank_run;

import core.sys.posix.signal : SIGINT, SIGTERM, SIGKILL, signal, sig_atomic_t;
import core.sys.posix.stdlib : mkdtemp;
import core.sys.posix.sys.stat : chmod;
import core.thread : Thread;
import core.time : dur;
import std.algorithm : startsWith;
import std.base64 : Base64;
import std.conv : to;
import std.datetime.stopwatch : StopWatch, AutoStart;
import std.digest : toHexString;
import std.digest.sha : SHA256, sha256Of;
import std.exception : enforce;
import std.file : exists, mkdirRecurse, read, remove, write;
import std.json : JSONValue, JSONType, parseJSON;
import std.net.curl : HTTP;
import std.path : absolutePath, buildPath;
import std.process : Config, Pid, environment, execute, kill, spawnProcess, tryWait, wait;
import std.stdio : File, writeln, stderr;
import std.string : split, strip, toLower;

private enum programKey = "QWmroo4YnnMqYW3cnxWkFdaTxGD3P7vMSzwMHGbUzwF";
private enum harnessKey = "YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf";
private enum loaderKey = "BPFLoaderUpgradeab1e11111111111111111111111";
private __gshared sig_atomic_t interrupted;

extern (C) private void interrupt(int value) nothrow @nogc
{
    interrupted = value;
}

private void active()
{
    enforce(interrupted == 0, "local proof interrupted");
}

private string digest(const(ubyte)[] bytes)
{
    return toHexString(sha256Of(bytes)).toLower;
}

private string fileDigest(string path)
{
    auto file = File(path, "rb");
    SHA256 hash;
    hash.start();
    ubyte[65_536] buffer;
    for (auto bytes = file.rawRead(buffer[]); bytes.length; bytes = file.rawRead(buffer[]))
        hash.put(bytes);
    return toHexString(hash.finish()).toLower;
}

private string executable(string name)
{
    foreach (directory; environment.get("PATH", "").split(":"))
    {
        const path = absolutePath(buildPath(directory, name));
        if (exists(path))
            return path;
    }
    throw new Exception("missing prerequisite: " ~ name);
}

private string[string] localEnvironment()
{
    auto values = environment.toAA;
    foreach (name; [
        "http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"
    ])
        values.remove(name);
    values["NO_PROXY"] = "*";
    values["no_proxy"] = "*";
    return values;
}

private string run(const(string)[] command, const string[string] env)
{
    active();
    const result = execute(command, env, Config.newEnv, 2 * 1024 * 1024);
    active();
    enforce(result.status == 0, "local command failed: " ~ command[0] ~ "\n" ~ result.output);
    return result.output.strip;
}

private void stop(ref Pid process)
{
    if (process is null)
        return;
    if (tryWait(process).terminated)
    {
        process = null;
        return;
    }
    kill(process, SIGTERM);
    foreach (_; 0 .. 50)
    {
        if (tryWait(process).terminated)
        {
            process = null;
            return;
        }
        Thread.sleep(dur!"msecs"(100));
    }
    kill(process, SIGKILL);
    wait(process);
    process = null;
}

private class LocalRpc
{
    string endpoint;
    ulong serial;

    this(ushort port)
    {
        endpoint = "http://127.0.0.1:" ~ to!string(port);
    }

    JSONValue call(string method, JSONValue[] params = [])
    {
        active();
        auto request = parseJSON(`{"jsonrpc":"2.0","id":0,"method":"","params":[]}`);
        request["id"] = ++serial;
        request["method"] = method;
        request["params"] = JSONValue(params);
        auto client = HTTP(endpoint);
        client.proxy = "";
        client.maxRedirects = uint.max; // This API value disables following redirects.
        client.connectTimeout = dur!"seconds"(1);
        client.operationTimeout = dur!"seconds"(3);
        client.addRequestHeader("Content-Type", "application/json");
        client.method = HTTP.Method.post;
        client.postData = request.toString;
        ubyte[] body;
        client.onReceive = (ubyte[] part) {
            if (part.length > 16 * 1024 * 1024 - body.length)
                return cast(size_t) 0;
            body ~= part;
            return part.length;
        };
        client.perform();
        enforce(client.statusLine.code == 200, "local RPC HTTP status");
        auto response = parseJSON(cast(string)
                body);
        enforce(response["id"] == request["id"] && !("error" in response.object),
                "local RPC error: " ~ response.toString);
        return response["result"];
    }

    JSONValue account(string key)
    {
        return call("getAccountInfo", [
            JSONValue(key),
            parseJSON(`{"commitment":"finalized","encoding":"base64"}`)
        ])["value"];
    }
}

private string encode58(const(ubyte)[] bytes)
{
    enum alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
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
    string text;
    size_t zeroes;
    while (zeroes < bytes.length && bytes[zeroes] == 0)
    {
        text ~= '1';
        ++zeroes;
    }
    if (zeroes != bytes.length)
        foreach_reverse (digit; digits)
            text ~= alphabet[digit];
    return text;
}

private ubyte[] data(JSONValue account)
{
    enforce(account.type == JSONType.object && account["data"][1].str == "base64", "account missing");
    return Base64.decode(account["data"][0].str);
}

private JSONValue immutableArtifact(LocalRpc rpc, const(ubyte)[] artifact,
        string target = programKey, size_t maximumData = 4 * 1024 * 1024)
{
    const program = rpc.account(target);
    const programBytes = data(program);
    enforce(program["owner"].str == loaderKey && program["executable"].boolean
            && programBytes.length == 36 && programBytes[0 .. 4] == [2, 0, 0, 0], "kernel program linkage");
    const address = encode58(programBytes[4 .. 36]);
    const programData = rpc.account(address);
    const bytes = data(programData);
    enforce(programData["owner"].str == loaderKey && !programData["executable"].boolean,
            "kernel ProgramData owner");
    enforce(bytes.length >= 45 + artifact.length && bytes.length <= maximumData,
            "kernel ProgramData allocation bound");
    enforce(bytes[0 .. 4] == [3, 0, 0, 0] && bytes[12] == 0, "ProgramData not finalized immutable yet");
    enforce(bytes[45 .. 45 + artifact.length] == artifact, "loaded ELF differs from intended artifact");
    foreach (value; bytes[45 + artifact.length .. $])
        enforce(value == 0, "nonzero allocated bytes beyond intended ELF");
    auto evidence = parseJSON(`{"address":"","allocatedBytes":0,"elfBytes":0,` ~
            `"programDataSha256":"","loadedElfSha256":"","trailingCapacityZero":true,"authorityNone":true}`);
    evidence["address"] = address;
    evidence["program"] = target;
    evidence["allocatedBytes"] = bytes.length;
    evidence["elfBytes"] = artifact.length;
    evidence["programDataSha256"] = digest(bytes);
    evidence["loadedElfSha256"] = digest(bytes[45 .. 45 + artifact.length]);
    return evidence;
}

private void ownDeployment(LocalRpc rpc, string authority, string target = programKey)
{
    const program = rpc.account(target);
    const bytes = data(program);
    enforce(program["owner"].str == loaderKey && program["executable"].boolean
            && bytes.length == 36 && bytes[0 .. 4] == [2, 0, 0, 0], "owned deployment missing");
    const programData = rpc.account(encode58(bytes[4 .. 36]));
    const header = data(programData);
    enforce(programData["owner"].str == loaderKey && header.length >= 45
            && header[0 .. 4] == [3, 0, 0, 0] && header[12] == 1,
            "owned deployment must have the fresh authority");
    enforce(encode58(header[13 .. 45]) == authority, "RPC does not belong to this fresh deployment");
}

private void proof(string artifactPath, string driverPath, ushort port, string mode,
        string harnessPath = null)
{
    enforce(port >= 1024 && port <= 65_450, "RPC port must leave room for local auxiliary ports");
    const artifact = cast(ubyte[]) read(artifactPath);
    const primaryLimit = (mode == "run-harness" ? 10UL : 4UL) * 1024 * 1024;
    enforce(artifact.length >= 64 && artifact.length <= primaryLimit - 45
            && artifact[0 .. 4] == [127, 'E', 'L', 'F'], "bounded ELF artifact required");
    const dual = mode == "run-worker";
    enforce(dual == (harnessPath.length != 0), "worker suite requires exactly one separate harness artifact");
    const harnessArtifact = dual ? cast(ubyte[]) read(harnessPath) : null;
    if (dual)
        enforce(harnessArtifact.length >= 64 && harnessArtifact.length <= 10 * 1024 * 1024 - 45
                && harnessArtifact[0 .. 4] == [127, 'E', 'L', 'F'], "bounded harness ELF required");
    const env = localEnvironment();
    string[string] tools;
    auto report = parseJSON(`{"passed":false,"program":"","artifact":"","artifactSha256":"",` ~
            `"driverSha256":"","tools":{},"genesis":"","endpoint":"","directory":""}`);
    foreach (name; ["solana", "solana-keygen", "solana-test-validator"])
    {
        const path = executable(name);
        const versionText = run([path, "--version"], env);
        const label = name == "solana" ? "solana-cli" : name;
        enforce(versionText.startsWith(label ~ " 3.0.8 "), "supported Agave version is 3.0.8: " ~ versionText);
        tools[name] = path;
        auto observed = parseJSON(`{"path":"","version":"","sha256":""}`);
        observed["path"] = path;
        observed["version"] = versionText;
        observed["sha256"] = fileDigest(path);
        report["tools"][name] = observed;
    }
    const root = absolutePath("build/kernel-bank-runs");
    mkdirRecurse(root);
    auto pattern = (buildPath(root, "run-XXXXXX") ~ '\0').dup;
    enforce(mkdtemp(pattern.ptr) !is null, "create fresh local proof directory");
    const directory = cast(string) pattern[0 .. $ - 1].idup;
    const authorityPath = buildPath(directory, "authority.json");
    const reportPath = buildPath(directory, "setup-report.json");
    Pid validator;
    scope (exit)
    {
        scope (exit)
            write(reportPath, report.toPrettyString);
        scope (exit)
            if (exists(authorityPath))
                remove(authorityPath); // Only this run's newly generated test key.
        stop(validator);
    }
    report["program"] = programKey;
    report["artifact"] = artifactPath;
    report["artifactSha256"] = digest(artifact);
    if (dual)
    {
        report["harnessProgram"] = harnessKey;
        report["harnessArtifact"] = harnessPath;
        report["harnessArtifactSha256"] = digest(harnessArtifact);
    }
    report["driverSha256"] = fileDigest(driverPath);
    report["directory"] = directory;
    auto rpc = new LocalRpc(port);
    report["endpoint"] = rpc.endpoint;
    writeln("Local proof directory: ", directory);
    try
    {
        // --silent suppresses the mnemonic; the key file is private to this
        // fresh mode-0700 directory and is removed when the proof exits.
        run([
            tools["solana-keygen"], "--config", "/dev/null", "new", "--silent",
            "--no-bip39-passphrase", "--outfile", authorityPath
        ], env);
        enforce(chmod((authorityPath ~ '\0').ptr, 0x180) == 0, "protect ephemeral authority file");
        const authority = run([
            tools["solana-keygen"], "--config", "/dev/null", "pubkey", authorityPath
        ], env);
        report["ephemeralAuthority"] = authority;
        const fixtures = buildPath(directory, "fixtures");
        run([driverPath, "fixture", fixtures], env);
        const manifest = parseJSON(cast(string) read(buildPath(fixtures, "manifest.json")));
        string[] command = [
            tools["solana-test-validator"], "--config", "/dev/null", "--ledger",
            buildPath(directory, "ledger"),
            "--rpc-port", to!string(port), "--faucet-port", to!string(port + 4),
            "--gossip-port", to!string(port + 5),
            "--dynamic-port-range", to!string(port + 9) ~ "-" ~ to!string(port + 49),
            "--bind-address", "127.0.0.1", "--url", rpc.endpoint, "--mint", authority,
            "--upgradeable-program", programKey, artifactPath, authority
        ];
        if (dual)
            command ~= ["--upgradeable-program", harnessKey, harnessPath, authority];
        foreach (account; manifest["accounts"].array)
            command ~= ["--account", account["pubkey"].str, account["file"].str];
        auto log = File(buildPath(directory, "validator.log"), "w");
        auto input = File("/dev/null", "r");
        validator = spawnProcess(command, input, log, log, env, Config.newEnv);
        string genesis;
        auto timer = StopWatch(AutoStart.yes);
        while (timer.peek.total!"seconds" < 60)
        {
            active();
            enforce(!tryWait(validator).terminated, "owned test validator exited; inspect validator.log");
            try
            {
                const candidate = rpc.call("getGenesisHash").str;
                ownDeployment(rpc, authority);
                if (dual)
                    ownDeployment(rpc, authority, harnessKey);
                genesis = candidate;
                break;
            }
            catch (Exception)
            {
                active();
                Thread.sleep(dur!"msecs"(200));
            }
        }
        enforce(genesis.length != 0, "local validator readiness timed out");
        enforce(genesis != "91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n", "production genesis prohibited");
        report["genesis"] = genesis;
        const cli = [
            tools["solana"], "--config", "/dev/null", "--url", rpc.endpoint,
            "--keypair", authorityPath, "--commitment", "finalized"
        ];
        report["airdrop"] = run(cli ~ ["airdrop", "1", authority], env);
        report["finalization"] = run(cli ~ [
            "program", "set-upgrade-authority", programKey,
            "--upgrade-authority", authorityPath, "--final"
        ], env);
        if (dual)
            report["harnessFinalization"] = run(cli ~ [
            "program", "set-upgrade-authority", harnessKey,
            "--upgrade-authority", authorityPath, "--final"
        ], env);
        timer.reset();
        timer.start();
        bool authorityGone;
        string lastFailure;
        while (timer.peek.total!"seconds" < 60)
        {
            active();
            try
            {
                report["immutableArtifact"] = immutableArtifact(rpc, artifact, programKey, primaryLimit);
                if (dual)
                    report["immutableHarnessArtifact"] = immutableArtifact(rpc,
                            harnessArtifact, harnessKey, 10 * 1024 * 1024);
                authorityGone = true;
                break;
            }
            catch (Exception error)
            {
                lastFailure = error.msg;
                Thread.sleep(dur!"msecs"(200));
            }
        }
        enforce(authorityGone, "finalized immutable artifact readback failed: " ~ lastFailure);
        const resultPath = buildPath(directory, "transactions-report.json");
        report["driverOutput"] = run([driverPath, mode, rpc.endpoint, genesis, resultPath], env);
        report["transactionsReport"] = resultPath;
        const result = parseJSON(cast(string) read(resultPath));
        enforce(result["passed"].boolean, "local transaction proof did not pass");
        report["passed"] = true;
        writeln("PASS signed local transactions; report: ", reportPath);
    }
    catch (Exception error)
    {
        report["error"] = error.msg;
        throw error;
    }
}

int main(string[] args)
{
    signal(SIGINT, &interrupt);
    signal(SIGTERM, &interrupt);
    try
    {
        enforce(args.length >= 3 && args.length <= 6,
                "usage: kernel-bank-run PROGRAM.so DRIVER [PORT [run|run-harness|run-worker [HARNESS.so]]]");
        const mode = args.length >= 5 ? args[4] : "run";
        enforce(mode == "run" || mode == "run-harness" || mode == "run-worker", "unknown test suite");
        enforce((mode == "run-worker") == (args.length == 6), "worker suite requires HARNESS.so");
        proof(absolutePath(args[1]), absolutePath(args[2]), args.length >= 4 ? to!ushort(args[3])
                : 14_991,
                mode, args.length == 6 ? absolutePath(args[5]) : null);
        return 0;
    }
    catch (Exception error)
    {
        stderr.writeln(error.msg);
        return 1;
    }
}
