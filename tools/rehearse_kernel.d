/// Rehearses the pinned kernel on a copy under a new program id: deploy, read back, freeze, good path, cancel.
/// Spends about 0.17 SLON per run and never touches the real kernel. Keys it makes are kept, never deleted.
module rehearse_kernel;

import aea.worker_kernel_id : workerKernelBytes, workerKernelSha256;
import core.thread : Thread;
import core.time : dur;
import std.algorithm : canFind;
import std.conv : to;
import std.datetime : Clock;
import std.digest.sha : sha256Of;
import std.digest : toHexString;
import std.exception : enforce;
import std.file : exists, mkdirRecurse, read, write;
import std.json : JSONValue, parseJSON;
import std.path : buildPath, expandTilde;
import std.process : environment, execute;
import std.stdio : stderr, writeln;
import std.string : indexOf, strip, toLower;

private enum kernelElf = "build/sbf/kernel.so";
private enum loader = "BPFLoaderUpgradeab1e11111111111111111111111";
private enum probe = "build/live-kernel-probe";

private string run(string step, string[] command)
{
    stderr.writeln("STEP ", step);
    const result = execute(command, maxOutput: 16 * 1024 * 1024);
    enforce(result.status == 0, step ~ " failed:\n" ~ result.output);
    return result.output;
}

/// Retries only when the tool says it sent nothing, so a repeat cannot create or pay twice.
private string runSafely(string step, string[] command, string unsentMarker)
{
    foreach (attempt; 0 .. 4)
    {
        stderr.writeln("STEP ", step, attempt ? " (retry)" : "");
        const result = execute(command, maxOutput: 16 * 1024 * 1024);
        if (result.status == 0)
            return result.output;
        enforce(result.output.canFind(unsentMarker) && attempt < 3, step ~ " failed:\n" ~ result
                .output);
        Thread.sleep(dur!"seconds"(20));
    }
    assert(false);
}

private enum bufferMarker = "buffer created: ";

/// The CLI keeps its buffer key in memory, so a failed deploy strands the rent. The deploy wallet is the
/// buffer's authority: find the buffer from its creation signature, close it, and let the caller retry.
private void reclaimBuffer(string endpoint, string output, string wallet)
{
    const start = output.indexOf(bufferMarker);
    if (start < 0)
        return;
    const rest = output[start + bufferMarker.length .. $];
    const signature = rest[0 .. rest.indexOf('\n') < 0 ? rest.length : rest.indexOf('\n')].strip;
    const buffer = run("find stranded buffer", [probe, "buffer-of", endpoint, signature, "-", "0"])
        .strip;
    runSafely("close stranded buffer", [
        "slonana", "program", "invoke", loader, "--data", "05000000", "--account", buffer ~ ":w",
        "--account", wallet ~ ":w", "--account", wallet ~ ":s"
    ], "nothing was sent");
}

/// Deploys the copy. A failure after the buffer exists closes the buffer and tries again, so nothing is
/// stranded; a failure before it exists just repeats.
private string deployCopy(string endpoint, string[] command, string wallet)
{
    foreach (attempt; 0 .. 4)
    {
        stderr.writeln("STEP deploy copy", attempt ? " (retry)" : "");
        const result = execute(command, maxOutput: 16 * 1024 * 1024);
        if (result.status == 0)
            return result.output;
        reclaimBuffer(endpoint, result.output, wallet);
        enforce(attempt < 3, "deploy copy failed after reclaiming its buffer:\n" ~ result.output);
        Thread.sleep(dur!"seconds"(20));
    }
    assert(false);
}

private string newKeypair(string directory, string name)
{
    const file = buildPath(directory, name ~ ".json");
    run("keygen " ~ name, ["slonana", "keygen", "new", "--outfile", file, "--no-bip39-passphrase"]);
    const seed = parseJSON(cast(string) read(file)).array[0 .. 32];
    ubyte[] bytes;
    foreach (value; seed)
        bytes ~= cast(ubyte) value.integer;
    write(buildPath(directory, name ~ ".seed"), bytes);
    return file;
}

private string addressOf(string keypair = null)
{
    return run("address", keypair.length ? ["slonana", "address", "-k", keypair] : [
        "slonana", "address"
    ]).strip;
}

private JSONValue probeJson(string step, string[] arguments)
{
    return parseJSON(run(step, [probe] ~ arguments));
}

int main()
{
    enforce(environment.get("REHEARSE_SPEND", "") == "yes",
            "this deploys a kernel copy and spends about 0.17 SLON; set REHEARSE_SPEND=yes to run it");
    const endpoint = environment.get("SLON_RPC", "http://rpc.slonana.com:8899");
    const elf = cast(const(ubyte)[]) read(kernelElf);
    enforce(elf.length == workerKernelBytes && sha256Of(elf)
            .toHexString.toLower == workerKernelSha256,
            kernelElf ~ " is not the pinned kernel; run make build-sbf first");
    enforce(exists(probe), "build the probe first: make build/live-kernel-probe");

    const stamp = Clock.currTime.toUTC.toISOExtString[0 .. 19];
    const directory = expandTilde(buildPath("~/.config/aea-harness/rehearsals", stamp));
    mkdirRecurse(directory);
    const programKeypair = newKeypair(directory, "program");
    const payerKeypair = newKeypair(directory, "payer");
    newKeypair(directory, "worker");
    const program = addressOf(programKeypair);
    const payer = addressOf(payerKeypair);
    writeln("rehearsal copy ", program, " keys in ", directory);

    run("fund payer", ["slonana", "transfer", payer, "0.01"]);
    deployCopy(endpoint, [
        "slonana", "program", "deploy", kernelElf, "--program-keypair", programKeypair, "--max-len",
        workerKernelBytes.to!string, "--aea-kind", "escrow", "--aea-name", "aea-job-kernel-rehearsal"
    ], addressOf());

    auto before = probeJson("read back", ["verify", endpoint, program, "-", "0"]);
    enforce(before["length"].integer == workerKernelBytes + 45
            && before["sha256AfterHeader"].str == workerKernelSha256, "the copy's bytes differ from the pin");
    runSafely("freeze copy", [
        "slonana", "program", "invoke", loader, "--data", "04000000", "--account",
        before["programData"].str ~ ":w", "--account", addressOf() ~ ":s"
    ], "nothing was sent");
    auto after = probeJson("read back after freeze", ["verify", endpoint, program, "-", "0"]);
    enforce(after["authorityRemoved"].boolean, "the copy still has an upgrade authority");

    const seeds = [buildPath(directory, "payer.seed"), buildPath(directory, "worker.seed")];
    auto good = probeJson("good path", ["lifecycle", endpoint, program] ~ seeds ~ ["1"]);
    auto cancel = probeJson("cancel path", ["offer-cancel", endpoint, program] ~ seeds ~ ["2"]);
    auto report = JSONValue([
        "program": JSONValue(program),
        "directory": JSONValue(directory),
        "readBack": before,
        "afterFreeze": after,
        "goodPath": good,
        "cancelPath": cancel
    ]);
    write(buildPath(directory, "report.json"), report.toPrettyString);
    writeln(report.toPrettyString);
    return 0;
}
