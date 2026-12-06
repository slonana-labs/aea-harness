/// Execute the public kernel ELF against independent record and address vectors.
module host.kernel_checks;

import host.elf;
import host.vm;
import host.job_fixtures;
import std.algorithm : max;
import std.digest : fromHexString;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.functional : toDelegate;
import std.json : JSONValue, parseJSON;

enum string[] kernelImports = ["sol_set_return_data", "sol_sha256", "sol_try_find_program_address"];
// Offline solana find-program-derived-address: program [6;32], customer [2;32],
// zero-padded 16-byte ASCII "aea-k1-job", LE64 nonce 7.
private enum derived = fromHexString("c9a9c7d15debfddf8e0b742f0e598fb464cba4be2f36c0037d96704dfa001e80");

private ulong observe(string name, const(ulong)[] args, MemoryAccess memory)
{
    enforce(args[1] == 3, "three canonical slices");
    const desc = memory(args[0], 48, false);
    ubyte[] part(size_t i)
    {
        const length = readLE(desc, i * 16 + 8, 8);
        return length ? memory(readLE(desc, i * 16, 8), cast(size_t) length, false) : null;
    }

    if (name == "sol_sha256")
    {
        SHA256 hash;
        hash.start();
        foreach (i; 0 .. 3)
            hash.put(part(i));
        memory(args[2], 32, true)[] = hash.finish()[];
        return 0;
    }
    enforce(name == "sol_try_find_program_address", "kernel syscall");
    enforce(part(0) == cast(const(ubyte)[]) "aea-k1-job\0\0\0\0\0\0", "kernel PDA domain");
    const customer = part(1);
    enforce(customer.length == 32 && part(2) == little(7), "customer and nonce dimensions");
    foreach (value; customer)
        enforce(value == 2, "customer seed");
    foreach (value; memory(args[2], 32, false))
        enforce(value == 6, "invocation id");
    memory(args[3], 32, true)[] = derived[];
    memory(args[4], 1, true)[0] = 254;
    return 0;
}

private ulong fnv(string name)
{
    ulong hash = 0xcbf29ce484222325;
    foreach (ch; name)
        hash = (hash ^ ch) * 0x100000001b3;
    return hash;
}

private size_t discoveryChecks(ref ElfImage image)
{
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (op; [0, 8, 9, 10])
        {
            auto wire = op ? little(0xf3ffb0ee861dbad8UL) ~ cast(ubyte) op : little(0xf36aea2738a2b315UL);
            auto envelope = little(0) ~ little(wire.length) ~ wire ~ new ubyte[32];
            const result = execute(image, envelope, false, fill);
            enforce(result.input == envelope && (result.status == 0) == (op != 10),
                    "accountless kernel discovery disposition");
            if (op != 10)
            {
                enforce(result.calls == 1, "one description");
                const doc = parseJSON(cast(const(char)[]) result.output);
                const entries = doc["tools"].array;
                enforce(doc["name"].str == "aea_job_v1" && entries.length == (op ? 1 : 2),
                        "kernel catalog identity and size");
                enforce(entries[0]["n"].str == (op == 9 ? "job_result" : "job_status"),
                        "kernel descriptor selector binding");
                if (op)
                    enforce(entries[0]["p"]["job_r"].str == "pubkey", "readonly job account");
            }
            else
                enforce(result.calls == 0, "unknown detail cannot publish");
            ++runs;
        }
    return runs;
}

JSONValue kernelChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/kernel.so"), kernelImports.dup);
    size_t runs;
    ulong maximum;
    foreach (phase; 1 .. 5)
        foreach (op; [8, 9])
            foreach (agent; [false, true])
                foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
                {
                    JobCase fixture;
                    fixture.record = jobRecord(cast(ubyte) phase, true);
                    fixture.record[28 .. 60] = derived[];
                    bindJobTerms(fixture.record);
                    fixture.wire = agent ? little(fnv(op == 8 ? "job_status" : "job_result")) : [
                        cast(ubyte) op
                    ];
                    auto envelope = jobEnvelope(fixture);
                    envelope[10] = 0;
                    envelope[16 .. 48] = derived[];
                    auto result = execute(image, envelope, false, fill, 200_000, toDelegate(&observe));
                    const r = fixture.record;
                    const expected = op == 8 ? [r[9], r[452]] ~ r[20 .. 28] ~ r[360 .. 368]
                        ~ r[384 .. 392] ~ r[400 .. 416] ~ r[224 .. 256] : jobOutput(true);
                    const available = op == 8 || phase >= 3;
                    enforce((result.status == 0) == available, "record disposition");
                    enforce(result.calls == (available ? 1 : 0), "kernel publication count");
                    enforce(result.output == (available ? expected : null), "kernel return bytes");
                    enforce(result.input == envelope, "readonly kernel postimage");
                    maximum = max(maximum, result.instructions);
                    ++runs;
                }
    auto report = parseJSON("{}");
    report["discoveryRuns"] = discoveryChecks(image);
    report["publicReadRuns"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["pdaSyscallModeled"] = true;
    report["liveSlonanaExecution"] = false;
    return report;
}
