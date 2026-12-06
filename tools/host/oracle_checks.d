/// Compiled oracle provenance boundary with independent records and SHA ABI hooks.
module host.oracle_checks;

import host.elf;
import host.oracle_fixtures;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] oracleImports = ["sol_sha256", "sol_set_return_data"];

JSONValue oracleChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/oracle_entry.so"), oracleImports.dup);
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; oracleCases())
        {
            size_t hashes;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_sha256" && args[1] == 3, "oracle SHA ABI");
                ++hashes;
                auto output = memory(args[2], 32, true);
                if (hashes == test.failAt)
                {
                    output[] = 255;
                    return 7;
                }
                const slices = memory(args[0], 48, false);
                SHA256 hash;
                hash.start();
                foreach (i; 0 .. 3)
                {
                    const length = readLE(slices, i * 16 + 8, 8);
                    enforce(length <= 16_384, "bounded oracle hash");
                    if (hashes == 1)
                        enforce(length == [22UL, 32UL, 8UL][i], "response address tuple");
                    else
                        enforce(i == 1 || length == 0, "body hash has no domain prefix");
                    if (length)
                        hash.put(memory(readLE(slices, i * 16, 8), cast(size_t) length, false));
                }
                output[] = hash.finish()[];
                return 0;
            }

            const result = execute(image, test.input, false, fill, 300_000, &syscall);
            enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
            enforce(hashes == test.hashes, test.name ~ ": hash count");
            enforce(result.output == test.output, test.name ~ ": exact observation");
            enforce(result.calls == (test.status ? 0 : 1), test.name ~ ": publication count");
            enforce(result.input == test.input, test.name ~ ": readonly input");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["instructionCeiling"] = 300_000;
    report["stackFill"] = JSONValue([0, 165]);
    report["maximumResponseBytes"] = 16_384;
    report["maximumRecordBytes"] = 21_240;
    report["inputReadOnly"] = true;
    report["expectedIntentAuthenticationInHarness"] = false;
    report["liveSlonanaExecution"] = false;
    return report;
}
