/// Compiled test probe with synthetic observations, not a custody interpreter.
module host.job_checks;

import host.elf;
import host.vm;
import host.job_fixtures;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] jobImports = ["sol_sha256", "sol_set_return_data"];

JSONValue jobChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/job_entry.so"), jobImports.dup);
    size_t runs, rejected;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; jobCases())
        {
            size_t hashes;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_sha256" && args[1] == 3, "obligation SHA ABI");
                auto output = memory(args[2], 32, true);
                if (++hashes == test.failHash)
                {
                    output[] = 255;
                    return 7;
                }
                SHA256 digest;
                digest.start();
                auto slices = memory(args[0], 48, false);
                foreach (size_t i; 0 .. 3)
                {
                    const size_t length = cast(size_t) readLE(slices, i * 16 + 8, 8);
                    if (length)
                        digest.put(memory(readLE(slices, i * 16, 8), length, false));
                }
                const value = digest.finish();
                output[] = value[];
                return 0;
            }

            auto envelope = jobEnvelope(test);
            auto expected = envelope.dup;
            if (test.status == 0)
                expected[96 .. 1376] = test.expected;
            const result = execute(image, envelope, true, fill, 100_000, &syscall);
            enforce(result.status == test.status, test.name ~ ": " ~ to!string(
                    result.status)
                    ~ " expected " ~ to!string(test.status));
            enforce(result.input == expected, test.name ~ ": full postimage");
            enforce(result.output == test.payment, test.name ~ ": exact payment plan");
            enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": return count");
            maximum = max(maximum, result.instructions);
            runs++;
            rejected += test.status != 0;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["rejections"] = rejected;
    report["maximum_vm_instructions"] = maximum;
    report["instruction_limit"] = 100_000;
    report["independentCompletePostimages"] = true;
    report["stackFill"] = JSONValue([0, 165]);
    report["syntheticObservations"] = true;
    report["publicKernelInterpreter"] = false;
    report["lamportTransfersExecuted"] = false;
    report["liveSlonanaExecution"] = false;
    report["authorityOrCustodyProven"] = false;
    return report;
}
