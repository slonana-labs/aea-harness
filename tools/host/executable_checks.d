/// Compiled loader identity with exact SHA C-ABI checks and independent hashes.
module host.executable_checks;

import host.elf;
import host.executable_fixtures;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] executableImports = ["sol_sha256", "sol_set_return_data"];

JSONValue executableChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/executable_entry.so"), executableImports
            .dup);
    ulong maximum;
    size_t runs;
    const cases = executableCases();
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; cases)
        {
            size_t hashes;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_sha256" && args[1] == 3, "executable SHA ABI");
                ++hashes;
                auto output = memory(args[2], 32, true);
                if (test.hashFailure)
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
                    enforce(length <= 1_048_576, "bounded hash slice");
                    if (i == 0)
                        enforce(length == 128, "commitment prefix length");
                    if (length)
                        hash.put(memory(readLE(slices, i * 16, 8), cast(size_t) length, false));
                }
                const digest = hash.finish();
                output[] = digest[];
                return 0;
            }

            const result = execute(image, test.input, false, fill, 200_000, &syscall);
            enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
            enforce(hashes == test.hashes, test.name ~ ": SHA count");
            enforce(result.output == test.output, test.name ~ ": exact identity");
            enforce(result.calls == (test.status ? 0 : 1), test.name ~ ": publication count");
            enforce(result.input == test.input, test.name ~ ": readonly input");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["maximumAccountDataBytes"] = 1_048_576;
    report["sha256AbiHook"] = true;
    report["fullAllocatedAccountBytesHashed"] = true;
    report["inputReadOnly"] = true;
    report["liveSlonanaExecution"] = false;
    report["runtimeDispatchBindingProven"] = false;
    return report;
}
