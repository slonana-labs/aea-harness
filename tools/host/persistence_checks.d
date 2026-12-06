/// Execute the account-backed program against independently generated postimages.
/// Clock and SHA-256 are ABI hooks; bank account rules and rollback are not emulated.
module host.persistence_checks;

import host.elf;
import host.vm;
import host.persistence_fixtures;
import host.mcp_fixtures;
import host.creation_checks : harnessImports;
import std.algorithm : max;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

JSONValue persistenceChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    auto cases = persistenceCases();
    size_t runs, maximumHashes;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (test; cases)
            {
                const at = instructionOffset(test.input);
                const input = agent ? agentEnvelope(test.input, at) : test.input;
                const expected = agent ? agentEnvelope(test.expected, at) : test.expected;
                size_t hashes;
                ulong syscall(string name, const(ulong)[] arguments, MemoryAccess memory)
                {
                    switch (name)
                    {
                    case "sol_get_clock_sysvar":
                        auto clock = memory(arguments[0], 40, true);
                        clock[] = 0;
                        writeLE(clock, 0, test.slot, 8);
                        return test.clockFailure ? 1 : 0;
                    case "sol_sha256":
                        enforce(arguments[1] == 3, "SHA slice count");
                        auto descriptors = memory(arguments[0], 48, false);
                        auto output = memory(arguments[2], 32, true);
                        ++hashes;
                        if (hashes == test.hashFailure)
                        {
                            output[] = 255;
                            return 7;
                        }
                        SHA256 digest;
                        digest.start();
                        foreach (size_t i; 0 .. 3)
                        {
                            const pointer = readLE(descriptors, i * 16, 8);
                            const size_t length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
                            if (length)
                                digest.put(memory(pointer, length, false));
                        }
                        const result = digest.finish();
                        output[] = result[];
                        return 0;
                    default:
                        throw new Exception("unregistered persistence syscall");
                    }
                }

                VmResult result;
                try
                    result = execute(image, input, true, fill, 200_000, &syscall);
                catch (Exception error)
                    throw new Exception(test.name ~ ": " ~ error.msg);
                enforce(result.status == test.status, test.name ~ ": status");
                enforce(result.input == expected, test.name ~ ": full postimage");
                enforce(result.calls == 0 && result.output.length == 0, test.name ~ ": no return data");
                maximum = max(maximum, result.instructions);
                maximumHashes = max(maximumHashes, hashes);
                runs++;
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["walletAndAgentSelectors"] = true;
    report["maximum_vm_instructions"] = maximum;
    report["maximum_sha256_calls"] = maximumHashes;
    report["clockAndHashAbiHooks"] = true;
    report["fullAccountPostimagesChecked"] = true;
    report["failurePostimagesUnchanged"] = true;
    report["liveSlonanaExecution"] = false;
    report["bankWritebackOrRollbackProven"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
