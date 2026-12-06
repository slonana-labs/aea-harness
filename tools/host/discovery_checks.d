/// Compiled public discovery against Clock/PDA ABI test doubles.
module host.discovery_checks;

import host.creation_checks : harnessImports;
import host.creation_fixtures : address, seeds, bumps;
import host.discovery_fixtures;
import host.mcp_fixtures;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

JSONValue discoveryChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (test; discoveryCases())
            {
                const at = instructionOffset(test.input.bytes);
                const input = agent ? agentEnvelope(test.input.bytes, at) : test.input.bytes;
                const expectedPostimage = agent ? agentEnvelope(test.expected, at) : test.expected;
                ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
                {
                    if (name == "sol_get_clock_sysvar")
                    {
                        auto clock = memory(args[0], 40, true);
                        clock[] = 0;
                        writeLE(clock, 0, test.slot, 8);
                        return test.clockFailure ? 7 : 0;
                    }
                    enforce(name == "sol_try_find_program_address", "unexpected discovery syscall: " ~ name);
                    const expected = seeds(4, false);
                    enforce(args[1] == expected.length, "discovery seed count");
                    const descriptors = memory(args[0], expected.length * 16, false);
                    foreach (size_t i; 0 .. expected.length)
                    {
                        const length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
                        enforce(length == expected[i].length, "discovery seed length");
                        enforce(memory(readLE(descriptors, i * 16, 8), length, false) == expected[i],
                                "discovery seed bytes");
                    }
                    enforce(memory(args[2], 32, false) == test.input.bytes[$ - 32 .. $], "discovery PDA program");
                    memory(args[3], 32, true)[] = address(4);
                    memory(args[4], 1, true)[0] = bumps[4];
                    return test.addressFailure ? 7 : 0;
                }

                VmResult result;
                try
                    result = execute(image, input, true, fill, 200_000, &syscall);
                catch (Exception error)
                    throw new Exception(test.name ~ ": " ~ error.msg);
                enforce(result.status == test.status, test.name ~ ": status " ~ to!string(
                        result.status)
                        ~ ", expected " ~ to!string(test.status));
                enforce(result.input == expectedPostimage, test.name ~ ": complete account postimage");
                enforce(result.calls == 0, "discovery unexpectedly returned data");
                maximum = max(maximum, result.instructions);
                ++runs;
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["walletAndAgentSelectors"] = true;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["fullPostimagesChecked"] = true;
    report["durableCursorImplemented"] = true;
    report["candidateCapacity"] = 8;
    report["clockAndPdaAbiHooks"] = true;
    report["liveSlonanaExecution"] = false;
    report["capabilityAdmissionImplemented"] = false;
    return report;
}
