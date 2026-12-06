/// Compiled creation against C-ABI-checked System/PDA test doubles. Rejected
/// CPI sequences expose partial VM state here; only the real bank can roll it back.
module host.creation_checks;

import host.creation_fixtures;
import host.mcp_fixtures;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] harnessImports = [
    "sol_sha256", "sol_get_clock_sysvar", "sol_get_rent_sysvar",
    "sol_try_find_program_address", "sol_create_program_address", "sol_invoke_signed_c",
    "sol_set_return_data", "sol_get_return_data"
];

JSONValue creationChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    auto cases = creationCases();
    size_t runs, maximumCalls;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (test; cases)
            {
                const at = instructionOffset(test.input.bytes);
                const input = agent ? agentEnvelope(test.input.bytes, at) : test.input.bytes;
                const expectedPostimage = agent ? agentEnvelope(test.expected, at) : test.expected;
                size_t calls, finds;
                auto steps = systemSteps(test.input);
                ulong invokeSystem(const(ulong)[] args, MemoryAccess memory)
                {
                    const step = steps[calls++];
                    auto ix = memory(args[0], 40, false);
                    enforce(memory(readLE(ix, 0, 8), 32, false) == new ubyte[32], "System target");
                    const size_t count = step.opcode == 2 ? 2 : 1;
                    enforce(readLE(ix, 16, 8) == count && args[2] == test.input.count, "CPI account count");
                    auto envelope = memory(inputBase, test.input.bytes.length, true);
                    auto infos = memory(args[1], test.input.count * 56, false);
                    foreach (size_t i; 0 .. test.input.count)
                    {
                        const size_t offset = test.input.offsets[i];
                        const size_t at = i * 56;
                        enforce(readLE(infos, at, 8) == inputBase + offset - 80, "CPI key pointer");
                        enforce(readLE(infos, at + 8, 8) == inputBase + offset - 16, "CPI balance pointer");
                        enforce(readLE(infos, at + 16, 8) == readLE(envelope, offset - 8, 8),
                                "CPI refreshed data length");
                        enforce(readLE(infos, at + 24, 8) == inputBase + offset, "CPI data pointer");
                        enforce(readLE(infos, at + 32, 8) == inputBase + offset - 48, "CPI owner pointer");
                        enforce(readLE(infos, at + 40, 8) == 0, "CPI rent epoch");
                        enforce(infos[at + 48 .. at + 51] == envelope[offset - 87 .. offset - 84],
                                "CPI unchanged caller flags");
                        enforce(infos[at + 51 .. at + 56] == new ubyte[5], "CPI zero padding");
                    }
                    auto metas = memory(readLE(ix, 8, 8), count * 16, false);
                    const size_t length = step.opcode == 1 ? 36 : 12;
                    enforce(readLE(ix, 32, 8) == length, "System wire length");
                    auto data = memory(readLE(ix, 24, 8), length, false);
                    enforce(readLE(data, 0, 4) == step.opcode, "System discriminant");
                    if (step.opcode == 1)
                        enforce(data[4 .. $] == test.input.bytes[$ - 32 .. $], "Assign owner");
                    else
                        enforce(readLE(data, 4, 8) == step.amount, "System amount/space");
                    foreach (size_t i; 0 .. count)
                    {
                        const size_t role = count == 2 && i == 0 ? test.input.count - 1 : step.role;
                        const size_t offset = test.input.offsets[role];
                        enforce(memory(readLE(metas, i * 16, 8), 32, false)
                                == test.input.bytes[offset - 80 .. offset - 48], "CPI key");
                        enforce(metas[i * 16 + 8] == 1, "CPI writable");
                        enforce(metas[i * 16 + 9] == (count == 2 && i == 1 ? 0 : 1), "CPI signer");
                    }
                    enforce(args[4] == (step.opcode == 2 ? 0 : 1), "PDA signer count");
                    if (args[4])
                    {
                        auto signer = memory(args[3], 16, false);
                        auto expected = seeds(step.role, true);
                        enforce(readLE(signer, 8, 8) == expected.length, "signer seed count");
                        auto descriptors = memory(readLE(signer, 0, 8), expected.length * 16, false);
                        foreach (size_t i; 0 .. expected.length)
                            enforce(memory(readLE(descriptors, i * 16, 8), expected[i].length, false)
                                    == expected[i], "invoke signer seeds");
                    }
                    if (test.fault == Fault.invoke && calls == test.failAt)
                        return 77;
                    applyStep(envelope, test.input, step);
                    const size_t offset = test.input.offsets[step.role];
                    if (calls == test.failAt)
                    {
                        if (test.fault == Fault.wrongCredit)
                            envelope[offset - 16]++;
                        if (test.fault == Fault.wrongOwner)
                            envelope[offset - 48] ^= 1;
                        if (test.fault == Fault.dirtyData)
                            envelope[offset] = 1;
                    }
                    return 0;
                }

                ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
                {
                    if (name == "sol_get_clock_sysvar")
                    {
                        auto output = memory(args[0], 40, true);
                        output[] = 0;
                        writeLE(output, 0, 105, 8);
                        return test.fault == Fault.clock ? 7 : 0;
                    }
                    if (name == "sol_get_rent_sysvar")
                    {
                        auto output = memory(args[0], 17, true);
                        output[] = 0;
                        writeLE(output, 0, 35, 8);
                        writeLE(output, 8, test.fault == Fault.threshold ? 0 : 0x4000000000000000UL, 8);
                        return test.fault == Fault.rent ? 7 : 0;
                    }
                    if (name == "sol_sha256")
                    {
                        enforce(args[1] == 3, "policy SHA descriptors");
                        auto output = memory(args[2], 32, true);
                        if (test.fault == Fault.hash)
                        {
                            output[] = 255;
                            return 7;
                        }
                        SHA256 digest;
                        digest.start();
                        auto descriptors = memory(args[0], 48, false);
                        foreach (size_t i; 0 .. 3)
                        {
                            const size_t length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
                            if (length)
                                digest.put(memory(readLE(descriptors, i * 16, 8), length, false));
                        }
                        const result = digest.finish();
                        output[] = result[];
                        return 0;
                    }
                    if (name == "sol_try_find_program_address" || name == "sol_create_program_address")
                    {
                        const bool find = name == "sol_try_find_program_address";
                        const size_t role = find ? finds++ : steps[calls].role;
                        enforce(role < 5, "PDA role");
                        auto expected = seeds(role, !find);
                        enforce(args[1] == expected.length, "PDA seed count");
                        auto descriptors = memory(args[0], expected.length * 16, false);
                        foreach (size_t i; 0 .. expected.length)
                        {
                            const size_t length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
                            enforce(length == expected[i].length, "PDA seed width");
                            enforce(memory(readLE(descriptors, i * 16, 8), length, false) == expected[i],
                                    "PDA seed bytes");
                        }
                        enforce(memory(args[2], 32, false) == test.input.bytes[$ - 32 .. $], "PDA program");
                        memory(args[3], 32, true)[] = address(role);
                        if (find)
                            memory(args[4], 1, true)[0] = bumps[role];
                        return (find && test.fault == Fault.find) || (!find && test.fault == Fault
                                .derive) ? 7 : 0;
                    }
                    enforce(name == "sol_invoke_signed_c", "unexpected creation syscall");
                    return invokeSystem(args, memory);
                }

                VmResult result;
                try
                    result = execute(image, input, true, fill, 1_000_000, &syscall);
                catch (Exception error)
                    throw new Exception(test.name ~ ": " ~ error.msg);
                enforce(result.status == test.status, test.name ~ ": status");
                enforce(result.input == expectedPostimage, test.name ~ ": full postimage");
                enforce(calls == test.expectedCalls, test.name ~ ": CPI count");
                enforce(result.calls == 0, "no creation return data");
                maximum = max(maximum, result.instructions);
                maximumCalls = max(maximumCalls, calls);
                runs++;
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["walletAndAgentSelectors"] = true;
    report["maximum_vm_instructions"] = maximum;
    report["maximum_system_cpis"] = maximumCalls;
    report["pdaFixturesFromSlonanaCli"] = true;
    report["runtimeSyscallsAreAbiTestDoubles"] = true;
    report["fullPostimagesChecked"] = true;
    report["partialCpiFailureStateObserved"] = true;
    report["actualBankRollbackProven"] = false;
    report["liveSlonanaExecution"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
