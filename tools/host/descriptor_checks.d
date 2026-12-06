/// Byte-exact execution of the compiled descriptor boundary in the D SBF VM.
module host.descriptor_checks;

import host.descriptor_fixtures;
import host.creation_checks : harnessImports;
import host.elf;
import host.mcp_fixtures : accountless, fnv, opcodes;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

JSONValue descriptorChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/descriptor_entry.so"));
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; descriptorCases())
        {
            const input = accountless([test.ordinal] ~ test.input);
            VmResult result;
            try
                result = execute(image, input, false, fill, 200_000);
            catch (Exception error)
                throw new Exception(test.name ~ ": " ~ error.msg);
            enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
            enforce(result.output == test.output, test.name ~ ": exact output");
            enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": publication count");
            enforce(result.input == input, test.name ~ ": full input preserved");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto harness = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (i, opcode; opcodes)
        {
            const discovery = accountless(little(fnv("tools/detail")) ~ [opcode]);
            const reply = execute(harness, discovery, true, fill, 200_000);
            enforce(reply.status == 0 && reply.calls == 1 && reply.input == discovery, "MCP publication");
            const input = accountless([cast(ubyte) 0] ~ reply.output);
            const result = execute(image, input, false, fill, 200_000);
            const expected = harnessClaimStatus(i);
            const classified = result.status == expected && result.calls == (expected == 0 ? 1 : 0);
            enforce(classified, "classify actual harness MCP descriptor");
            enforce(result.output == (expected ? null : harnessClaim(i)), "exact compiled harness claim");
            enforce(result.input == input, "harness descriptor input preserved");
            maximum = max(maximum, result.instructions);
            runs += 2;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["harnessRoundTrips"] = opcodes.length * 2;
    report["maximum_vm_instructions"] = maximum;
    report["maximumAccountClaims"] = 8;
    report["maximumArguments"] = 16;
    report["maximumReturnFields"] = 8;
    report["maximumNameBytes"] = 352;
    report["stackFill"] = JSONValue([0, 165]);
    report["inputReadOnly"] = true;
    report["liveSlonanaExecution"] = false;
    report["authorityAdmissionImplemented"] = false;
    return report;
}
