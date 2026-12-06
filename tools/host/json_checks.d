/// Compiled strict JSON parser against independent wire and query fixtures.
module host.json_checks;

import host.elf;
import host.json_fixtures;
import host.mcp_fixtures : accountless;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

JSONValue jsonChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/json_entry.so"));
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; jsonCases())
        {
            const input = accountless([test.mode] ~ test.input);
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
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["maximumInputBytes"] = 1024;
    report["maximumTokens"] = 160;
    report["maximumContainerDepth"] = 8;
    report["maximumKeyScalarComparisons"] = 256;
    report["stackFill"] = JSONValue([0, 165]);
    report["inputReadOnly"] = true;
    report["liveSlonanaExecution"] = false;
    report["descriptorAdmissionImplemented"] = false;
    return report;
}
