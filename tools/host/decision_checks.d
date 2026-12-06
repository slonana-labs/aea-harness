/// Compiled advice and record codecs against independently constructed bytes.
module host.decision_checks;

import host.decision_fixtures;
import host.elf;
import host.mcp_fixtures : accountless;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

JSONValue decisionChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/decision_entry.so"));
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; decisionCases())
        {
            const input = accountless(test.input);
            VmResult result;
            try
                result = execute(image, input, false, fill, 500_000);
            catch (Exception error)
                throw new Exception(test.name ~ ": " ~ error.msg);
            enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
            enforce(result.output == test.output, test.name ~ ": exact output");
            enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": publication count");
            enforce(result.input == input, test.name ~ ": complete immutable input");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["instructionCeiling"] = 500_000;
    report["maximumJsonBytes"] = 1024;
    report["maximumQuotedBytes"] = 4096;
    report["canonicalAdviceBytes"] = 672;
    report["retainedRecordBytes"] = 1024;
    report["stackFill"] = JSONValue([0, 165]);
    report["inputReadOnly"] = true;
    report["publicConsumptionImplemented"] = false;
    report["policyAdmissionImplemented"] = false;
    report["liveSlonanaExecution"] = false;
    return report;
}
