/// Compiled discovery against independent account bytes and expected summaries.
module host.registry_checks;

import host.elf;
import host.vm;
import host.registry_fixtures;
import std.algorithm : max;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;
import std.conv : to;

JSONValue registryChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/registry_entry.so"));
    const cases = registryCases();
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; cases)
        {
            const result = execute(image, test.input, false, fill);
            enforce(result.status == test.status, test.name ~ ": " ~ to!string(result.status));
            enforce(result.output == test.output, test.name ~ ": exact output");
            enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": return calls");
            enforce(result.input == test.input, test.name ~ ": input preserved");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["inputReadOnly"] = true;
    report["liveSlonanaExecution"] = false;
    report["executableControlProven"] = false;
    report["durableCursorImplemented"] = false;
    return report;
}
