/// Compiled retained-question reload, pure transitions and full scratch postimages.
module host.oracle_intent_checks;

import host.elf;
import host.vm;
import host.oracle_intent_fixtures;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] oracleIntentImports = [
    "sol_sha256", "sol_set_return_data",
    "sol_invoke_signed_c", "sol_create_program_address"
];

JSONValue oracleIntentChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/oracle_intent_entry.so"), oracleIntentImports
            .dup);
    size_t runs, restartRuns;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        foreach (test; oracleIntentCases() ~ oracleBoundCases())
            cast(void) checked(image, test, fill, runs, maximum);
        foreach (large; [false, true])
        {
            auto saved = oracleIntentFixture(1, large);
            auto pending = oracleIntentFixture(2, large);
            auto closed = oracleIntentFixture(3, large);
            saved = checked(image, oracleIntentCase(1, saved, saved), fill, restartRuns, maximum);
            saved = checked(image, oracleIntentCase(2, saved, pending, false, 105,
                    oracleIssueFixture()), fill, restartRuns, maximum);
            saved = checked(image, oracleIntentCase(6, saved, pending), fill, restartRuns, maximum);
            saved = checked(image, oracleIntentCase(3, saved, closed, false, 150,
                    oracleClosureFixture(closed)), fill, restartRuns, maximum);
            cast(void) checked(image, oracleIntentCase(5, saved, closed), fill, restartRuns, maximum);
            saved = oracleIntentFixture(1, large);
            auto abandoned = oracleIntentFixture(4, large);
            saved = checked(image, oracleIntentCase(1, saved, saved), fill, restartRuns, maximum);
            saved = checked(image, oracleIntentCase(4, saved, abandoned, true, 451),
                    fill, restartRuns, maximum);
            cast(void) checked(image, oracleIntentCase(5, saved, abandoned, true, 451),
                    fill, restartRuns, maximum);
        }
    }
    auto report = parseJSON("{}");
    report["runs"] = runs + restartRuns;
    report["restartRuns"] = restartRuns;
    report["maximum_vm_instructions"] = maximum;
    report["instructionCeiling"] = 500_000;
    report["recordBytes"] = 6144;
    report["fullPostimagesChecked"] = true;
    report["syntheticCoreAndJournal"] = true;
    report["publicAdmissionImplemented"] = false;
    report["actualCpiExecuted"] = false;
    report["liveSlonanaExecution"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}

private ubyte[] checked(ref ElfImage image, OracleIntentCase test, ubyte fill,
        ref size_t runs, ref ulong maximum)
{
    size_t hashes;
    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        enforce(name == "sol_sha256" && args[1] == 3, "intent probe cannot invoke or derive authority");
        ++hashes;
        auto output = memory(args[2], 32, true);
        if (hashes == test.failAt)
        {
            output[] = 255;
            return 7;
        }
        SHA256 digest;
        digest.start();
        const slices = memory(args[0], 48, false);
        foreach (i; 0 .. 3)
        {
            const length = readLE(slices, i * 16 + 8, 8);
            enforce(length <= 6144, "bounded intent hash slice");
            if (length)
                digest.put(memory(readLE(slices, i * 16, 8), length, false));
        }
        output[] = digest.finish()[];
        return 0;
    }

    const result = execute(image, test.input, true, fill, 500_000, &syscall);
    const correct = test.status == ulong.max ? result.status != 0 : result.status == test
        .status;
    enforce(correct, test.name ~ ": status " ~ to!string(result.status) ~ " expected " ~ to!string(
            test.status));
    enforce(result.input == test.expected, test.name ~ ": complete input postimage");
    enforce(result.output == test.output, test.name ~ ": exact summary");
    enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": publication count");
    if (test.failAt)
        enforce(hashes == test.failAt, "every commitment failure reached");
    maximum = max(maximum, result.instructions);
    ++runs;
    return result.input[96 .. 6240].dup;
}
