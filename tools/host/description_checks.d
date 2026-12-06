/// Compiled accountless AEA adapter against strict C ABI return-data test doubles.
module host.description_checks;

import host.description_fixtures;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] descriptionImports = [
    "sol_invoke_signed_c", "sol_set_return_data", "sol_get_return_data"
];

private void checkAccountInfo(const(ubyte)[] infos, ref const DescriptionFixture fixture)
{
    const at = fixture.target;
    enforce(readLE(infos, 0, 8) == inputBase + at - 80, "only target key is supplied");
    enforce(readLE(infos, 8, 8) == inputBase + at - 16, "target balance pointer");
    enforce(readLE(infos, 16, 8) == 17, "target data length");
    enforce(readLE(infos, 24, 8) == inputBase + at, "target data pointer");
    enforce(readLE(infos, 32, 8) == inputBase + at - 48, "target owner pointer");
    enforce(readLE(infos, 40, 8) == 17, "target rent epoch");
    enforce(infos[48 .. 56] == [0, 0, 1, 0, 0, 0, 0, 0], "target flags and C padding");
}

private void checkCall(const(ulong)[] args, MemoryAccess memory, ref const DescriptionFixture fixture)
{
    enforce(args[2] == 1 && args[4] == 0, "one executable info and zero signers");
    enforce(args[3] == 0, "no signer seed pointer");
    const ix = memory(args[0], 40, false);
    enforce(readLE(ix, 8, 8) == 0 && readLE(ix, 16, 8) == 0, "zero account metas");
    foreach (value; memory(readLE(ix, 0, 8), 32, false))
        enforce(value == 2, "fixed candidate program");
    const method = fixture.bytes[fixture.instruction];
    const size_t length = method == 0 ? 8 : 9;
    enforce(readLE(ix, 32, 8) == length, "list/detail length");
    auto expected = method == 0 ? little(0xf36aea2738a2b315UL) : little(0xf3ffb0ee861dbad8UL);
    if (method == 1)
        expected ~= fixture.bytes[fixture.instruction + 1];
    enforce(memory(readLE(ix, 24, 8), length, false) == expected, "exact AEA selector/opcode");
    checkAccountInfo(memory(args[1], 56, false), fixture);
}

private ulong runCase(ref ElfImage image, ref const DescriptionCase test, ubyte fill)
{
    size_t clears, calls, reads, publications;
    const(ubyte)[] returned = cast(const(ubyte)[]) "stale";
    ulong returnLength = returned.length;
    ubyte[32] producer;
    producer[] = 2;
    ubyte[] published;
    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_set_return_data":
            if (args[1] == 0)
            {
                enforce(args[0] == 0 && calls == 0, "clear precedes CPI");
                ++clears;
                if (test.fault == Fault.clear)
                    return 7;
                returned = null;
                returnLength = 0;
                producer[] = 0;
                return 0;
            }
            enforce(args[1] <= 1024 && reads == 1, "bounded publication after read");
            ++publications;
            published = memory(args[0], cast(size_t) args[1], false).dup;
            return 0;
        case "sol_invoke_signed_c":
            enforce(clears == 1 && returnLength == 0, "clear stale same-producer data");
            checkCall(args, memory, test.input);
            ++calls;
            if (test.fault == Fault.callee)
                return 77;
            if (test.fault != Fault.noAnswer)
            {
                returned = test.reply;
                returnLength = test.returnLength;
                producer = test.producer;
            }
            mutateAfterCall(memory(inputBase, test.input.bytes.length, true), test.input.target, test
                    .fault);
            return 0;
        case "sol_get_return_data":
            ++reads;
            enforce(calls == 1 && args[1] == 1024, "get-return capacity");
            if (returnLength == 0)
                return 0;
            memory(args[2], 32, true)[] = producer[];
            const size_t length = returned.length < 1024 ? returned.length : 1024;
            memory(args[0], length, true)[] = returned[0 .. length];
            return returnLength;
        default:
            throw new Exception("unexpected description syscall: " ~ name);
        }
    }

    const result = execute(image, test.input.bytes, true, fill, 200_000, &syscall, true);
    enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
    enforce(result.input == test.expected, test.name ~ ": full input postimage");
    enforce(clears == test.clears, test.name ~ ": clear count");
    enforce(calls == test.calls, test.name ~ ": CPI count");
    enforce(reads == test.reads, test.name ~ ": return read count");
    enforce(publications == (test.status == 0 ? 1 : 0), test.name ~ ": publication count");
    enforce(published == (test.status == 0 ? test.reply : null), test.name ~ ": exact return data");
    return result.instructions;
}

JSONValue descriptionChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/description_entry.so"), descriptionImports
            .dup);
    const cases = descriptionCases();
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; cases)
        {
            maximum = max(maximum, runCase(image, test, fill));
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["fullPostimagesChecked"] = true;
    report["accountMetas"] = 0;
    report["signerSeeds"] = 0;
    report["maximumReplyBytes"] = 1024;
    report["sameProducerStaleReplyRejected"] = true;
    report["returnDataAbiHooks"] = true;
    report["liveSlonanaExecution"] = false;
    report["durableProbeLifecycleImplemented"] = false;
    report["capabilityAdmissionImplemented"] = false;
    return report;
}
