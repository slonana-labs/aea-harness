/// Exact native Request syscall ABI and full postimage checks in the D SBF VM.
module host.oracle_request_checks;

import host.elf;
import host.vm;
import host.oracle_request_fixtures;
import host.oracle_fixtures : oracleOwner;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] oracleRequestImports = [
    "sol_sha256", "sol_invoke_signed_c",
    "sol_create_program_address", "sol_set_return_data"
];

private class Machine
{
    OracleRequestCase test;
    size_t hashes, invokes, derives;
    this(OracleRequestCase value)
    {
        test = value;
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "three SHA slices");
        ++hashes;
        auto output = memory(args[2], 32, true);
        if (hashes == test.hashFailure)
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
            enforce(length <= 1_048_576, "bounded SHA slice");
            if (length)
                hash.put(memory(readLE(slices, i * 16, 8), cast(size_t) length, false));
        }
        output[] = hash.finish()[];
        return 0;
    }

    private void seeds(ulong pointer, ulong count, MemoryAccess memory)
    {
        enforce(count == 2, "two purse seeds");
        const descriptors = memory(pointer, 32, false);
        enforce(readLE(descriptors, 8, 8) == 3 && readLE(descriptors, 24, 8) == 1, "seed lengths");
        enforce(memory(readLE(descriptors, 0, 8), 3, false) == cast(const(ubyte)[]) "orc", "seed domain");
        enforce(memory(readLE(descriptors, 16, 8), 1, false) == [254], "seed bump");
    }

    private ulong derive(const(ulong)[] args, MemoryAccess memory)
    {
        ++derives;
        seeds(args[0], args[1], memory);
        enforce(memory(args[2], 32, false) == test.input[$ - 32 .. $], "caller program derivation");
        memory(args[3], 32, true)[] = cast(ubyte)(test.fault == "derive" ? 9 : 8);
        return 0;
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        ++invokes;
        enforce(args[2] == test.offsets.length && args[4] == 1, "infos and signer count");
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == oracleOwner(), "pinned native oracle");
        const exactWire = readLE(ix, 16, 8) == 3 && readLE(ix, 32, 8) == test.request.length;
        enforce(exactWire, "three roles and exact wire length");
        enforce(memory(readLE(ix, 24, 8), test.request.length, false) == test.request, "byte exact request");
        const metas = memory(readLE(ix, 8, 8), 48, false);
        foreach (i; 0 .. 3)
        {
            const at = test.offsets[i];
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == test.input[at - 80 .. at - 48], "meta key");
            enforce(metas[i * 16 + 8] == 1 && metas[i * 16 + 9] == (i == 0 ? 1 : 0), "least requested privileges");
        }
        const signer = memory(args[3], 16, false);
        seeds(readLE(signer, 0, 8), readLE(signer, 8, 8), memory);
        const infos = memory(args[1], args[2] * 56, false);
        foreach (i, at; test.offsets)
        {
            enforce(readLE(infos, i * 56, 8) == inputBase + at - 80, "info key pointer");
            enforce(readLE(infos, i * 56 + 8, 8) == inputBase + at - 16, "info balance pointer");
            enforce(readLE(infos, i * 56 + 16, 8) == readLE(test.input, at - 8, 8), "info original length");
            enforce(readLE(infos, i * 56 + 24, 8) == inputBase + at, "info data pointer");
            enforce(readLE(infos, i * 56 + 32, 8) == inputBase + at - 48, "info owner pointer");
            enforce(infos[i * 56 + 48 .. i * 56 + 51] == test.input[at - 87 .. at - 84], "info flags");
        }
        if (test.fault == "callee")
            return 77;
        auto bytes = memory(inputBase, test.input.length, true);
        bytes[] = test.expected;
        corruptOracleRequest(bytes, test);
        return 0;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_sha256":
            return hash(args, memory);
        case "sol_create_program_address":
            return derive(args, memory);
        case "sol_invoke_signed_c":
            return invoke(args, memory);
        default:
            throw new Exception("unexpected request syscall " ~ name);
        }
    }
}

JSONValue oracleRequestChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/oracle_request_entry.so"), oracleRequestImports
            .dup);
    ulong maximum;
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (test; oracleRequestCases())
        {
            auto machine = new Machine(test);
            const result = execute(image, test.input, true, fill, 500_000, &machine.syscall);
            enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result.status));
            const exactCalls = machine.invokes == test.invokes && machine.derives == test.derives;
            enforce(exactCalls, test.name ~ ": invocation count");
            if (test.hashFailure)
                enforce(machine.hashes == test.hashFailure, test.name ~ ": every hash failure reached");
            auto expected = test.expected.dup;
            if (test.invokes && test.fault != "callee")
                corruptOracleRequest(expected, test);
            enforce(result.input == expected, test.name ~ ": complete postimage");
            enforce(result.output == test.output, test.name ~ ": exact receipt");
            enforce(result.calls == (test.status == 0 ? 1 : 0), test.name ~ ": receipt publication");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["instructionCeiling"] = 500_000;
    report["stackFill"] = JSONValue([0, 165]);
    report["fullPostimagesChecked"] = true;
    report["exactNativeOracleRolesChecked"] = true;
    report["maximumRegistryEntriesBeforeRequest"] = 1023;
    report["publicAdmissionImplemented"] = false;
    report["actualBankRollbackProven"] = false;
    report["liveSlonanaExecution"] = false;
    return report;
}
