/// Compiled readonly call verification with independent syscall and postimage oracles.
module host.tool_checks;

import host.elf;
import host.tool_fixtures;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] toolImports = [
    "sol_sha256", "sol_invoke_signed_c", "sol_get_return_data", "sol_set_return_data"
];

private enum Fault
{
    none,
    hash,
    clear,
    callee,
    producer,
    empty,
    longReply,
    stale,
    code,
    data,
    balance,
    owner,
    targetBalance,
    booleanReply
}

private class Machine
{
    ToolFixture fixture;
    Fault fault;
    size_t failHash, hashes, clears, invokes, reads, publications;
    ubyte[] returned, published;
    size_t[] offsets;
    bool fresh;

    this(ToolFixture value, Fault mode = Fault.none, size_t failure = 0)
    {
        fixture = value;
        fault = mode;
        failHash = failure;
        offsets = toolOffsets(fixture);
        returned = fixture.reply.dup; // Stale bytes with the same producer must be cleared.
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "SHA slices");
        ++hashes;
        if (fault == Fault.hash && hashes == failHash)
        {
            memory(args[2], 32, true)[] = 255;
            return 7;
        }
        const slices = memory(args[0], 48, false);
        SHA256 digest;
        digest.start();
        foreach (i; 0 .. 3)
        {
            const length = readLE(slices, i * 16 + 8, 8);
            if (length)
                digest.put(memory(readLE(slices, i * 16, 8), length, false));
        }
        const value = digest.finish();
        memory(args[2], 32, true)[] = value[];
        return 0;
    }

    private void accountInfo(const(ubyte)[] record, size_t index, MemoryAccess memory)
    {
        const at = offsets[index];
        enforce(readLE(record, 0, 8) == inputBase + at - 80, "exact key pointer");
        enforce(readLE(record, 8, 8) == inputBase + at - 16, "exact balance pointer");
        enforce(readLE(record, 16, 8) == fixture.accounts.data[index].length, "exact data length");
        enforce(readLE(record, 24, 8) == inputBase + at, "exact data pointer");
        enforce(readLE(record, 32, 8) == inputBase + at - 48, "exact owner pointer");
        enforce(readLE(record, 40, 8) == 0, "rent epoch");
        enforce(record[48 .. 56] == [0, 0, cast(ubyte)(index == 0), 0, 0, 0, 0, 0], "readonly info flags");
        enforce(memory(readLE(record, 0, 8), 32, false) == fixture.accounts.keys[index], "bound role key");
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(fresh && returned.length == 0 && clears == 1, "clear stale return before CPI");
        enforce(args[3] == 0 && args[4] == 0, "no PDA signer seeds");
        const count = fixture.snapshot[11];
        enforce(args[2] == count + 1, "only callee roles plus executable AccountInfo");
        const infos = memory(args[1], args[2] * 56, false);
        foreach (i; 0 .. count)
            accountInfo(infos[i * 56 .. i * 56 + 56], fixture.inputIndex + i, memory);
        accountInfo(infos[count * 56 .. count * 56 + 56], 0, memory);
        const instruction = memory(args[0], 40, false);
        enforce(memory(readLE(instruction, 0, 8), 32, false) == fixture.accounts.keys[0], "target");
        enforce(readLE(instruction, 16, 8) == count, "exact meta count");
        enforce(readLE(instruction, 32, 8) == fixture.arguments.length, "exact wire size");
        enforce(memory(readLE(instruction, 24, 8), fixture.arguments.length, false) == fixture
                .arguments,
                "exact compiled arguments and selector");
        const metas = count ? memory(readLE(instruction, 8, 8), count * 16, false) : null;
        if (count == 0)
            enforce(readLE(instruction, 8, 8) == 0, "null empty meta list");
        foreach (i; 0 .. count)
        {
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == fixture.accounts
                    .keys[fixture.inputIndex + i],
                    "ordered account meta");
            enforce(metas[i * 16 + 8 .. i * 16 + 16] == new ubyte[8], "readonly nonsigner metas");
        }
        ++invokes;
        if (fault == Fault.callee)
            return 77;
        returned = fault == Fault.stale || fault == Fault.empty ? null : fixture.reply;
        if (fault == Fault.booleanReply)
        {
            returned = returned.dup;
            returned[0] = 2;
        }
        mutate(memory);
        return 0;
    }

    private void mutate(MemoryAccess memory)
    {
        size_t at;
        switch (fault)
        {
        case Fault.code:
            at = offsets[fixture.inputIndex == 2 ? 1 : 0] + 100;
            break;
        case Fault.data:
            at = offsets[fixture.inputIndex];
            break;
        case Fault.balance:
            at = offsets[fixture.inputIndex] - 16;
            break;
        case Fault.owner:
            at = offsets[fixture.inputIndex] - 48;
            break;
        case Fault.targetBalance:
            at = offsets[0] - 16;
            break;
        default:
            return;
        }
        memory(inputBase + at, 1, true)[0] ^= 1;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_sha256":
            return hash(args, memory);
        case "sol_set_return_data":
            if (args[0] == 0)
            {
                enforce(args[1] == 0, "clear shape");
                ++clears;
                if (fault == Fault.clear)
                    return 7;
                returned = null;
                fresh = true;
            }
            else
            {
                ++publications;
                published = memory(args[0], args[1], false).dup;
            }
            return 0;
        case "sol_invoke_signed_c":
            return invoke(args, memory);
        case "sol_get_return_data":
            enforce(invokes == 1 && args[1] == 1024, "bounded result capture");
            ++reads;
            if (returned.length)
            {
                memory(args[0], returned.length, true)[] = returned;
                memory(args[2], 32, true)[] = fixture.accounts.keys[0];
                if (fault == Fault.producer)
                    memory(args[2], 1, true)[0] ^= 1;
            }
            return fault == Fault.longReply ? 1025 : returned.length;
        default:
            throw new Exception("unexpected syscall " ~ name);
        }
    }
}

JSONValue toolChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/tool_entry.so"), toolImports.dup);
    size_t runs;
    ulong maximum;
    void check(ToolCase test, ubyte fill, Fault fault = Fault.none, size_t hash = 0)
    {
        const input = toolEnvelope(test.fixture);
        auto machine = new Machine(test.fixture, fault, hash);
        VmResult result;
        try
            result = execute(image, input, true, fill, 200_000, &machine.syscall, true);
        catch (Exception e)
            throw new Exception(test.name ~ ": " ~ e.msg);
        enforce(result.status == test.status, test.name ~ ": status " ~ to!string(
                result.status)
                ~ " expected " ~ to!string(test.status));
        auto expected = input.dup;
        ubyte[] expectedMemory(ulong address, ulong length, bool writable)
        {
            enforce(writable, "fault postimage writes only");
            const at = cast(size_t)(address - inputBase);
            return expected[at .. at + cast(size_t) length];
        }

        if (machine.invokes && fault != Fault.callee)
            machine.mutate(&expectedMemory);
        enforce(result.input == expected, test.name ~ ": full input postimage");
        enforce(machine.publications == (test.status == 0 ? 1 : 0), test.name ~ ": publication count");
        if (test.status == 0)
            enforce(machine.published == test.fixture.reply, test.name ~ ": exact returned values");
        maximum = max(maximum, result.instructions);
        ++runs;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        foreach (test; toolCases())
            check(test, fill);
        const booleanSchema = fixedSample([1]);
        auto booleanFixture = toolFixtureWith(booleanSchema, [cast(ubyte) 1]);
        auto booleanCase = ToolCase("noncanonical returned boolean", booleanFixture, 868);
        check(booleanCase, fill, Fault.booleanReply);
        foreach (fault; [
            Fault.clear, Fault.callee, Fault.producer, Fault.empty, Fault.longReply, Fault.stale
        ])
        {
            const status = fault == Fault.clear ? 867 : fault == Fault.callee ? 408 : fault == Fault
                .producer ? 869 : 868;
            check(ToolCase("return transport failure", toolFixture(), status), fill, fault);
        }
        foreach (fault; [Fault.code, Fault.data, Fault.balance, Fault.owner, Fault.targetBalance])
            check(ToolCase("readonly postcondition", toolFixture(1), fault == Fault.code ? 861 : 870), fill, fault);
        foreach (hash; 1 .. 7)
        {
            const status = hash <= 2 ? 861 : hash == 3 || hash == 6 ? 805 : 870;
            check(ToolCase("SHA failure", toolFixture(1), status), fill, Fault.hash, hash);
        }
    }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["instructionCeiling"] = 200_000;
    report["stackFill"] = JSONValue([0, 165]);
    report["fullPostimagesChecked"] = true;
    report["minimumAccountInfosChecked"] = true;
    report["targetSignerSeeds"] = 0;
    report["publicActionAdmissionImplemented"] = false;
    report["liveSlonanaExecution"] = false;
    return report;
}
