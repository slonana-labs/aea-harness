/// Public treasury-funded question preparation through the compiled harness.
module host.oracle_prepare_checks;

import host.creation_checks : harnessImports;
import host.executable_fixtures : key;
import host.oracle_prepare_fixtures;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum Fault
{
    none,
    clock,
    rent,
    threshold,
    find,
    derive,
    invoke,
    hash,
    balance,
    owner,
    length,
    dirty,
    account,
    instruction,
    rentEpoch,
}

private class Machine
{
    OraclePrepareFixture f;
    Fault fault;
    size_t position, role;
    size_t hashes, finds, derives, invokes;
    ubyte[] working;

    this(OraclePrepareFixture fixture, Fault mode, size_t at, size_t target)
    {
        f = fixture;
        working = f.bytes.dup;
        fault = mode;
        position = at;
        role = target;
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "three SHA slices");
        if (++hashes == position && fault == Fault.hash)
        {
            memory(args[2], 32, true)[] = 255;
            return 7;
        }
        const descriptors = memory(args[0], 48, false);
        SHA256 digest;
        digest.start();
        foreach (i; 0 .. 3)
        {
            const length = readLE(descriptors, i * 16 + 8, 8);
            enforce(length <= 24_576, "bounded protected account hash");
            if (length)
                digest.put(memory(readLE(descriptors, i * 16, 8), length, false));
        }
        memory(args[2], 32, true)[] = digest.finish()[];
        return 0;
    }

    private size_t seedRole(ulong pointer, ulong count, MemoryAccess memory, bool bump)
    {
        foreach (target; [2, 3, 4])
        {
            const expected = oracleSeeds(target, bump);
            if (count != expected.length)
                continue;
            const descriptors = memory(pointer, cast(size_t) count * 16, false);
            bool equal = true;
            foreach (i, seed; expected)
            {
                const length = readLE(descriptors, i * 16 + 8, 8);
                if (length != seed.length)
                {
                    equal = false;
                    break;
                }
                if (memory(readLE(descriptors, i * 16, 8), seed.length, false) != seed)
                {
                    equal = false;
                    break;
                }
            }
            if (equal)
                return target;
        }
        throw new Exception("unexpected canonical PDA seeds");
    }

    private ulong pda(string name, const(ulong)[] args, MemoryAccess memory)
    {
        const find = name == "sol_try_find_program_address";
        const target = seedRole(args[0], args[1], memory, !find);
        enforce(memory(args[2], 32, false) == key(42), "harness PDA program");
        const at = find ? ++finds : ++derives;
        if (at == position && fault == (find ? Fault.find : Fault.derive))
            return 7;
        memory(args[3], 32, true)[] = oraclePda(target);
        if (find)
            memory(args[4], 1, true)[0] = cast(ubyte)(target == 2 ? 255 : 254);
        return 0;
    }

    private void infos(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[2] == 8, "all eight canonical AccountInfos");
        const rows = memory(args[1], 8 * 56, false);
        foreach (i; 0 .. 8)
        {
            const at = f.offsets[i], row = i * 56;
            enforce(readLE(rows, row, 8) == inputBase + at - 80, "key pointer");
            enforce(readLE(rows, row + 8, 8) == inputBase + at - 16, "lamports pointer");
            enforce(readLE(rows, row + 16, 8) == readLE(working, at - 8, 8), "refreshed data length");
            enforce(readLE(rows, row + 24, 8) == inputBase + at, "data pointer");
            enforce(readLE(rows, row + 32, 8) == inputBase + at - 48, "owner pointer");
            enforce(rows[row + 48 .. row + 51] == working[at - 87 .. at - 84], "outer privileges preserved");
            enforce(rows[row + 51 .. row + 56] == new ubyte[5], "info padding");
        }
    }

    private void systemStep(ubyte[] bytes, ubyte operation)
    {
        const q = f.offsets[2], t = f.offsets[3];
        switch (operation)
        {
        case 2:
            writeLE(bytes, q - 16, readLE(bytes, q - 16, 8) + f.debit, 8);
            writeLE(bytes, t - 16, readLE(bytes, t - 16, 8) - f.debit, 8);
            break;
        case 8:
            writeLE(bytes, q - 8, 6144, 8);
            bytes[q .. q + 6144] = 0;
            break;
        case 1:
            bytes[q - 48 .. q - 16] = key(42);
            break;
        default:
            throw new Exception("unexpected System operation");
        }
    }

    private void corrupt(ubyte[] bytes)
    {
        const at = f.offsets[role];
        switch (fault)
        {
        case Fault.balance:
            bytes[at - 16] ^= 1;
            break;
        case Fault.owner:
            bytes[at - 48] ^= 1;
            break;
        case Fault.length:
            bytes[at - 8] ^= 1;
            break;
        case Fault.dirty:
        case Fault.account:
            bytes[at] ^= 1;
            break;
        case Fault.instruction:
            bytes[f.instruction + 84] ^= 1;
            break;
        case Fault.rentEpoch:
            // Question and treasury were empty on entry; rent remains at that
            // original allocation offset across all CPIs in this invocation.
            bytes[at + 10_240] ^= 1;
            break;
        default:
            break;
        }
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        const ubyte[] operations = f.debit ? [2, 8, 1] : [8, 1];
        enforce(invokes < operations.length, "bounded System CPI sequence");
        const operation = operations[invokes++];
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == key(0), "System only");
        infos(args, memory);
        const count = operation == 2 ? 2 : 1;
        enforce(readLE(ix, 16, 8) == count, "exact System metas");
        const metas = memory(readLE(ix, 8, 8), count * 16, false);
        foreach (i; 0 .. count)
        {
            const target = operation == 2 && i == 0 ? 3 : 2;
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == oraclePda(target), "requested System key");
            enforce(metas[i * 16 + 8] == 1, "requested writable");
            enforce(metas[i * 16 + 9] == (operation == 2 && i == 1 ? 0 : 1), "only required PDA signer");
            enforce(metas[i * 16 + 10 .. i * 16 + 16] == new ubyte[6], "meta padding");
        }
        const length = operation == 1 ? 36 : 12;
        enforce(readLE(ix, 32, 8) == length, "exact System wire size");
        const wire = memory(readLE(ix, 24, 8), length, false);
        enforce(readLE(wire, 0, 4) == operation, "System opcode");
        if (operation == 1)
            enforce(wire[4 .. 36] == key(42), "assigned owner");
        else
            enforce(readLE(wire, 4, 8) == (operation == 2 ? f.debit : 6144), "exact amount or allocation");
        enforce(args[4] == 1, "one PDA signs each CPI");
        const signer = memory(args[3], 16, false);
        const target = seedRole(readLE(signer, 0, 8), readLE(signer, 8, 8), memory, true);
        enforce(target == (operation == 2 ? 3 : 2), "scoped signer authority");
        if (fault == Fault.invoke && invokes == position)
            return 77;
        auto actual = memory(inputBase, f.bytes.length, true);
        systemStep(actual, operation);
        systemStep(working, operation);
        if (invokes == position)
        {
            corrupt(actual);
            corrupt(working);
        }
        return 0;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_sha256":
            return hash(args, memory);
        case "sol_try_find_program_address":
        case "sol_create_program_address":
            return pda(name, args, memory);
        case "sol_invoke_signed_c":
            return invoke(args, memory);
        case "sol_get_clock_sysvar":
            auto output = memory(args[0], 40, true);
            output[] = 0;
            writeLE(output, 0, 105, 8);
            return fault == Fault.clock ? 7 : 0;
        case "sol_get_rent_sysvar":
            auto output = memory(args[0], 17, true);
            output[] = 0;
            writeLE(output, 0, 35, 8);
            writeLE(output, 8, fault == Fault.threshold ? 0 : 0x4000000000000000UL, 8);
            return fault == Fault.rent ? 7 : 0;
        default:
            throw new Exception("unexpected preparation syscall " ~ name);
        }
    }
}

/// Feed actual preparation writes into subsequent public recovery invocations.
VmResult executeOraclePreparation(ref ElfImage image, OraclePrepareFixture fixture, ubyte fill)
{
    auto machine = new Machine(fixture, Fault.none, 0, 2);
    auto result = execute(image, fixture.bytes, true, fill, 500_000, &machine.syscall);
    enforce(result.status == 0 && result.input == fixture.expected, "preparation restart source");
    enforce(result.calls == 0 && result.output.length == 0, "preparation restart has no payload");
    return result;
}

JSONValue oraclePrepareChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs, restartRuns, maximumHashes;
    ulong maximum;
    VmResult check(OraclePrepareFixture fixture, ubyte fill, bool success,
            Fault fault = Fault.none, size_t at = 0, size_t role = 2)
    {
        auto machine = new Machine(fixture, fault, at, role);
        auto result = execute(image, fixture.bytes, true, fill, 500_000, &machine.syscall);
        enforce((result.status == 0) == success,
                "oracle preparation status " ~ to!string(result.status) ~ " fault " ~ to!string(fault));
        enforce(result.calls == 0 && result.output.length == 0, "preparation has no return payload");
        const expected = success ? fixture.expected : machine.working;
        foreach (i, value; expected)
            enforce(result.input[i] == value, "preparation postimage byte " ~ to!string(
                    i)
                    ~ ": actual " ~ to!string(result.input[i]) ~ ", expected " ~ to!string(value));
        if (fault == Fault.hash)
            enforce(machine.hashes == at, "every failed hash reached");
        if (success)
        {
            enforce(machine.finds == 3 && machine.invokes == (fixture.debit ? 3 : 2), "bounded funding path");
            maximumHashes = max(maximumHashes, machine.hashes);
        }
        if (!success && fault == Fault.none)
            enforce(machine.invokes == 0, "invalid admission cannot spend");
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
        {
            foreach (fixture; oraclePreparationRejections(agent))
                cast(void) check(fixture, fill, false);
            foreach (large; [false, true])
                foreach (controller; [false, true])
                    foreach (ulong funded; [0UL, 1UL, questionRent, questionRent + 1234])
                    {
                        auto f = oraclePrepareFixture(large, funded, controller, agent);
                        const result = check(f, fill, true);
                        auto restarted = reloadOraclePrepare(f, result.input);
                        cast(void) check(restarted, fill, false);
                        ++restartRuns;
                    }
            foreach (fault; [Fault.clock, Fault.rent, Fault.threshold])
                cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, fault);
            foreach (fault; [Fault.find, Fault.derive, Fault.invoke])
                foreach (at; 1 .. 4)
                    cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, fault, at);
            foreach (at; 1 .. maximumHashes + 1)
                cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, Fault.hash, at);
            foreach (role; 0 .. 8)
                foreach (fault; [Fault.balance, Fault.owner, Fault.length])
                    cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, fault, 3, role);
            foreach (role; [0, 1, 5, 6])
                cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, Fault
                        .account, 3, role);
            foreach (role; [2, 3])
                cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, Fault
                        .rentEpoch, 3, role);
            cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, Fault.dirty, 2);
            cast(void) check(oraclePrepareFixture(false, 0, true, agent), fill, false, Fault
                    .instruction, 3);
            foreach (role; 0 .. 8)
            {
                auto f = oraclePrepareFixture(false, 0, true, agent);
                f.bytes[f.offsets[role] - 86] ^= 1;
                cast(void) check(f, fill, false);
                f = oraclePrepareFixture(false, 0, true, agent);
                f.bytes[f.offsets[role] - 87] ^= 1;
                cast(void) check(f, fill, false);
            }
            foreach (size_t offset; [4, 12, 20, 28, 36, 44, 117, 125])
            {
                auto f = oraclePrepareFixture(false, 0, true, agent);
                const prefix = agent ? 7 : 0;
                const at = f.instruction + prefix + offset;
                writeLE(f.bytes, at, offset == 125 ? 0 : ulong.max, offset == 125 ? 2 : 8);
                // An unlimited storage cap is valid; exceed the debit cap instead.
                if (offset == 44)
                    writeLE(f.bytes, at, questionRent - 1, 8);
                cast(void) check(f, fill, false);
            }
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["restartRuns"] = restartRuns;
    report["maximum_vm_instructions"] = maximum;
    report["maximumHashCalls"] = maximumHashes;
    report["instructionCeiling"] = 500_000;
    report["publicEntrypoint"] = true;
    report["walletAndAgentSelectors"] = true;
    report["walletAndControllerSigners"] = true;
    report["fullPostimagesChecked"] = true;
    report["systemCpiAbiHooks"] = true;
    report["liveSlonanaExecution"] = false;
    report["bankRollbackVerified"] = false;
    report["nativeOracleRequestSubmitted"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
