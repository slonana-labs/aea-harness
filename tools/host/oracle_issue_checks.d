/// Public prepare-to-Request lifecycles, exact syscall ABI and failure effects.
module host.oracle_issue_checks;

import host.creation_checks : harnessImports;
import host.executable_fixtures : key;
import host.oracle_prepare_checks : executeOraclePreparation;
import host.oracle_prepare_fixtures;
import host.oracle_issue_fixtures;
import host.oracle_fixtures : oracleOwner;
import host.oracle_intent_fixtures : questionWireHash, questionIdentity;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

private enum Fault
{
    none,
    clock,
    rent,
    threshold,
    rentRate,
    find,
    derive,
    invoke,
    hash,
    balance,
    owner,
    length,
    account,
    instruction,
    rentEpoch,
    createdSlot,
    responsePadding,
    registryPrefix,
}

private class Machine
{
    OracleIssueFixture f;
    Fault fault;
    size_t position, role;
    size_t hashes, finds, derives, invokes;
    ubyte[] working;

    this(OracleIssueFixture fixture, Fault mode, size_t at, size_t target)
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
            enforce(length <= 32_772, "bounded protected account hash");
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
                if (memory(readLE(descriptors, i * 16, 8), length, false) != seed)
                {
                    equal = false;
                    break;
                }
            }
            if (equal)
                return target;
        }
        throw new Exception("unexpected issue PDA seeds");
    }

    private ulong pda(string name, const(ulong)[] args, MemoryAccess memory)
    {
        const finding = name == "sol_try_find_program_address";
        const target = seedRole(args[0], args[1], memory, !finding);
        enforce(memory(args[2], 32, false) == key(42), "PDA program identity");
        if (finding)
        {
            if (++finds == position && fault == Fault.find)
                return 7;
            memory(args[4], 1, true)[0] = cast(ubyte)(target == 2 ? 255 : 254);
        }
        else if (++derives == position && fault == Fault.derive)
            return 7;
        memory(args[3], 32, true)[] = oraclePda(target);
        return 0;
    }

    private void infos(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[2] == 8, "all eight captured AccountInfos");
        const values = memory(args[1], 8 * 56, false);
        foreach (i, at; f.offsets)
        {
            enforce(readLE(values, i * 56, 8) == inputBase + at - 80, "info key pointer");
            enforce(readLE(values, i * 56 + 8, 8) == inputBase + at - 16, "info balance pointer");
            enforce(readLE(values, i * 56 + 16, 8) == readLE(working, at - 8, 8), "info length");
            enforce(readLE(values, i * 56 + 24, 8) == inputBase + at, "info data pointer");
            enforce(readLE(values, i * 56 + 32, 8) == inputBase + at - 48, "info owner pointer");
            enforce(values[i * 56 + 48 .. i * 56 + 51] == f.bytes[at - 87 .. at - 84], "info flags");
        }
    }

    private void effect(ubyte[] bytes, bool native)
    {
        if (!native)
        {
            foreach (i; [3, 4])
            {
                const at = f.offsets[i];
                bytes[at - 16 .. at - 8] = f.funded[at - 16 .. at - 8];
            }
            return;
        }
        const purse = f.offsets[4];
        bytes[purse - 16 .. purse - 8] = f.requested[purse - 16 .. purse - 8];
        foreach (i; [6, 7])
        {
            const at = f.offsets[i];
            const length = cast(size_t) readLE(f.requested, at - 8, 8);
            bytes[at - 48 .. at + length] = f.requested[at - 48 .. at + length];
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
        case Fault.account:
            bytes[at] ^= 1;
            break;
        case Fault.instruction:
            bytes[f.instruction + 1] ^= 1;
            break;
        case Fault.rentEpoch:
            const old = cast(size_t) readLE(f.bytes, at - 8, 8);
            const rent = at + old + 10_240 + (8 - old % 8) % 8;
            bytes[rent] ^= 1;
            break;
        case Fault.createdSlot:
            bytes[f.offsets[7] + 102] ^= 1;
            break;
        case Fault.responsePadding:
            const end = f.offsets[7] + cast(size_t) readLE(bytes, f.offsets[7] - 8, 8);
            bytes[end - 1] ^= 1;
            break;
        case Fault.registryPrefix:
            bytes[f.offsets[6] + 4] ^= 1;
            break;
        default:
            break;
        }
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        ++invokes;
        const native = f.funding == 0 || invokes == 2;
        enforce(invokes <= (f.funding ? 2 : 1), "bounded CPI sequence");
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == (native ? oracleOwner() : key(0)), "pinned CPI target");
        infos(args, memory);
        const size_t[] indices = native ? [4, 6, 7] : [3, 4];
        enforce(readLE(ix, 16, 8) == indices.length, "exact metas count");
        const metas = memory(readLE(ix, 8, 8), indices.length * 16, false);
        foreach (i, index; indices)
        {
            const at = f.offsets[index];
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == f.bytes[at - 80 .. at - 48], "meta key");
            enforce(metas[i * 16 + 8] == 1 && metas[i * 16 + 9] == (i == 0 ? 1 : 0), "exact writable and signer");
            enforce(metas[i * 16 + 10 .. i * 16 + 16] == new ubyte[6], "zero meta padding");
        }
        const wire = native ? f.request : little(2, 4) ~ little(f.funding);
        enforce(readLE(ix, 32, 8) == wire.length, "exact instruction length");
        enforce(memory(readLE(ix, 24, 8), wire.length, false) == wire, "exact committed wire or funding amount");
        enforce(args[4] == 1, "one scoped PDA signer");
        const signer = memory(args[3], 16, false);
        const target = seedRole(readLE(signer, 0, 8), readLE(signer, 8, 8), memory, true);
        enforce(target == (native ? 4 : 3), "correct signing purse or treasury");
        if (fault == Fault.invoke && invokes == position)
            return 77;
        auto bytes = memory(inputBase, f.bytes.length, true);
        effect(bytes, native);
        effect(working, native);
        if (invokes == position)
        {
            corrupt(bytes);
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
            writeLE(output, 0, f.slot, 8);
            return fault == Fault.clock ? 7 : 0;
        case "sol_get_rent_sysvar":
            auto output = memory(args[0], 17, true);
            output[] = 0;
            writeLE(output, 0, fault == Fault.rentRate ? 0 : 35, 8);
            writeLE(output, 8, fault == Fault.threshold ? 0 : 0x4000000000000000UL, 8);
            return fault == Fault.rent ? 7 : 0;
        default:
            throw new Exception("unexpected issue syscall " ~ name);
        }
    }
}

/// Feed actual Pending writes into later public oracle lifecycle instructions.
VmResult executeOracleIssue(ref ElfImage image, OracleIssueFixture fixture, ubyte fill)
{
    auto machine = new Machine(fixture, Fault.none, 0, 2);
    auto result = execute(image, fixture.bytes, true, fill, 500_000, &machine.syscall);
    enforce(result.status == 0 && result.input == fixture.expected, "issue restart source");
    enforce(result.calls == 0 && result.output.length == 0, "issue restart has no payload");
    return result;
}

JSONValue oracleIssueChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs, preparationRuns, restartRuns, maximumHashes;
    ulong maximum;
    VmResult check(OracleIssueFixture f, ubyte fill, bool success,
            Fault fault = Fault.none, size_t position = 0, size_t role = 2)
    {
        auto machine = new Machine(f, fault, position, role);
        auto result = execute(image, f.bytes, true, fill, 500_000, &machine.syscall);
        enforce((result.status == 0) == success, "issue status " ~ to!string(
                result.status)
                ~ " fault " ~ to!string(fault) ~ " at " ~ to!string(position));
        enforce(result.calls == 0 && result.output.length == 0, "no return publication");
        const expected = success ? f.expected : machine.working;
        foreach (i, value; expected)
            enforce(result.input[i] == value, "issue postimage byte " ~ to!string(
                    i)
                    ~ ": actual " ~ to!string(result.input[i]) ~ ", expected " ~ to!string(value));
        if (fault == Fault.hash)
            enforce(machine.hashes == position, "failed hash reached");
        if (success)
        {
            enforce(machine.finds == 3 && machine.invokes == (f.funding ? 2 : 1), "exact issuance CPI path");
            maximumHashes = max(maximumHashes, machine.hashes);
        }
        if (!success && fault == Fault.none)
            enforce(machine.invokes == 0, "invalid issue cannot spend");
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    void syscallFailures(OracleIssueFixture baseline, ubyte fill)
    {
        foreach (fault; [Fault.clock, Fault.rent, Fault.threshold, Fault.rentRate])
            cast(void) check(baseline, fill, false, fault);
        foreach (at; 1 .. 4)
            cast(void) check(baseline, fill, false, Fault.find, at);
        foreach (at; 1 .. 3)
            foreach (fault; [Fault.derive, Fault.invoke])
                cast(void) check(baseline, fill, false, fault, at);
        foreach (at; 1 .. maximumHashes + 1)
            cast(void) check(baseline, fill, false, Fault.hash, at);
        foreach (stage; 1 .. 3)
            foreach (role; 0 .. 8)
                foreach (fault; [Fault.balance, Fault.owner, Fault.length, Fault.rentEpoch])
                    cast(void) check(baseline, fill, false, fault, stage, role);
        foreach (stage; 1 .. 3)
        {
            foreach (role; [0, 1, 2, 5, 6])
                cast(void) check(baseline, fill, false, Fault.account, stage, role);
            cast(void) check(baseline, fill, false, Fault.instruction, stage);
        }
        foreach (fault; [Fault.createdSlot, Fault.responsePadding, Fault.registryPrefix])
            cast(void) check(baseline, fill, false, fault, 2);
    }

    void inputFailures(OracleIssueFixture baseline, ubyte fill, bool agent)
    {
        foreach (role; 0 .. 8)
            foreach (size_t offset; [80, 48, 87, 86, 85])
            {
                auto f = baseline;
                f.bytes = baseline.bytes.dup;
                f.bytes[f.offsets[role] - offset] ^= 1;
                cast(void) check(f, fill, false);
            }
        foreach (size_t offset; [1, 2, 4, 12, 20])
        {
            auto f = baseline;
            f.bytes = baseline.bytes.dup;
            f.bytes[f.instruction + (agent ? 7 : 0) + offset] ^= 1;
            cast(void) check(f, fill, false);
        }
        foreach (size_t offset; [
            28, 64, 96, 128, 160, 192, 224, 256, 288, 320, 416, 424, 432, 440,
            448, 480, 544, 575, 576, 6143
        ])
        {
            auto f = baseline;
            f.bytes = baseline.bytes.dup;
            f.bytes[f.offsets[2] + offset] ^= 1;
            cast(void) check(f, fill, false);
        }
        foreach (role; [1, 5])
        {
            auto f = baseline;
            f.bytes = baseline.bytes.dup;
            f.bytes[f.offsets[role] + 28] ^= 1;
            cast(void) check(f, fill, false);
        }
        foreach (role; [3, 7])
        {
            auto f = baseline;
            f.bytes = baseline.bytes.dup;
            const balance = role == 3 ? baseline.funding + 19_999 : 1;
            writeLE(f.bytes, f.offsets[role] - 16, balance, 8);
            cast(void) check(f, fill, false);
        }
        auto duplicate = baseline;
        duplicate.bytes = baseline.bytes.dup;
        duplicate.bytes[duplicate.offsets[6] + 4 .. duplicate.offsets[6] + 36]
            = duplicate.bytes[duplicate.offsets[7] - 80 .. duplicate.offsets[7] - 48];
        cast(void) check(duplicate, fill, false);
        auto forged = baseline;
        forged.bytes = baseline.bytes.dup;
        const q = forged.offsets[2];
        auto record = forged.bytes[q .. q + 6144];
        record[576 + 12] ^= 1;
        record[256 .. 288] = questionWireHash(record[576 .. 576 + forged.request.length]);
        record[320 .. 352] = questionIdentity(record);
        cast(void) check(forged, fill, false);
        auto pending = baseline;
        pending.bytes = baseline.bytes.dup;
        pending.bytes[q .. q + 6144] = baseline.expected[q .. q + 6144];
        writeLE(pending.bytes, pending.instruction + (agent ? 7 : 0) + 20, 2, 8);
        cast(void) check(pending, fill, false);
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (large; [false, true])
            {
                auto prepared = oraclePrepareFixture(large, 0, true, agent);
                const saved = executeOraclePreparation(image, prepared, fill);
                ++preparationRuns;
                foreach (purse; [0UL, 1234UL, 1_000_000UL])
                    foreach (size_t pending; [0, 2, 1023])
                    {
                        auto f = oracleIssueFixture(prepared, saved.input, agent, pending, purse,
                                pending == 0, 106, pending == 1023 ? 10_000_000 : 10_000);
                        const result = check(f, fill, true);
                        cast(void) check(reloadOracleIssue(f, result.input, agent), fill, false);
                        ++restartRuns;
                    }
                auto baseline = oracleIssueFixture(prepared, saved.input, agent);
                auto full = oracleIssueFixture(prepared, saved.input, agent, 1023, 0, false, 106, 10_000_000);
                cast(void) check(oraclePrefixFixture(full, false), fill, true);
                cast(void) check(oraclePrefixFixture(full, true), fill, false);
                cast(void) check(oracleIssueFixture(prepared, saved.input, agent, 1024, 0, false, 106, 10_000_000),
                        fill, false);
                cast(void) check(oracleIssueFixture(prepared, saved.input, agent, 1023), fill, false);
                cast(void) check(oracleIssueFixture(prepared, saved.input, agent, 2, ulong.max), fill, true);
                // Inclusive last submission slot must still fit the native expiry.
                cast(void) check(oracleIssueFixture(prepared, saved.input, agent, 2, 1234, false, 150), fill, true);
                foreach (slot; [0UL, 105UL, 151UL, 450UL, 451UL, ulong.max])
                {
                    auto f = baseline;
                    f.slot = slot;
                    cast(void) check(f, fill, false);
                }
                foreach (ubyte mode; [0, 2, 3, 4, 5, 255])
                {
                    auto f = baseline;
                    f.bytes = baseline.bytes.dup;
                    f.bytes[f.offsets[0] + 208] = mode;
                    cast(void) check(f, fill, false);
                }
                syscallFailures(baseline, fill);
                inputFailures(baseline, fill, agent);
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["preparationRuns"] = preparationRuns;
    report["restartReplayRejections"] = restartRuns;
    report["maximum_vm_instructions"] = maximum;
    report["maximumHashCalls"] = maximumHashes;
    report["instructionCeiling"] = 500_000;
    report["maximumRegistryEntriesBeforeRequest"] = 1023;
    report["registryAddressComparisonLimit"] = 1280;
    report["publicEntrypoint"] = true;
    report["walletAndAgentSelectors"] = true;
    report["fullPostimagesChecked"] = true;
    report["systemAndNativeOracleCpiAbiHooks"] = true;
    report["liveSlonanaExecution"] = false;
    report["bankRollbackVerified"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
