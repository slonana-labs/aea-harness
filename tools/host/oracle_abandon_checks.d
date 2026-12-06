/// Compiled preparation -> abandonment -> archive and adversarial recovery checks.
module host.oracle_abandon_checks;

import host.creation_checks : harnessImports;
import host.executable_fixtures : key;
import host.oracle_prepare_fixtures;
import host.oracle_prepare_checks : executeOraclePreparation;
import host.oracle_abandon_fixtures;
import host.oracle_intent_fixtures : questionIdentity, questionWireHash;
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
    hash,
    find,
    wrongAddress
}

private class Machine
{
    OracleRecoveryFixture fixture;
    Fault fault;
    size_t at, hashes, finds;

    this(OracleRecoveryFixture f, Fault error, size_t position)
    {
        fixture = f;
        fault = error;
        at = position;
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "three hash slices");
        if (++hashes == at && fault == Fault.hash)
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
            enforce(length <= 24_576, "bounded hash input");
            if (length)
                digest.put(memory(readLE(descriptors, i * 16, 8), length, false));
        }
        memory(args[2], 32, true)[] = digest.finish()[];
        return 0;
    }

    private ulong find(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(finds < 3, "three canonical PDA checks");
        const role = [2, 3, 4][finds++];
        const expected = oracleSeeds(role, false);
        enforce(args[1] == expected.length, "PDA seed count");
        enforce(memory(args[2], 32, false) == key(42), "PDA program");
        const descriptors = memory(args[0], expected.length * 16, false);
        foreach (i, seed; expected)
        {
            enforce(readLE(descriptors, i * 16 + 8, 8) == seed.length, "unpadded seed length");
            enforce(memory(readLE(descriptors, i * 16, 8), seed.length, false) == seed, "PDA seed bytes");
        }
        if (fault == Fault.find && finds == at)
            return 7;
        auto output = memory(args[3], 32, true);
        output[] = oraclePda(role);
        if (fault == Fault.wrongAddress && finds == at)
            output[0] ^= 1;
        memory(args[4], 1, true)[0] = cast(ubyte)(role == 2 ? 255 : 254);
        return 0;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_sha256":
            return hash(args, memory);
        case "sol_try_find_program_address":
            return find(args, memory);
        case "sol_get_clock_sysvar":
            auto output = memory(args[0], 40, true);
            output[] = 0;
            writeLE(output, 0, fixture.slot, 8);
            return fault == Fault.clock ? 7 : 0;
        default:
            throw new Exception("unexpected recovery effect: " ~ name);
        }
    }
}

private OracleRecoveryFixture[] rejections(bool agent)
{
    auto prepared = oraclePrepareFixture();
    OracleRecoveryFixture fresh()
    {
        return oracleAbandonFixture(prepared, prepared.expected, false, 1, agent);
    }

    OracleRecoveryFixture[] cases;
    foreach (role; 0 .. 5)
        foreach (size_t offset; [80, 48, 87, 86, 85])
        {
            auto f = fresh();
            f.bytes[f.offsets[role] - offset] ^= 1;
            cases ~= f;
        }
    foreach (size_t offset; [1, 2, 4, 12, 20])
    {
        auto f = fresh();
        f.bytes[f.instruction + (agent ? 7 : 0) + offset] ^= 1;
        cases ~= f;
    }
    foreach (slot; [0UL, 105UL, 106UL, 450UL])
    {
        auto f = fresh();
        f.slot = slot;
        cases ~= f;
    }
    foreach (size_t field; [20, 96, 160, 224, 256, 288, 320, 416, 480, 576, 6143])
    {
        auto f = fresh();
        f.bytes[f.offsets[2] + field] ^= 1;
        cases ~= f;
    }
    foreach (bool request; [false, true])
    {
        auto f = fresh();
        const q = f.offsets[2];
        if (request)
        {
            f.bytes[q + 590] ^= 1;
            const length = cast(size_t) readLE(f.bytes, q + 550, 2);
            f.bytes[q + 256 .. q + 288] = questionWireHash(f.bytes[q + 576 .. q + 576 + length]);
        }
        else
            f.bytes[q + 224] ^= 1;
        f.bytes[q + 320 .. q + 352] = questionIdentity(f.bytes[q .. q + 6144]);
        cases ~= f;
    }
    foreach (size_t role; [0, 1, 3])
    {
        auto f = fresh();
        f.bytes[f.offsets[role] + 28] ^= 1;
        cases ~= f;
    }
    // Both revision advances must succeed before either account is written.
    foreach (size_t role; [0, 1])
    {
        auto f = fresh();
        const c = f.offsets[0], a = f.offsets[1];
        if (role == 0)
            writeLE(f.bytes, c + 20, ulong.max - 1, 8);
        else
        {
            writeLE(f.bytes, a + 20, ulong.max - 1, 8);
            writeLE(f.bytes, a + 84, ulong.max - 1, 8);
        }
        writeLE(f.bytes, f.instruction + (agent ? 7 : 0) + (role == 0 ? 4 : 12), ulong.max - 1, 8);
        cases ~= f;
    }
    auto pending = fresh();
    const q = pending.offsets[2];
    foreach (pair; [
            [20UL, 2UL], [456UL, 106UL], [488UL, 20_000UL], [496UL, 5_000UL],
            [504UL, 125_000UL], [520UL, 144_000UL], [536UL, 134_000UL]
        ])
        writeLE(pending.bytes, q + cast(size_t) pair[0], pair[1], 8);
    pending.bytes[q + 544] = 2;
    writeLE(pending.bytes, pending.instruction + (agent ? 7 : 0) + 20, 2, 8);
    pending.rejection = 1022;
    cases ~= pending;
    auto future = oracleAbandonFixture(prepared, prepared.expected, true, 1, agent);
    writeLE(future.bytes, future.offsets[1] + 344, 455, 8);
    cases ~= future; // Clock cannot precede the already committed expiry.
    return cases;
}

private OracleRecoveryFixture[] economicCases(bool agent)
{
    auto prepared = oraclePrepareFixture();
    OracleRecoveryFixture[] cases;
    foreach (role; [2, 4])
        foreach (amount; [1UL, 1_000_000UL])
        {
            auto f = oracleAbandonFixture(prepared, prepared.expected, false, 1, agent);
            const at = f.offsets[role] - 16;
            const balance = readLE(f.bytes, at, 8) + amount;
            writeLE(f.bytes, at, balance, 8);
            writeLE(f.expected, at, balance, 8);
            cases ~= f; // Donations remain capital and never alter the expense.
        }
    foreach (slot; [1120UL, ulong.max])
        cases ~= oracleAbandonFixture(prepared, prepared.expected, false, 1, agent, slot);
    return cases;
}

JSONValue oracleAbandonChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs, preparations, lifecycles, archives, replays, maximumHashes;
    ulong maximum;
    VmResult check(OracleRecoveryFixture f, ubyte fill, bool success,
            Fault fault = Fault.none, size_t position = 0)
    {
        auto machine = new Machine(f, fault, position);
        auto result = execute(image, f.bytes, true, fill, 500_000, &machine.syscall);
        enforce((result.status == 0) == success, "recovery status " ~ to!string(result.status));
        if (f.rejection)
            enforce(result.status == f.rejection, "canonical pending question requires actual oracle cleanup");
        enforce(result.calls == 0 && result.output.length == 0, "recovery has no return payload");
        const expected = success ? f.expected : f.bytes;
        foreach (i, value; expected)
            enforce(result.input[i] == value, "recovery postimage byte " ~ to!string(
                    i)
                    ~ ": actual " ~ to!string(result.input[i]) ~ ", expected " ~ to!string(value));
        if (fault == Fault.hash)
            enforce(machine.hashes == position, "failed hash reached");
        if (readLE(f.bytes, 0, 8) == 5)
            maximumHashes = max(maximumHashes, machine.hashes);
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
        {
            foreach (f; economicCases(agent))
                cast(void) check(f, fill, true);
            foreach (large; [false, true])
                foreach (funded; [0UL, questionRent])
                {
                    auto prepared = oraclePrepareFixture(large, funded, true, agent);
                    const saved = executeOraclePreparation(image, prepared, fill);
                    ++preparations;
                    foreach (ubyte mode; 0 .. 5)
                        foreach (expired; [false, true])
                        {
                            auto f = oracleAbandonFixture(prepared, saved.input, expired, mode, agent);
                            if (mode == 1 && expired)
                            {
                                auto fresh = oracleAbandonFixture(prepared, saved.input, false, mode, agent);
                                auto expiry = expireOracleFixture(fresh, agent);
                                const observed = check(expiry, fill, true);
                                f = resumeOracleExpired(fresh, expiry, observed.input, agent);
                            }
                            const result = check(f, fill, true);
                            auto replay = reloadOracleRecovery(f, result.input, agent);
                            cast(void) check(replay, fill, false);
                            ++replays;
                            auto archive = archiveOracleFixture(f, result.input, agent);
                            cast(void) check(archive, fill, true);
                            ++archives;
                            if (mode == 1)
                                ++lifecycles;
                        }
                }
            foreach (f; rejections(agent))
                cast(void) check(f, fill, false);
            auto prepared = oraclePrepareFixture();
            auto f = oracleAbandonFixture(prepared, prepared.expected, false, 1, agent);
            cast(void) check(f, fill, false, Fault.clock);
            foreach (at; 1 .. maximumHashes + 1)
                cast(void) check(f, fill, false, Fault.hash, at);
            foreach (fault; [Fault.find, Fault.wrongAddress])
                foreach (at; 1 .. 4)
                    cast(void) check(f, fill, false, fault, at);
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["preparationRuns"] = preparations;
    report["completeLifecycles"] = lifecycles;
    report["archiveRuns"] = archives;
    report["replayRuns"] = replays;
    report["maximum_vm_instructions"] = maximum;
    report["maximumHashCalls"] = maximumHashes;
    report["instructionCeiling"] = 500_000;
    report["publicEntrypoint"] = true;
    report["walletAndAgentSelectors"] = true;
    report["fullPostimagesChecked"] = true;
    report["recoveryCpiCalls"] = 0;
    report["liveSlonanaExecution"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
