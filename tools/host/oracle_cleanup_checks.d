/// Public Request-to-cleanup lifecycles with independently modelled native states.
module host.oracle_cleanup_checks;

import host.creation_checks : harnessImports;
import host.executable_fixtures : key;
import host.oracle_prepare_checks : executeOraclePreparation;
import host.oracle_issue_checks : executeOracleIssue;
import host.oracle_prepare_fixtures;
import host.oracle_issue_fixtures;
import host.oracle_cleanup_fixtures;
import host.oracle_consume_fixtures;
import host.oracle_abandon_fixtures;
import host.oracle_fixtures : oracleOwner;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

package(host) enum Fault
{
    none,
    clock,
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
    rent,
    threshold,
}

package(host) class Machine
{
    OracleCleanupFixture f;
    Fault fault;
    size_t position, role;
    size_t hashes, finds, derives, invokes;
    ubyte[] working;

    this(OracleCleanupFixture fixture, Fault mode, size_t at, size_t target)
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
            enforce(length <= 24_576, "bounded cleanup hash input");
            if (length)
                digest.put(memory(readLE(descriptors, i * 16, 8), length, false));
        }
        memory(args[2], 32, true)[] = digest.finish()[];
        return 0;
    }

    private size_t seedRole(ulong pointer, ulong count, MemoryAccess memory, bool bump)
    {
        foreach (target; [2, 3, 4, 7])
        {
            if (target == 7 && !f.consume)
                continue;
            auto expected = oracleSeeds(target, bump);
            if (target == 7)
            {
                expected = [
                    (cast(const(ubyte)[]) "aea-h2-decision").dup,
                    f.bytes[f.offsets[0] - 80 .. f.offsets[0] - 48].dup,
                    little(readLE(f.bytes, f.offsets[0] + 288, 8))
                ];
                if (bump)
                    expected ~= [cast(ubyte)(readLE(f.bytes, f.offsets[0] + 288, 8) == 6 ? 253 : 255)];
            }
            else if (target == 2)
            {
                const sequence = readLE(f.bytes, f.offsets[0] + 288, 8);
                expected[2] = little(sequence);
                if (bump)
                    expected[3] = [cast(ubyte)(sequence == 6 ? 253 : 255)];
            }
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
        throw new Exception("unexpected cleanup PDA seeds");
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
            const sequence = readLE(f.bytes, f.offsets[0] + 288, 8);
            memory(args[4], 1, true)[0] = cast(ubyte)(target == 2 || target == 7 ? (sequence == 6 ? 253 : 255) : 254);
        }
        else if (++derives == position && fault == Fault.derive)
            return 7;
        if (target == 7)
            memory(args[3], 32, true)[] = decisionPda(readLE(f.bytes, f.offsets[0] + 288, 8));
        else
            memory(args[3], 32, true)[] = target == 2
                ? cleanupQuestion(readLE(f.bytes, f.offsets[0] + 288, 8)) : oraclePda(target);
        return 0;
    }

    private void infos(const(ulong)[] args, MemoryAccess memory)
    {
        const count = f.consume ? 8 : 7;
        enforce(args[2] == count, "all captured AccountInfos");
        const values = memory(args[1], count * 56, false);
        foreach (i, at; f.offsets[0 .. count])
        {
            enforce(readLE(values, i * 56, 8) == inputBase + at - 80, "info key pointer");
            enforce(readLE(values, i * 56 + 8, 8) == inputBase + at - 16, "info balance pointer");
            enforce(readLE(values, i * 56 + 16, 8) == readLE(working, at - 8, 8), "refreshed info length");
            enforce(readLE(values, i * 56 + 24, 8) == inputBase + at, "info data pointer");
            enforce(readLE(values, i * 56 + 32, 8) == inputBase + at - 48, "info owner pointer");
            enforce(values[i * 56 + 48 .. i * 56 + 51] == f.bytes[at - 87 .. at - 84], "info flags");
        }
    }

    private void effect(ubyte[] bytes, bool native)
    {
        const purse = f.offsets[4], response = f.offsets[6], treasury = f.offsets[3];
        if (native)
        {
            bytes[purse - 16 .. purse - 8] = f.closed[purse - 16 .. purse - 8];
            bytes[response - 16 .. response] = f.closed[response - 16 .. response];
            if (f.erase)
            {
                const length = cast(size_t) readLE(f.bytes, response - 8, 8);
                bytes[response .. response + length] = 0;
            }
            return;
        }
        bytes[purse - 16 .. purse - 8] = f.drained[purse - 16 .. purse - 8];
        bytes[treasury - 16 .. treasury - 8] = f.drained[treasury - 16 .. treasury - 8];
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
        default:
            break;
        }
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        ++invokes;
        const fundingCalls = f.consume ? (f.decisionDebit ? 3 : 2) : 0;
        if (invokes <= fundingCalls)
            return fund(args, memory);
        const native = invokes == fundingCalls + 1;
        enforce(invokes <= fundingCalls + 2, "Close then exactly one purse transfer");
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == (native ? oracleOwner() : key(0)), "pinned CPI target");
        infos(args, memory);
        const size_t[] indices = native ? [4, 6] : [4, 3];
        enforce(readLE(ix, 16, 8) == 2, "exact metas count");
        const metas = memory(readLE(ix, 8, 8), 32, false);
        foreach (i, index; indices)
        {
            const at = f.offsets[index];
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == f.bytes[at - 80 .. at - 48], "meta key");
            enforce(metas[i * 16 + 8] == 1 && metas[i * 16 + 9] == (i == 0 ? 1 : 0), "exact writable and signer");
            enforce(metas[i * 16 + 10 .. i * 16 + 16] == new ubyte[6], "zero meta padding");
        }
        const wire = native ? [cast(ubyte) 4] : little(2, 4) ~ little(f.purseAfterClose);
        enforce(readLE(ix, 32, 8) == wire.length, "exact instruction length");
        enforce(memory(readLE(ix, 24, 8), wire.length, false) == wire, "exact Close or entire purse transfer");
        enforce(args[4] == 1, "one scoped PDA signer");
        const signer = memory(args[3], 16, false);
        const target = seedRole(readLE(signer, 0, 8), readLE(signer, 8, 8), memory, true);
        enforce(target == 4, "only the purse signs both CPIs");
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
            auto rent = memory(args[0], 24, true);
            rent[] = 0;
            writeLE(rent, 0, 35, 8);
            writeLE(rent, 8, fault == Fault.threshold ? 0 : 0x4000000000000000UL, 8);
            return fault == Fault.rent ? 7 : 0;
        default:
            throw new Exception("unexpected cleanup syscall " ~ name);
        }
    }

    private void fundEffect(ubyte[] bytes, size_t operation)
    {
        const d = f.offsets[7], t = f.offsets[3];
        switch (operation)
        {
        case 0:
            writeLE(bytes, d - 16, readLE(f.bytes, d - 16, 8) + f.decisionDebit, 8);
            writeLE(bytes, t - 16, readLE(f.bytes, t - 16, 8) - f.decisionDebit, 8);
            break;
        case 1:
            writeLE(bytes, d - 8, 1024, 8);
            break;
        case 2:
            bytes[d - 48 .. d - 16] = key(42);
            break;
        default:
            assert(false);
        }
    }

    private ulong fund(const(ulong)[] args, MemoryAccess memory)
    {
        const operation = invokes - 1 + (f.decisionDebit ? 0 : 1);
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == key(0), "System provisioning only");
        infos(args, memory);
        const size_t[] indices = operation == 0 ? [3, 7] : [7];
        enforce(readLE(ix, 16, 8) == indices.length, "exact funding metas");
        const metas = memory(readLE(ix, 8, 8), indices.length * 16, false);
        foreach (i, index; indices)
        {
            const at = f.offsets[index];
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == f.bytes[at - 80 .. at - 48], "funding key");
            enforce(metas[i * 16 + 8] == 1 && metas[i * 16 + 9] == (i == 0 ? 1 : 0), "funding privileges");
        }
        const wire = operation == 0 ? little(2, 4) ~ little(f.decisionDebit) : operation == 1 ? little(
                8, 4) ~ little(1024) : little(1, 4) ~ key(42);
        enforce(readLE(ix, 32, 8) == wire.length, "funding wire length");
        enforce(memory(readLE(ix, 24, 8), wire.length, false) == wire, "exact funding wire");
        enforce(args[4] == 1, "one provisioning signer");
        const signer = memory(args[3], 16, false);
        const target = seedRole(readLE(signer, 0, 8), readLE(signer, 8, 8), memory, true);
        enforce(target == indices[0], "scoped provisioning signer");
        if (fault == Fault.invoke && invokes == position)
            return 77;
        auto bytes = memory(inputBase, f.bytes.length, true);
        fundEffect(bytes, operation);
        fundEffect(working, operation);
        if (invokes == position)
        {
            corrupt(bytes);
            corrupt(working);
        }
        return 0;
    }
}

JSONValue oracleCleanupChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs, preparationRuns, issueRuns, archiveRuns, replayRuns, historyRuns, maximumHashes, lastHashes;
    ulong maximum;
    VmResult check(OracleCleanupFixture f, ubyte fill, bool success,
            Fault fault = Fault.none, size_t position = 0, size_t role = 2, size_t failureInvokes = 0)
    {
        auto machine = new Machine(f, fault, position, role);
        auto result = execute(image, f.bytes, true, fill, 750_000, &machine.syscall);
        enforce((result.status == 0) == success, "cleanup status " ~ to!string(
                result.status)
                ~ " fault " ~ to!string(fault) ~ " at " ~ to!string(position));
        enforce(result.calls == 0 && result.output.length == 0, "no return publication");
        const expected = success ? f.expected : machine.working;
        foreach (i, value; expected)
            enforce(result.input[i] == value, "cleanup postimage byte " ~ to!string(
                    i)
                    ~ ": actual " ~ to!string(result.input[i]) ~ ", expected " ~ to!string(value));
        if (fault == Fault.hash)
            enforce(machine.hashes == position, "failed hash reached");
        if (fault == Fault.find)
            enforce(machine.finds == position, "failed PDA lookup reached");
        if (fault == Fault.derive)
            enforce(machine.derives == position, "failed signer derivation reached");
        if (fault == Fault.invoke)
            enforce(machine.invokes == position, "failed CPI reached");
        if (success && readLE(f.bytes, 0, 8) == 7)
        {
            enforce(machine.finds == 3 && machine.invokes == 2 && machine.derives == 2, "exact cleanup CPI path");
            maximumHashes = max(maximumHashes, machine.hashes);
        }
        if (!success && fault == Fault.none)
            enforce(machine.invokes == failureInvokes, "exact effects before rejected cleanup");
        lastHashes = machine.hashes;
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (large; [false, true])
            {
                auto prepared = oraclePrepareFixture(large, 0, true, agent);
                const savedPreparation = executeOraclePreparation(image, prepared, fill);
                ++preparationRuns;
                auto issued = oracleIssueFixture(prepared, savedPreparation.input, agent);
                const savedIssue = executeOracleIssue(image, issued, fill);
                ++issueRuns;
                foreach (kind; [
                    CleanupKind.failedHttp, CleanupKind.failedTransport, CleanupKind.expired,
                    CleanupKind.partialExpired, CleanupKind.stale
                ])
                    foreach (ubyte mode; [0, 1, 2, 3, 4])
                        foreach (erase; [false, true])
                        {
                            auto f = oracleCleanupFixture(issued, savedIssue.input,
                                    kind, agent, mode, 1234, false, erase);
                            const result = check(f, fill, true);
                            cast(void) check(reloadOracleCleanup(f, result.input, agent), fill, false);
                            ++replayRuns;
                            const view = cleanupRecoveryView(f);
                            const archived = archiveOracleFixture(view, result.input, agent);
                            cast(void) check(cleanupMaintenance(archived), fill, true);
                            ++archiveRuns;
                        }
                foreach (kind; [CleanupKind.ready, CleanupKind.pending, CleanupKind.overdue])
                    cast(void) check(oracleCleanupFixture(issued, savedIssue.input, kind, agent), fill, false);

                auto base = oracleCleanupFixture(issued, savedIssue.input, CleanupKind.stale, agent, 3, 1234);
                const view = cleanupRecoveryView(base);
                const expiry = expireOracleFixture(view, agent);
                const expired = check(cleanupMaintenance(expiry), fill, true);
                cast(void) check(resumeCleanupExpired(base, expiry, expired.input, agent), fill, true);
                foreach (retained; [false, true])
                {
                    auto f = retained ? cleanupWithHistory(base, agent) : base;
                    const result = check(f, fill, true);
                    const hashCount = lastHashes;
                    if (retained)
                    {
                        ++historyRuns;
                        const recovery = cleanupRecoveryView(f);
                        const archived = archiveOracleFixture(recovery, result.input, agent);
                        cast(void) check(cleanupMaintenance(archived), fill, true);
                        ++archiveRuns;
                    }
                    foreach (position; 1 .. hashCount + 1)
                        cast(void) check(f, fill, false, Fault.hash, position);
                    cast(void) check(f, fill, false, Fault.clock);
                    foreach (position; 1 .. 4)
                        cast(void) check(f, fill, false, Fault.find, position);
                    foreach (position; 1 .. 3)
                    {
                        cast(void) check(f, fill, false, Fault.derive, position);
                        cast(void) check(f, fill, false, Fault.invoke, position);
                        cast(void) check(f, fill, false, Fault.instruction, position);
                        foreach (role; 0 .. 7)
                            foreach (fault; [
                                Fault.balance, Fault.owner, Fault.length, Fault.rentEpoch
                        ])
                                cast(void) check(f, fill, false, fault, position, role);
                        foreach (role; [0, 1, 2, 5])
                            cast(void) check(f, fill, false, Fault.account, position, role);
                    }
                }
                foreach (index, bad; cleanupRejections(base, agent))
                {
                    try
                        cast(void) check(bad, fill, false);
                    catch (Exception error)
                        throw new Exception("cleanup rejection " ~ to!string(index), error);
                }
                foreach (role; [0, 1])
                    foreach (late; [false, true])
                    {
                        auto exhausted = oracleCleanupFixture(issued, savedIssue.input,
                                late ? CleanupKind.stale : CleanupKind.failedHttp, agent);
                        const revision = late ? ulong.max - 1 : ulong.max;
                        writeLE(exhausted.bytes, exhausted.offsets[role] + 20, revision, 8);
                        if (role == 1)
                            writeLE(exhausted.bytes, exhausted.offsets[1] + 84, revision, 8);
                        writeLE(exhausted.bytes, exhausted.instruction + (agent ? 7 : 0) + 4 + role * 8,
                                revision, 8);
                        cast(void) check(exhausted, fill, false, Fault.none, 0, 2, 2);
                    }
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["preparationRuns"] = preparationRuns;
    report["issueRuns"] = issueRuns;
    report["archiveRuns"] = archiveRuns;
    report["restartReplayRejections"] = replayRuns;
    report["syntheticHistoryRuns"] = historyRuns;
    report["maximum_vm_instructions"] = maximum;
    report["maximumHashCalls"] = maximumHashes;
    report["instructionCeiling"] = 750_000;
    report["publicEntrypoint"] = true;
    report["walletAndAgentSelectors"] = true;
    report["fullPostimagesChecked"] = true;
    report["systemAndNativeOracleCpiAbiHooks"] = true;
    report["nativeFulfillmentAndExpiryAreFixtureStates"] = true;
    report["liveSlonanaExecution"] = false;
    report["bankRollbackVerified"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
