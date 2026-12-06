/// Full public durable-probe execution with independent accounts and strict syscall ABI hooks.
module host.probe_lifecycle_checks;

import host.creation_checks : harnessImports;
import host.creation_fixtures : address, seeds, bumps;
import host.probe_lifecycle_fixtures;
import host.capability_fixtures;
import host.rejection_fixtures;
import host.mcp_fixtures : agentEnvelope;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

private class Machine
{
    ProbeCase test;
    size_t systems, targets, hashes, clears, reads;
    ubyte[] returned;
    ubyte[32] producer;
    ulong reported;

    this(ProbeCase value)
    {
        test = value;
        returned = cast(ubyte[]) "stale".dup;
        reported = returned.length;
    }

    private void infos(const(ulong)[] args, MemoryAccess memory, bool target)
    {
        const count = target ? 1 : test.input.count;
        enforce(args[2] == count, "exact AccountInfo count");
        const bytes = memory(inputBase, test.input.bytes.length, false);
        const records = memory(args[1], count * 56, false);
        foreach (i; 0 .. count)
        {
            const role = target ? 3 : i;
            const offset = test.input.offsets[role];
            const at = i * 56;
            enforce(readLE(records, at, 8) == inputBase + offset - 80, "AccountInfo key pointer");
            enforce(readLE(records, at + 8, 8) == inputBase + offset - 16, "balance pointer");
            enforce(readLE(records, at + 16, 8) == readLE(bytes, offset - 8, 8), "refreshed data length");
            enforce(readLE(records, at + 24, 8) == inputBase + offset, "data pointer");
            enforce(readLE(records, at + 32, 8) == inputBase + offset - 48, "owner pointer");
            enforce(readLE(records, at + 40, 8) == 0, "rent epoch");
            enforce(records[at + 48 .. at + 51] == bytes[offset - 87 .. offset - 84], "exact flags");
            enforce(records[at + 51 .. at + 56] == new ubyte[5], "C padding");
        }
    }

    private void signer(const(ulong)[] args, MemoryAccess memory, bool fund)
    {
        enforce(args[4] == (fund ? 0 : 1), "System signer count");
        if (fund)
            return;
        const descriptors = memory(args[3], 16, false);
        enforce(readLE(descriptors, 8, 8) == 4, "signer seed count");
        const list = memory(readLE(descriptors, 0, 8), 64, false);
        const expected = test.input.capability ? capabilitySeeds(true) : test.input.detail ? detailSeeds(
                true) : attemptSeeds(true, test.input.nonce);
        foreach (i; 0 .. expected.length)
        {
            enforce(readLE(list, i * 16 + 8, 8) == expected[i].length, "seed length");
            enforce(memory(readLE(list, i * 16, 8), expected[i].length, false) == expected[i], "seed bytes");
        }
    }

    private ulong system(const(ulong)[] args, MemoryAccess memory)
    {
        infos(args, memory, false);
        const fund = test.input.prefunding < probeRent;
        const sequence = fund ? [2U, 8U, 1U] : [8U, 1U];
        enforce(systems < sequence.length, "bounded System calls");
        const operation = sequence[systems++];
        const ix = memory(args[0], 40, false);
        const count = operation == 2 ? 2 : 1;
        const length = operation == 1 ? 36 : 12;
        enforce(readLE(ix, 16, 8) == count && readLE(ix, 32, 8) == length, "System wire shape");
        const data = memory(readLE(ix, 24, 8), length, false);
        enforce(readLE(data, 0, 4) == operation, "exact System discriminant");
        const metas = memory(readLE(ix, 8, 8), count * 16, false);
        foreach (i; 0 .. count)
        {
            const role = count == 2 && i == 0 ? 4 : 2;
            const offset = test.input.offsets[role];
            const expectedKey = test.input.bytes[offset - 80 .. offset - 48];
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == expectedKey, "System role");
            enforce(metas[i * 16 + 8] == 1 && metas[i * 16 + 9] == (count == 2 && i == 1 ? 0 : 1), "System flags");
        }
        signer(args, memory, operation == 2);
        if (test.fault == Fault.system && systems == test.failAt)
            return 77;
        auto bytes = memory(inputBase, test.input.bytes.length, true);
        const target = test.input.offsets[2], payer = test.input.offsets[4];
        switch (operation)
        {
        case 2:
            const debit = probeRent - test.input.prefunding;
            enforce(readLE(data, 4, 8) == debit, "capped rent top-up");
            writeLE(bytes, target - 16, readLE(bytes, target - 16, 8) + debit, 8);
            writeLE(bytes, payer - 16, readLE(bytes, payer - 16, 8) - debit, 8);
            if (test.fault == Fault.wrongCredit)
                bytes[target - 16]++;
            break;
        case 8:
            enforce(readLE(data, 4, 8) == 1536, "attempt allocation");
            writeLE(bytes, target - 8, 1536, 8);
            if (test.fault == Fault.dirtyAllocation)
                bytes[target] = 1;
            break;
        case 1:
            enforce(data[4 .. 36] == test.input.bytes[$ - 32 .. $], "attempt owner assignment");
            bytes[target - 48 .. target - 16] = data[4 .. 36];
            if (test.input.capability && test.fault == Fault.changeCore)
                bytes[test.input.offsets[0] + 216] ^= 1;
            if (test.input.rejection && test.fault == Fault.changeCode)
                bytes[test.input.offsets[3] + 64] ^= 1;
            break;
        default:
            assert(false);
        }
        return 0;
    }

    private ulong target(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(clears == 1 && reported == 0, "fresh return data before target");
        infos(args, memory, true);
        enforce(args[3] == 0 && args[4] == 0, "zero target signer seeds");
        const ix = memory(args[0], 40, false);
        enforce(readLE(ix, 8, 8) == 0 && readLE(ix, 16, 8) == 0, "zero target metas");
        const expectedWire = test.input.detail ? little(0xf3ffb0ee861dbad8UL) ~ [cast(
                    ubyte) 42] : little(0xf36aea2738a2b315UL);
        enforce(readLE(ix, 32, 8) == expectedWire.length, "description wire length");
        enforce(memory(readLE(ix, 24, 8), expectedWire.length, false) == expectedWire, "description selector");
        const at = test.input.offsets[3];
        enforce(memory(readLE(ix, 0, 8), 32, false) == test.input.bytes[at - 80 .. at - 48], "committed program");
        ++targets;
        if (test.fault == Fault.target)
            return 77;
        returned = test.fault == Fault.empty ? null : test.reply;
        reported = test.fault == Fault.oversized ? 1025 : returned.length;
        producer[] = test.input.bytes[at - 80 .. at - 48];
        if (test.fault == Fault.producer)
            producer[0] ^= 1;
        auto bytes = memory(inputBase, test.input.bytes.length, true);
        switch (test.fault)
        {
        case Fault.changeCode:
            bytes[test.input.offsets[test.input.kind == 3 ? 4 : 3] + (test.input.kind == 3 ? 100 : 64)] ^= 1;
            break;
        case Fault.changeCore:
            bytes[test.input.offsets[0] + 216] ^= 1;
            break;
        case Fault.changeDiscovery:
            bytes[test.input.offsets[1] + 120] ^= 1;
            break;
        case Fault.changeAttempt:
            bytes[test.input.offsets[2] + 416] ^= 1;
            break;
        default:
            break;
        }
        return 0;
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "three SHA slices");
        ++hashes;
        auto output = memory(args[2], 32, true);
        if (test.fault == Fault.hash && hashes == test.failAt)
        {
            output[] = 255;
            return 7;
        }
        const descriptors = memory(args[0], 48, false);
        SHA256 hash;
        hash.start();
        foreach (i; 0 .. 3)
        {
            const length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
            if (length)
                hash.put(memory(readLE(descriptors, i * 16, 8), length, false));
        }
        const digest = hash.finish();
        output[] = digest[];
        return 0;
    }

    private ulong derive(string name, const(ulong)[] args, MemoryAccess memory)
    {
        const bool find = name == "sol_try_find_program_address";
        const bool discovery = args[1] == 2;
        const descriptor = memory(args[0], 16, false);
        const domain = memory(readLE(descriptor, 0, 8), readLE(descriptor, 8, 8), false);
        const child = (test.input.detail || test.input.capability) && domain == detailSeeds(false)[0];
        const capability = test.input.capability && domain == capabilitySeeds(false)[0];
        const expected = discovery ? seeds(4, false) : capability ? capabilitySeeds(!find) : child ? detailSeeds(
                !find) : attemptSeeds(!find, test.input.nonce);
        enforce(args[1] == expected.length, "PDA seed count");
        const descriptors = memory(args[0], expected.length * 16, false);
        foreach (i; 0 .. expected.length)
        {
            enforce(readLE(descriptors, i * 16 + 8, 8) == expected[i].length, "PDA seed length");
            enforce(memory(readLE(descriptors, i * 16, 8), expected[i].length, false) == expected[i], "PDA seed bytes");
        }
        enforce(memory(args[2], 32, false) == test.input.bytes[$ - 32 .. $], "PDA program");
        memory(args[3], 32, true)[] = discovery ? address(4) : capability ? capabilityAddress()
            : child ? detailAddress() : attemptAddress(test.input.nonce);
        if (find)
            memory(args[4], 1, true)[0] = discovery ? bumps[4] : child || capability ? 255 : test
                .input.nonce == 1 ? 249 : 254;
        return test.fault == (find ? Fault.find : Fault.derive) ? 7 : 0;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_get_clock_sysvar":
            auto clock = memory(args[0], 40, true);
            clock[] = 0;
            writeLE(clock, 0, test.slot, 8);
            return test.fault == Fault.clock ? 7 : 0;
        case "sol_get_rent_sysvar":
            auto rent = memory(args[0], 24, true);
            rent[] = 0;
            writeLE(rent, 0, 35, 8);
            writeLE(rent, 8, 0x4000000000000000UL, 8);
            return test.fault == Fault.rent ? 7 : 0;
        case "sol_sha256":
            return hash(args, memory);
        case "sol_try_find_program_address":
        case "sol_create_program_address":
            return derive(name, args, memory);
        case "sol_invoke_signed_c":
            const ix = memory(args[0], 40, false);
            const program = memory(readLE(ix, 0, 8), 32, false);
            return program == new ubyte[32] ? system(args, memory) : target(args, memory);
        case "sol_set_return_data":
            enforce(args[0] == 0 && args[1] == 0, "only clear, no probe publication");
            ++clears;
            if (test.fault == Fault.clear)
                return 7;
            returned = null;
            reported = 0;
            return 0;
        case "sol_get_return_data":
            ++reads;
            enforce(targets == 1 && args[1] == 1024, "bounded return capture");
            if (reported)
            {
                memory(args[2], 32, true)[] = producer[];
                const length = returned.length < 1024 ? returned.length : 1024;
                if (length)
                    memory(args[0], length, true)[] = returned[0 .. length];
            }
            return reported;
        default:
            throw new Exception("unexpected syscall: " ~ name);
        }
    }
}

private ubyte aliasOpcode(ref const ProbeFixture f)
{
    if (f.capability)
        return 0x3c;
    if (f.detail)
    {
        if (f.operation == 5)
            return 0x39;
        if (f.operation == 3)
            return f.kind == 3 ? 0x37 : 0x3a;
        return f.kind == 3 ? 0x38 : 0x3b;
    }
    if (f.operation == 2)
        return 0x34;
    if (f.operation == 0)
        return f.kind == 3 ? 0x32 : 0x35;
    return f.kind == 3 ? 0x33 : 0x36;
}

private ProbeCase form(ProbeCase original, uint variant)
{
    ProbeCase test = original;
    test.input.bytes = original.input.bytes.dup;
    test.expected = original.expected.dup;
    if (variant == 0)
        return test;
    test.input.bytes[test.input.instruction] = aliasOpcode(test.input);
    test.expected[test.input.instruction] = aliasOpcode(test.input);
    if (variant == 2)
    {
        test.input.bytes = agentEnvelope(test.input.bytes, test.input.instruction);
        test.expected = agentEnvelope(test.expected, test.input.instruction);
    }
    return test;
}

JSONValue probeLifecycleChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    size_t runs, capabilityRuns, capabilityRestartRuns, rejectionRuns;
    ulong maximum, capabilityMaximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (variant; 0 .. 3)
            foreach (original; probeLifecycleCases() ~ capabilityCases() ~ rejectionCases())
            {
                auto test = form(original, variant);
                auto machine = new Machine(test);
                VmResult result;
                try
                    result = execute(image, test.input.bytes, true, fill,
                            test.input.capability ? 500_000 : 250_000, &machine.syscall, true);
                catch (Exception error)
                    throw new Exception(test.name ~ ": " ~ error.msg);
                enforce(result.status == test.status, test.name ~ ": status " ~ to!string(result
                        .status));
                enforce(result.input == test.expected, test.name ~ ": full account postimage");
                enforce(result.calls == 0, test.name ~ ": no public return data");
                if (test.input.capability)
                {
                    enforce(machine.targets == 0 && machine.clears == 0 && machine.reads == 0,
                            "inventory admission never invokes advertised tools");
                    ++capabilityRuns;
                    capabilityMaximum = max(capabilityMaximum, result.instructions);
                }
                if (test.input.rejection)
                {
                    enforce(machine.targets == 0 && machine.clears == 0 && machine.reads == 0,
                            "incompatible observation never invokes the target");
                    ++rejectionRuns;
                }
                maximum = max(maximum, result.instructions);
                ++runs;
            }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["walletAliasAndAgentSelectors"] = true;
    report["fullPostimagesChecked"] = true;
    report["targetAccountMetas"] = 0;
    report["targetSignerSeeds"] = 0;
    report["liveSlonanaExecution"] = false;
    report["actualBankRollbackProven"] = false;
    report["restartRuns"] = restartChecks(image, maximum);
    report["rejectionRestartRuns"] = rejectionRestarts(image, maximum);
    report["detailRestartRuns"] = detailRestarts(image, maximum, capabilityRestartRuns, capabilityMaximum);
    maximum = max(maximum, capabilityMaximum);
    report["capabilityRuns"] = capabilityRuns;
    report["rejectionRuns"] = rejectionRuns;
    report["capabilityRestartRuns"] = capabilityRestartRuns;
    report["capabilityMaximumVmInstructions"] = capabilityMaximum;
    report["probeInstructionCeiling"] = 250_000;
    report["capabilityInstructionCeiling"] = 500_000;
    report["maximum_vm_instructions"] = maximum;
    return report;
}

private size_t detailRestarts(ref ElfImage image, ref ulong maximum,
        ref size_t capabilityRuns, ref ulong capabilityMaximum)
{
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (variant; 0 .. 3)
            foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
                foreach (fails; [false, true])
                {
                    auto list = probeFixture(1, kind);
                    auto listCase = ProbeCase("parent list", list, terminalExpected(list, indexReply()),
                            0, 107, indexReply());
                    auto listed = checked(image, form(listCase, variant), fill, maximum);
                    auto initial = detailFixture(3, kind);
                    const at = list.offsets[2];
                    initial.bytes[initial.offsets[1] .. initial.offsets[1] + 1536] = listed.input[at .. at + 1536];
                    auto prepare = ProbeCase("detail prepare", initial, preparedExpected(initial), 0, 108);
                    auto prepared = checked(image, form(prepare, variant), fill, maximum);
                    auto next = detailFixture(4, kind);
                    reload(next, initial, prepared.input);
                    auto reply = cast(ubyte[]) capabilitySamples()[0].json.dup;
                    auto run = ProbeCase("detail run", next,
                            fails ? next.bytes.dup
                            : terminalExpected(next, reply, 109), fails ? 408 : 0,
                            109, reply, fails ? Fault.target : Fault.none);
                    auto executed = checked(image, form(run, variant), fill, maximum);
                    if (!fails)
                    {
                        const admitted = inventoryRestart(image, next, executed.input,
                                fill, variant, capabilityMaximum);
                        capabilityRuns += admitted;
                    }
                    auto timeout = detailFixture(5, kind);
                    reload(timeout, next, executed.input);
                    if (!fails)
                        writeLE(timeout.bytes, timeout.instruction + 20, 2, 8);
                    auto finish = ProbeCase("detail timeout/replay", timeout,
                            fails ? terminalExpected(timeout, null, 1001) : timeout.bytes.dup,
                            fails ? 0 : 820, 1001);
                    checked(image, form(finish, variant), fill, maximum);
                    runs += 4;
                }
    return runs;
}

private size_t inventoryRestart(ref ElfImage image, ref const ProbeFixture detail,
        const(ubyte)[] committed, ubyte fill, uint variant, ref ulong maximum)
{
    const sample = capabilitySamples()[0];
    auto initial = capabilityFixture(sample.json, 0, null, detail.kind);
    foreach (destination, source; [1, 2])
    {
        const at = initial.offsets[destination == 0 ? 1 : 3];
        const prior = detail.offsets[source];
        initial.bytes[at .. at + 1536] = committed[prior .. prior + 1536];
    }
    auto admission = ProbeCase("inventory admission", initial, capabilityExpected(initial, sample), 0, 110);
    auto admitted = checked(image, form(admission, variant), fill, maximum);
    const at = initial.offsets[2];
    auto replay = capabilityFixture(sample.json, probeRent, admitted.input[at .. at + 1536], detail
            .kind);
    auto repeated = ProbeCase("immutable inventory replay", replay, replay.bytes.dup, 841, 111);
    checked(image, form(repeated, variant), fill, maximum);
    return 2;
}

private VmResult checked(ref ElfImage image, ProbeCase test, ubyte fill, ref ulong maximum)
{
    auto machine = new Machine(test);
    auto result = execute(image, test.input.bytes, true, fill,
            test.input.capability ? 500_000 : 250_000, &machine.syscall, true);
    enforce(result.status == test.status, "restart " ~ test.name ~ ": status " ~ to!string(result
            .status));
    enforce(result.input == test.expected, "restart " ~ test.name ~ ": account postimage");
    enforce(result.calls == 0, "restart: no publication");
    if (test.input.capability)
        enforce(machine.targets == 0 && machine.clears == 0 && machine.reads == 0,
                "inventory restart never invokes advertised tools");
    if (test.input.rejection)
        enforce(machine.targets == 0 && machine.clears == 0 && machine.reads == 0,
                "incompatible restart never invokes advertised tools");
    maximum = max(maximum, result.instructions);
    return result;
}

private void reload(ref ProbeFixture destination, ref const ProbeFixture prior, const(ubyte)[] committed)
{
    foreach (role; 0 .. 3)
    {
        const old = prior.offsets[role], at = destination.offsets[role];
        const length = cast(size_t) readLE(committed, old - 8, 8);
        enforce(readLE(destination.bytes, at - 8, 8) == length, "restart allocation shape");
        destination.bytes[at - 88 .. at + length] = committed[old - 88 .. old + length];
    }
}

private size_t rejectionRestarts(ref ElfImage image, ref ulong maximum)
{
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (variant; 0 .. 3)
            foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
            {
                auto first = rejectionCases()[0];
                const rejected = checked(image, form(first, variant), fill, maximum);
                auto next = afterRejection(first.input, rejected.input, kind);
                auto expected = nextProbeExpected(next);
                auto nextCase = ProbeCase("next queued target after incompatibility", next, expected, 0, 107);
                const prepared = checked(image, form(nextCase, variant), fill, maximum);
                auto run = probeFixture(1, kind);
                run.nonce = 2;
                reload(run, next, prepared.input);
                run.bytes[run.offsets[3] - 80 .. run.offsets[3] - 48] =
                    next.bytes[next.offsets[3] - 80 .. next.offsets[3] - 48];
                writeLE(run.bytes, run.instruction + 12, 4, 8);
                auto reply = indexReply();
                auto terminal = terminalExpected(run, reply, 108);
                auto execute = ProbeCase("run next queued target", run, terminal, 0, 108, reply);
                checked(image, form(execute, variant), fill, maximum);
                runs += 3;
            }
    return runs;
}

private size_t restartChecks(ref ElfImage image, ref ulong maximum)
{
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (variant; 0 .. 3)
            foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
                foreach (fails; [false, true])
                {
                    auto initial = probeFixture(0, kind);
                    auto preparation = form(ProbeCase("prepare", initial, preparedExpected(initial), 0, 106), variant);
                    auto prepared = checked(image, preparation, fill, maximum);
                    auto next = probeFixture(1, kind);
                    reload(next, initial, prepared.input);
                    auto reply = cast(ubyte[]) "{\"tools\":[]}".dup;
                    auto execution = ProbeCase("run", next,
                            fails ? next.bytes.dup
                            : terminalExpected(next, reply), fails ? 408 : 0,
                            107, reply, fails ? Fault.target : Fault.none);
                    auto executed = checked(image, form(execution, variant), fill, maximum);
                    auto timeout = probeFixture(2, kind);
                    reload(timeout, next, executed.input);
                    if (!fails)
                    {
                        writeLE(timeout.bytes, timeout.instruction + 12, 4, 8);
                        writeLE(timeout.bytes, timeout.instruction + 20, 2, 8);
                    }
                    auto recovery = ProbeCase("timeout or terminal replay", timeout,
                            fails ? terminalExpected(timeout, null, 1001) : timeout.bytes.dup,
                            fails ? 0 : 820, 1001);
                    checked(image, form(recovery, variant), fill, maximum);
                    runs += 3;
                }
    return runs;
}
