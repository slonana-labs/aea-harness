/// Public action execution against independent syscall, ABI and full-postimage oracles.
module host.read_action_checks;

import host.capability_fixtures : capabilityAddress, capabilitySeeds;
import host.creation_checks : harnessImports;
import host.elf;
import host.mcp_fixtures : agentEnvelope;
import host.read_action_fixtures;
import host.tool_fixtures;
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
    hash,
    clear,
    callee,
    producer,
    result,
    code,
    core,
    action,
    capability,
    length,
    owner,
    balance
}

package(host) class Machine
{
    ReadFixture f;
    Fault fault;
    ulong slot;
    size_t failHash, hashes, invokes, clears, finds;
    ubyte[] returned;

    this(ReadFixture fixture, ulong now, Fault mode, size_t failure)
    {
        f = fixture;
        slot = now;
        fault = mode;
        failHash = failure;
        returned = f.tool.reply.dup;
    }

    private ulong hash(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3, "three hash slices");
        if (++hashes == failHash && fault == Fault.hash)
            return 7;
        const slices = memory(args[0], 48, false);
        SHA256 digest;
        digest.start();
        foreach (i; 0 .. 3)
        {
            const length = readLE(slices, i * 16 + 8, 8);
            if (length)
                digest.put(memory(readLE(slices, i * 16, 8), length, false));
        }
        memory(args[2], 32, true)[] = digest.finish()[];
        return 0;
    }

    private ulong find(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(args[1] == 3 && memory(args[2], 32, false) == f.bytes[$ - 32 .. $], "canonical capability program");
        const records = memory(args[0], 48, false);
        const selecting = readLE(records, 8, 8) == 15;
        import host.oracle_consume_fixtures : decisionPda;
        import host.creation_fixtures : address;

        const seeds = selecting ? [
            (cast(const(ubyte)[]) "aea-h2-decision").dup,
            address(0), little(1)
        ] : capabilitySeeds(false);
        foreach (i, seed; seeds)
        {
            enforce(readLE(records, i * 16 + 8, 8) == seed.length, "seed size");
            enforce(memory(readLE(records, i * 16, 8), seed.length, false) == seed, "exact capability seed");
        }
        ++finds;
        if (fault == Fault.find && (failHash == 0 || finds == failHash))
            return 7;
        memory(args[3], 32, true)[] = selecting ? decisionPda(1) : capabilityAddress();
        memory(args[4], 1, true)[0] = 255;
        return 0;
    }

    private void info(const(ubyte)[] record, size_t index)
    {
        const at = f.offsets[index];
        enforce(readLE(record, 0, 8) == inputBase + at - 80, "exact CPI key pointer");
        enforce(readLE(record, 8, 8) == inputBase + at - 16, "exact CPI balance pointer");
        enforce(readLE(record, 16, 8) == readLE(f.bytes, at - 8, 8), "exact CPI length");
        enforce(readLE(record, 24, 8) == inputBase + at, "exact CPI data pointer");
        enforce(readLE(record, 32, 8) == inputBase + at - 48, "exact CPI owner pointer");
        enforce(readLE(record, 40, 8) == 0, "rent epoch");
        enforce(record[48 .. 56] == [0, 0, cast(ubyte)(index == 3), 0, 0, 0, 0, 0], "readonly nonsigner infos");
    }

    private ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        enforce(clears == 1 && returned.length == 0, "stale result cleared before CPI");
        enforce(args[3] == 0 && args[4] == 0, "no signer seeds");
        const count = f.tool.snapshot[11];
        enforce(args[2] == count + 1, "only callee infos plus target; omit controller and custody");
        const infos = memory(args[1], args[2] * 56, false);
        foreach (i; 0 .. count)
            info(infos[i * 56 .. i * 56 + 56], i + 5);
        info(infos[count * 56 .. count * 56 + 56], 3);
        const ix = memory(args[0], 40, false);
        enforce(memory(readLE(ix, 0, 8), 32, false) == f.tool.accounts.keys[0], "exact target");
        enforce(readLE(ix, 16, 8) == count, "exact meta count");
        enforce(readLE(ix, 32, 8) == f.tool.arguments.length, "exact instruction size");
        const instruction = memory(readLE(ix, 24, 8), f.tool.arguments.length, false);
        enforce(instruction == f.tool.arguments, "exact instruction bytes");
        const metas = count ? memory(readLE(ix, 8, 8), count * 16, false) : null;
        foreach (i; 0 .. count)
        {
            enforce(memory(readLE(metas, i * 16, 8), 32, false) == f.tool.accounts
                    .keys[f.tool.inputIndex + i], "ordered meta key");
            enforce(metas[i * 16 + 8 .. i * 16 + 16] == new ubyte[8], "zero authority meta");
        }
        ++invokes;
        if (fault == Fault.callee)
            return 77;
        returned = f.tool.reply.dup;
        if (fault == Fault.result)
            returned[0] ^= 1;
        const at = mutation();
        if (at)
            memory(inputBase + at, 1, true)[0] ^= 1;
        return 0;
    }

    size_t mutation()
    {
        switch (fault)
        {
        case Fault.code:
            return f.offsets[f.tool.inputIndex == 2 ? 4 : 3] + 100;
        case Fault.core:
            return f.offsets[0] + 216;
        case Fault.action:
            return f.offsets[1] + 352;
        case Fault.capability:
            return f.offsets[2] + 512;
        case Fault.length:
            return f.offsets[0] - 8;
        case Fault.owner:
            return f.offsets[0] - 48;
        case Fault.balance:
            return f.offsets[0] - 16;
        default:
            return 0;
        }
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
            if (fault == Fault.clock)
                return 7;
            memory(args[0], 40, true)[] = little(slot) ~ new ubyte[32];
            return 0;
        case "sol_set_return_data":
            enforce(args[0] == 0 && args[1] == 0, "only clear; actions publish no reply");
            ++clears;
            returned = null;
            return fault == Fault.clear ? 7 : 0;
        case "sol_get_return_data":
            enforce(invokes == 1 && args[1] == 1024, "bounded fresh result");
            if (returned.length)
            {
                memory(args[0], returned.length, true)[] = returned;
                memory(args[2], 32, true)[] = f.tool.accounts.keys[0];
                if (fault == Fault.producer)
                    memory(args[2], 1, true)[0] ^= 1;
            }
            return returned.length;
        case "sol_invoke_signed_c":
            return invoke(args, memory);
        default:
            throw new Exception("unexpected syscall " ~ name);
        }
    }
}

private class Suite
{
    ElfImage image;
    size_t runs, lifecycles;
    ulong maximum;
    size_t lastHashes;

    this()
    {
        image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    }

    VmResult run(string label, ReadFixture f, const(ubyte)[] expected, ulong status,
            ubyte fill, ulong slot, Fault fault = Fault.none, size_t failHash = 0)
    {
        auto machine = new Machine(f, slot, fault, failHash);
        VmResult result;
        try
        {
            result = execute(image, f.bytes, true, fill, 500_000, &machine.syscall, true);
        }
        catch (Exception e)
        {
            throw new Exception(label ~ ": " ~ e.msg);
        }
        enforce(result.status == status, label ~ ": status " ~ to!string(
                result.status) ~ " expected " ~ to!string(status));
        auto postimage = expected.dup;
        if (machine.invokes && machine.mutation())
            postimage[machine.mutation()] ^= 1;
        enforce(result.input == postimage, label ~ ": full durable postimage");
        enforce(machine.invokes <= 1, label ~ ": no retries inside transaction");
        maximum = max(maximum, result.instructions);
        lastHashes = machine.hashes;
        ++runs;
        return result;
    }
}

private ReadFixture agentForm(ReadFixture f, bool agent)
{
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
    return f;
}

private void lifecycle(Suite suite, ToolFixture tool, bool agent, ubyte fill)
{
    auto prepared = prepareFixture(tool);
    const expected = preparedExpected(prepared);
    prepared = agentForm(prepared, agent);
    const firstExpected = agent ? agentEnvelope(expected, prepared.instruction) : expected;
    const first = suite.run("prepare", prepared, firstExpected, 0, fill, 110);
    auto execute = executeFixture(prepared, first.input);
    const completed = completedExpected(execute);
    execute = agentForm(execute, agent);
    const second = suite.run("execute after reload", execute, agent ? agentEnvelope(completed, execute
            .instruction) : completed, 0, fill, 111);
    auto replay = execute;
    replay.bytes = second.input.dup;
    suite.run("execution replay", replay, replay.bytes, 883, fill, 111);
    auto archive = maintenanceFixture(execute, second.input, 15);
    const archived = archivedExpected(archive);
    archive = agentForm(archive, agent);
    suite.run("archive exact terminal receipt", archive, agent ? agentEnvelope(archived, archive
            .instruction) : archived, 0, fill, 112);
    ++suite.lifecycles;
}

private void failures(Suite suite, ubyte fill)
{
    auto prepare = prepareFixture(toolFixture());
    auto prepared = suite.run("prepare fault baseline", prepare, preparedExpected(prepare), 0, fill, 110);
    const preparationHashes = suite.lastHashes;
    foreach (fault; [Fault.clock, Fault.find])
    {
        const status = fault == Fault.clock ? 884 : 885;
        suite.run("prepare syscall failure", prepare, prepare.bytes, status, fill, 110, fault);
    }
    foreach (i; 1 .. preparationHashes + 1)
    {
        const status = i <= 2 ? 887 : i == 3 ? 805 : 667;
        suite.run("prepare SHA failure " ~ to!string(i), prepare, prepare.bytes, status, fill, 110, Fault
                .hash, i);
    }
    auto execute = executeFixture(prepare, prepared.input);
    suite.run("execute fault baseline", execute, completedExpected(execute), 0, fill, 111);
    const executionHashes = suite.lastHashes;
    foreach (fault; [Fault.clear, Fault.callee, Fault.producer, Fault.result, Fault.code])
    {
        const status = fault == Fault.clear ? 867 : fault == Fault.callee ? 408 : fault == Fault
            .producer ? 869 : fault == Fault.result ? 888 : 861;
        suite.run("execution transport/verifier failure " ~ to!string(fault), execute, execute
                .bytes, status, fill, 111, fault);
    }
    foreach (fault; [
        Fault.core, Fault.action, Fault.capability, Fault.length, Fault.owner, Fault.balance
    ])
    {
        const status = fault == Fault.length ? 800 : 889;
        suite.run("protected source mutation " ~ to!string(fault), execute, execute.bytes, status, fill, 111, fault);
    }
    foreach (i; 1 .. executionHashes + 1)
    {
        const status = i == 1 ? 667 : i <= 6 ? 887 : i <= 8 ? 805 : i <= 11 ? 889 : 887;
        suite.run("execute SHA failure " ~ to!string(i), execute, execute.bytes, status, fill, 111, Fault
                .hash, i);
    }
    foreach (slot; [110UL, 121UL])
        suite.run("outside execution interval", execute, execute.bytes, 664, fill, slot);
    auto unsigned = prepareFixture(toolFixture());
    unsigned.bytes[unsigned.offsets[7] - 87] = 0;
    suite.run("missing controller signature", unsigned, unsigned.bytes, 881, fill, 110);
    auto stale = prepareFixture(toolFixture());
    writeLE(stale.bytes, stale.instruction + 4, 1, 8);
    suite.run("stale proposal", stale, stale.bytes, 883, fill, 110);
    auto substituted = prepareFixture(toolFixture());
    substituted.bytes[substituted.offsets[4] - 80] ^= 1;
    suite.run("wrong inventory PDA", substituted, substituted.bytes, 885, fill, 110);
    auto wrong = prepareFixture(toolFixture());
    wrong.bytes[wrong.offsets[7] - 80] ^= 1;
    suite.run("wrong controller", wrong, wrong.bytes, 882, fill, 110);
    auto paused = prepareFixture(toolFixture());
    paused.bytes[paused.offsets[0] + 208] = 0;
    suite.run("paused admission", paused, paused.bytes, 666, fill, 110);
}

private void expiry(Suite suite, ubyte fill)
{
    auto prepare = prepareFixture(toolFixture());
    const first = suite.run("prepare before expiry", prepare, preparedExpected(prepare), 0, fill, 110);
    auto expire = maintenanceFixture(prepare, first.input, 7);
    auto expected = expire.bytes.dup;
    const c = expire.offsets[0], a = expire.offsets[1], j = a + 64;
    writeLE(expected, c + 20, 4, 8);
    expected[c + 210] = 2;
    writeLE(expected, a + 20, 3, 8);
    writeLE(expected, j + 20, 3, 8);
    expected[j + 64] = 2;
    expected[j + 272] = 2;
    writeLE(expected, j + 280, 121, 8);
    suite.run("deadline is inclusive", expire, expire.bytes, 507, fill, 120);
    const terminal = suite.run("unresolved expiry", expire, expected, 0, fill, 121);
    auto archive = maintenanceFixture(expire, terminal.input, 15);
    suite.run("archive zero-exposure expiry", archive, archivedExpected(archive), 0, fill, 122);
}

private void bindings(Suite suite, ubyte fill)
{
    foreach (role; [0, 1, 2, 3, 4, 5, 7])
    {
        auto f = prepareFixture(toolFixture());
        f.bytes[f.offsets[role] - 86] ^= 1;
        suite.run("wrong preparation privileges", f, f.bytes, 881, fill, 110);
    }
    foreach (role; [0, 1, 4])
    {
        auto f = prepareFixture(toolFixture());
        f.bytes[f.offsets[role] - 48] ^= 1;
        suite.run("wrong preparation owner", f, f.bytes, 881, fill, 110);
    }
    auto f = prepareFixture(toolFixture());
    f.bytes[f.offsets[4] + 464] ^= 1;
    suite.run("forged capability schema digest", f, f.bytes, 887, fill, 110);
    foreach (at; [1, 2, 70, 71])
    {
        auto invalid = prepareFixture(toolFixture());
        invalid.bytes[invalid.instruction + at] = 255;
        suite.run("malformed proposal", invalid, invalid.bytes, 880, fill, 110);
    }
    auto prepare = prepareFixture(toolFixture(1));
    const first = suite.run("prepare account bindings", prepare, preparedExpected(prepare), 0, fill, 110);
    foreach (role; [0, 1, 2, 3, 4, 5])
    {
        auto execute = executeFixture(prepare, first.input);
        execute.bytes[execute.offsets[role] - 86] ^= 1;
        suite.run("wrong execution privileges", execute, execute.bytes, 881, fill, 111);
    }
    auto changed = executeFixture(prepare, first.input);
    changed.bytes[changed.offsets[5] - 80] ^= 1;
    suite.run("substituted execution role", changed, changed.bytes, 881, fill, 111);
    auto paused = executeFixture(prepare, first.input);
    paused.bytes[paused.offsets[0] + 208] = 0;
    suite.run("paused execution", paused, paused.bytes, 666, fill, 111);
}

JSONValue readActionChecks()
{
    auto suite = new Suite;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
            foreach (agent; [false, true])
            {
                foreach (sample; 0 .. 2)
                    lifecycle(suite, toolFixture(sample, kind, agent), agent, fill);
                foreach (literal; [false, true])
                {
                    const schema = accountSample(4, literal);
                    lifecycle(suite, toolFixtureWith(schema, null, kind, agent), agent, fill);
                }
            }
        failures(suite, fill);
        expiry(suite, fill);
        bindings(suite, fill);
    }
    auto report = parseJSON("{}");
    report["runs"] = suite.runs;
    report["restartLifecycles"] = suite.lifecycles;
    report["maximum_vm_instructions"] = suite.maximum;
    report["instructionCeiling"] = 500_000;
    report["stackFill"] = JSONValue([0, 165]);
    report["fullPostimagesChecked"] = true;
    report["minimumAccountInfosChecked"] = true;
    report["publicActionAdmissionImplemented"] = true;
    report["liveSlonanaExecution"] = false;
    return report;
}
