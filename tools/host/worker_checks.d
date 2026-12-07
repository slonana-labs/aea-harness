/// Compiled worker adapter against independent fixtures. Its kernel calls run the
/// compiled kernel; bank privilege checks and rollback are not emulated.
module host.worker_checks;

import host.creation_checks : harnessImports;
import host.elf;
import host.kernel_checks : kernelImports;
import host.mcp_fixtures : agentEnvelope;
import host.vm;
import host.worker_fixtures;
import std.algorithm : max;
import std.array : join;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

private ubyte[][] slices(const(ulong)[] args, MemoryAccess memory)
{
    const count = cast(size_t) args[1];
    const descriptors = memory(args[0], count * 16, false);
    ubyte[][] parts;
    foreach (i; 0 .. count)
    {
        const length = cast(size_t) readLE(descriptors, i * 16 + 8, 8);
        parts ~= length ? memory(readLE(descriptors, i * 16, 8), length, false) : null;
    }
    return parts;
}

private ulong sha256(const(ulong)[] args, MemoryAccess memory)
{
    SHA256 digest;
    digest.start();
    foreach (part; slices(args, memory))
        digest.put(part);
    memory(args[2], 32, true)[] = digest.finish()[];
    return 0;
}

private ulong sysvar(string name, const(ulong)[] args, MemoryAccess memory, ref const WorkerCase test)
{
    const clock = name == "sol_get_clock_sysvar";
    auto output = memory(args[0], clock ? 40 : 17, true);
    output[] = 0;
    writeLE(output, 0, clock ? test.slot : 1, 8);
    if (!clock)
        writeLE(output, 8, test.fault == WorkerFault.threshold ? 0 : 0x4000000000000000UL, 8);
    return test.fault == (clock ? WorkerFault.clock : WorkerFault.rent) ? 7 : 0;
}

/// A table keyed by the seeds, standing in for curve arithmetic.
private ulong address(string name, const(ulong)[] args, MemoryAccess memory, ref const WorkerCase test)
{
    const find = name == "sol_try_find_program_address";
    const seeds = slices(args, memory);
    const program = memory(args[2], 32, false);
    const domain = cast(const(char)[]) seeds[0];
    const ownSeeds = seeds.length == (find ? 2 : 3) && seeds[1] == filled(agentKey)
        && program == filled(harnessKey);
    ubyte key = strangerKey, bump;
    if (domain == "aea-h2-vault" && ownSeeds && find)
    {
        key = test.fault == WorkerFault.vaultAddress ? strangerKey : treasuryKey;
        bump = vaultBump;
    }
    else if (domain == "aea-h2-worker" && ownSeeds && (find || seeds[2] == [workerBump]))
    {
        const fault = find ? WorkerFault.workerAddress : WorkerFault.signerAddress;
        key = test.fault == fault ? strangerKey : workerKey;
        bump = workerBump;
    }
    else if (domain == "aea-k1-job\0\0\0\0\0\0" && find && seeds.length == 3
            && seeds[1] == filled(customerKey) && seeds[2] == little(7) && program == filled(kernelKey))
    {
        key = test.fault == WorkerFault.jobAddress ? strangerKey : jobKey;
        bump = jobBump;
    }
    memory(args[3], 32, true)[] = key;
    if (find)
        memory(args[4], 1, true)[0] = bump;
    return find && test.fault == WorkerFault.find ? 7 : 0;
}

private struct Forwarded
{
    ulong balancePointer, dataPointer;
    size_t length, offset;
    bool writable;
}

private void tamper(ref const WorkerCase test, ubyte[] envelope)
{
    const fixture = test.input;
    const job = fixture.offsets[fixture.job], treasury = fixture.offsets[fixture.treasury];
    void move(size_t from, size_t to)
    {
        writeLE(envelope, from - 16, readLE(envelope, from - 16, 8) - 1, 8);
        writeLE(envelope, to - 16, readLE(envelope, to - 16, 8) + 1, 8);
    }

    switch (test.fault)
    {
    case WorkerFault.creditsWorker:
        envelope[fixture.offsets[fixture.worker] - 16]++;
        break;
    case WorkerFault.editsDeployment:
        envelope[fixture.offsets[4] + 44] ^= 1;
        break;
    case WorkerFault.editsCore:
        envelope[fixture.offsets[0] + 344] ^= 1;
        break;
    case WorkerFault.growsJob:
        writeLE(envelope, job - 8, 1288, 8);
        break;
    case WorkerFault.paysEarly:
        move(job, treasury);
        break;
    case WorkerFault.underpays:
        move(treasury, job);
        break;
    case WorkerFault.backdates:
        writeLE(envelope, job + 384 + test.faultAt * 8, test.slot - 1, 8);
        break;
    case WorkerFault.rewritesResult:
        envelope[job + 808 + 35] ^= 1;
        break;
    default:
        break;
    }
}

private struct Run
{
    ulong status, instructions, kernelInstructions;
    size_t kernelCalls;
    ubyte[] postimage;
}

private Run run(ref ElfImage harness, ref ElfImage kernel, ref const WorkerCase test,
        const(ubyte)[] input, ubyte fill)
{
    Run outcome;
    ulong observe(string name, const(ulong)[] args, MemoryAccess memory)
    {
        switch (name)
        {
        case "sol_sha256":
            return sha256(args, memory);
        case "sol_get_clock_sysvar":
        case "sol_get_rent_sysvar":
            return sysvar(name, args, memory, test);
        case "sol_try_find_program_address":
        case "sol_create_program_address":
            return address(name, args, memory, test);
        default:
            throw new Exception("unexpected syscall " ~ name);
        }
    }

    ulong invoke(const(ulong)[] args, MemoryAccess memory)
    {
        const call = ++outcome.kernelCalls;
        const instruction = memory(args[0], 40, false);
        enforce(memory(readLE(instruction, 0, 8), 32, false) == filled(kernelKey), "CPI target");
        const count = cast(size_t) readLE(instruction, 16, 8);
        enforce(count == (call == 2 ? 1 : 2) && args[2] == count + 1, "CPI account count");
        enforce(args[4] == (call == 1 ? 1 : 0), "only accept carries a program signer");
        if (args[4])
        {
            const signer = memory(args[3], 16, false);
            enforce(slices([readLE(signer, 0, 8), readLE(signer, 8, 8)], memory) == [
                cast(ubyte[]) "aea-h2-worker".dup, filled(agentKey), [workerBump]
            ], "worker signer seeds");
        }
        if (test.fault == WorkerFault.calleeFails && call == test.faultAt)
            return 77;
        const metas = memory(readLE(instruction, 8, 8), count * 16, false);
        const infos = memory(args[1], (count + 1) * 56, false);
        enforce(memory(readLE(infos, count * 56, 8), 32, false) == filled(kernelKey),
                "kernel program account is forwarded last");
        const ubyte[2][3] counterparty = [[workerKey, 1], [0, 0], [treasuryKey, 2]];
        auto envelope = little(count);
        Forwarded[] forwarded;
        foreach (i; 0 .. count)
        {
            const key = memory(readLE(metas, i * 16, 8), 32, false);
            const ubyte flags = cast(ubyte)(metas[i * 16 + 9] | metas[i * 16 + 8] << 1);
            const ubyte[2] own = [jobKey, 2];
            const ubyte[2] wanted = i == 0 ? own : counterparty[call - 1];
            enforce(key == filled(wanted[0]) && flags == wanted[1], "forwarded account and privileges");
            const info = infos[i * 56 .. i * 56 + 56];
            enforce(memory(readLE(info, 0, 8), 32, false) == key, "account info follows its meta");
            enforce(!(flags & 2) || info[49] == 1, "no write escalation");
            const length = cast(size_t) readLE(info, 16, 8);
            auto record = new ubyte[96 + length + 10_240 + (8 - length % 8) % 8];
            record[0] = 255;
            record[1] = flags & 1;
            record[2] = flags >> 1;
            record[3] = info[50];
            record[8 .. 40] = key;
            record[40 .. 72] = memory(readLE(info, 32, 8), 32, false);
            record[72 .. 80] = memory(readLE(info, 8, 8), 8, false);
            writeLE(record, 80, length, 8);
            if (length)
                record[88 .. 88 + length] = memory(readLE(info, 24, 8), length, false);
            forwarded ~= Forwarded(readLE(info, 8, 8), readLE(info, 24, 8), length,
                    envelope.length + 88, (flags & 2) != 0);
            envelope ~= record;
        }
        const wire = memory(readLE(instruction, 24, 8), cast(size_t) readLE(instruction, 32, 8), false);
        envelope ~= little(wire.length) ~ wire ~ filled(kernelKey);
        const result = execute(kernel, envelope, true, fill, 400_000, &observe);
        outcome.kernelInstructions = max(outcome.kernelInstructions, result.instructions);
        if (result.status != 0)
            return result.status;
        enforce(result.input.length == envelope.length && result.calls == 0, "kernel postimage shape");
        ulong before, after;
        foreach (account; forwarded)
        {
            const at = account.offset, end = at + account.length;
            enforce(result.input[at - 88 .. at - 16] == envelope[at - 88 .. at - 16]
                    && result.input[at - 8 .. at] == envelope[at - 8 .. at], "kernel kept account identity");
            enforce(account.writable || result.input[at - 16 .. end] == envelope[at - 16 .. end],
                    "kernel left readonly accounts alone");
            before += readLE(envelope, at - 16, 8);
            after += readLE(result.input, at - 16, 8);
            memory(account.balancePointer, 8, true)[] = result.input[at - 16 .. at - 8];
            if (account.length)
                memory(account.dataPointer, account.length, true)[] = result.input[at .. end];
        }
        enforce(before == after, "kernel conserved lamports");
        if (call == test.faultAt)
            tamper(test, memory(inputBase, test.input.bytes.length, true));
        return 0;
    }

    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        return name == "sol_invoke_signed_c" ? invoke(args, memory) : observe(name, args, memory);
    }

    const result = execute(harness, input, true, fill, 4_000_000, &syscall);
    enforce(result.calls == 0 && result.output.length == 0, "no return data");
    outcome.status = result.status;
    outcome.instructions = result.instructions;
    outcome.postimage = result.input.dup;
    return outcome;
}

private struct Evaluation
{
    JSONValue report;
    string[] failures;
}

/// Every case against one harness build. A quick pass uses one stack fill and one selector.
private Evaluation evaluate(string harnessPath, bool quick)
{
    const elf = cast(ubyte[]) read("build/sbf/kernel.so");
    auto harness = inspectElf(cast(ubyte[]) read(harnessPath), harnessImports.dup);
    auto kernel = inspectElf(elf, kernelImports.dup);
    const cases = workerCases(elf);
    Evaluation result;
    size_t runs, rejections, afterKernelCall;
    ulong prepareMaximum, executeMaximum, kernelMaximum;
    foreach (fill; quick ? [cast(ubyte) 0] : [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; quick ? [false] : [false, true])
            foreach (ref test; cases)
            {
                const at = test.input.instruction;
                const input = agent ? agentEnvelope(test.input.bytes, at) : test.input.bytes;
                const where = test.name ~ (agent ? " (agent selector)" : "") ~ ": ";
                Run outcome;
                ++runs;
                try
                    outcome = run(harness, kernel, test, input, fill);
                catch (Exception error)
                {
                    result.failures ~= where ~ error.msg;
                    continue;
                }
                if (outcome.status != test.status)
                    result.failures ~= where ~ "status " ~ outcome.status.to!string ~ ", expected "
                        ~ test.status.to!string;
                else if (outcome.kernelCalls != test.kernelCalls)
                    result.failures ~= where ~ outcome.kernelCalls.to!string ~ " kernel calls";
                else if (test.expected !is null && outcome.postimage != (agent
                        ? agentEnvelope(test.expected, at) : test.expected))
                    result.failures ~= where ~ "postimage differs";
                rejections += test.status != 0;
                afterKernelCall += test.expected is null;
                if (test.input.preparing)
                    prepareMaximum = max(prepareMaximum, outcome.instructions);
                else
                    executeMaximum = max(executeMaximum, outcome.instructions);
                kernelMaximum = max(kernelMaximum, outcome.kernelInstructions);
            }
    auto report = parseJSON("{}");
    report["cases"] = cases.length;
    report["runs"] = runs;
    report["rejectionRuns"] = rejections;
    report["rejectionsAfterAKernelCall"] = afterKernelCall;
    report["walletAndAgentSelectors"] = true;
    report["maximumPrepareInstructions"] = prepareMaximum;
    report["maximumExecuteInstructions"] = executeMaximum;
    report["maximumKernelInstructions"] = kernelMaximum;
    report["kernelCallsRunTheCompiledKernel"] = true;
    report["exactStatusPerRejection"] = true;
    report["fullPostimagesChecked"] = true;
    report["addressDerivationIsATable"] = true;
    report["bankPrivilegeChecksEmulated"] = false;
    report["actualBankRollbackProven"] = false;
    report["liveSlonanaExecution"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    result.report = report;
    return result;
}

JSONValue workerChecks()
{
    const result = evaluate("build/sbf/harness.so", false);
    enforce(result.failures.length == 0, result.failures.join("\n"));
    return result.report;
}

/// The cases a given harness build gets wrong. Empty for a correct build.
string[] workerFailures(string harnessPath)
{
    return evaluate(harnessPath, true).failures.dup;
}
