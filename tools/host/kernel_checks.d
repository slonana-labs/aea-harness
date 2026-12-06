/// Execute the public kernel ELF against independent record and address vectors.
module host.kernel_checks;

import host.elf;
import host.vm;
import host.job_fixtures;
import std.algorithm : max;
import std.digest : fromHexString;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.functional : toDelegate;
import std.json : JSONValue, parseJSON;

enum string[] kernelImports = [
    "sol_set_return_data", "sol_sha256", "sol_try_find_program_address", "sol_create_program_address",
    "sol_get_clock_sysvar", "sol_get_rent_sysvar", "sol_invoke_signed_c"
];
// Offline solana find-program-derived-address: program [6;32], customer [2;32],
// zero-padded 16-byte ASCII "aea-k1-job", LE64 nonce 7.
private enum derived = fromHexString("c9a9c7d15debfddf8e0b742f0e598fb464cba4be2f36c0037d96704dfa001e80");

private ulong observe(string name, const(ulong)[] args, MemoryAccess memory)
{
    enforce(args[1] == 3, "three canonical slices");
    const desc = memory(args[0], 48, false);
    ubyte[] part(size_t i)
    {
        const length = readLE(desc, i * 16 + 8, 8);
        return length ? memory(readLE(desc, i * 16, 8), cast(size_t) length, false) : null;
    }

    if (name == "sol_sha256")
    {
        SHA256 hash;
        hash.start();
        foreach (i; 0 .. 3)
            hash.put(part(i));
        memory(args[2], 32, true)[] = hash.finish()[];
        return 0;
    }
    enforce(name == "sol_try_find_program_address", "kernel syscall");
    enforce(part(0) == cast(const(ubyte)[]) "aea-k1-job\0\0\0\0\0\0", "kernel PDA domain");
    const customer = part(1);
    enforce(customer.length == 32 && part(2) == little(7), "customer and nonce dimensions");
    foreach (value; customer)
        enforce(value == 2, "customer seed");
    foreach (value; memory(args[2], 32, false))
        enforce(value == 6, "invocation id");
    memory(args[3], 32, true)[] = derived[];
    memory(args[4], 1, true)[0] = 254;
    return 0;
}

private ulong fnv(string name)
{
    ulong hash = 0xcbf29ce484222325;
    foreach (ch; name)
        hash = (hash ^ ch) * 0x100000001b3;
    return hash;
}

private size_t discoveryChecks(ref ElfImage image)
{
    size_t runs;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (op; [0, 8, 9, 10])
        {
            auto wire = op ? little(0xf3ffb0ee861dbad8UL) ~ cast(ubyte) op : little(0xf36aea2738a2b315UL);
            auto envelope = little(0) ~ little(wire.length) ~ wire ~ new ubyte[32];
            const result = execute(image, envelope, false, fill);
            enforce(result.input == envelope && (result.status == 0) == (op != 10),
                    "accountless kernel discovery disposition");
            if (op != 10)
            {
                enforce(result.calls == 1, "one description");
                const doc = parseJSON(cast(const(char)[]) result.output);
                const entries = doc["tools"].array;
                enforce(doc["name"].str == "aea_job_v1" && entries.length == (op ? 1 : 10),
                        "kernel catalog identity and size");
                enforce(entries[0]["n"].str == (op == 9 ? "job_result" : "job_status"),
                        "kernel descriptor selector binding");
                if (op)
                    enforce(entries[0]["p"]["job_r"].str == "pubkey", "readonly job account");
            }
            else
                enforce(result.calls == 0, "unknown detail cannot publish");
            ++runs;
        }
    return runs;
}

private ubyte[] recordAt(ubyte phase)
{
    auto record = jobRecord(phase, true);
    record[28 .. 60] = derived[];
    bindJobTerms(record);
    return record;
}

private struct Action
{
    ubyte opcode, actor;
    ulong slot;
    string name;
}

private ulong checkStep(ref ElfImage image, ref const Action action, const(ubyte)[] start,
        bool agent, ubyte fill, ref ubyte[] next)
{
    const op = action.opcode;
    auto arguments = start[20 .. 28].dup ~ start[224 .. 256];
    if (op == 2)
        arguments ~= little(347, 2) ~ jobOutput(true);
    const prefix = agent ? little(fnv(action.name)) : [op];
    auto wire = prefix ~ cast(ubyte) 1 ~ little(arguments.length, 2) ~ arguments;
    JobCase fixture;
    fixture.record = start.dup;
    fixture.wire = wire;
    auto envelope = jobEnvelope(fixture);
    envelope[16 .. 48] = derived[];
    writeLE(envelope, 80, 2866, 8);
    const recipient = 8 + 96 + 1280 + 10_240;
    if (op != 2)
    {
        auto extra = new ubyte[96 + 10_240];
        extra[0] = 255;
        extra[op == 1 ? 1 : 2] = 1;
        extra[8 .. 40] = action.actor;
        writeLE(extra, 72, 300, 8);
        envelope = envelope[0 .. recipient] ~ extra ~ envelope[recipient .. $];
        writeLE(envelope, 0, 2, 8);
    }
    ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
    {
        if (name == "sol_get_clock_sysvar")
        {
            auto clock = memory(args[0], 40, true);
            clock[] = 0;
            writeLE(clock, 0, action.slot, 8);
            return 0;
        }
        if (name == "sol_get_rent_sysvar")
        {
            auto rent = memory(args[0], 24, true);
            rent[] = 0;
            writeLE(rent, 0, 1, 8);
            rent[15] = 0x40;
            return 0;
        }
        return observe(name, args, memory);
    }

    auto wanted = envelope.dup;
    wanted[96 .. 1376] = recordAt(cast(ubyte)(op + 1));
    if (op == 3)
    {
        writeLE(wanted, 80, 2816, 8);
        writeLE(wanted, recipient + 72, 350, 8);
    }
    const response = execute(image, envelope, true, fill, 200_000, &syscall);
    enforce(response.status == 0 && response.input == wanted && response.calls == 0,
            "complete " ~ action.name ~ " postimage");
    next = response.input[96 .. 1376].dup;
    const replay = execute(image, response.input, true, fill, 200_000, &syscall);
    enforce(replay.status != 0 && replay.input == response.input && replay.calls == 0,
            "replayed " ~ action.name);
    return max(response.instructions, replay.instructions);
}

private ulong paidLifecycles(ref ElfImage image)
{
    ulong maximum;
    foreach (agent; [false, true])
        foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        {
            auto state = recordAt(1);
            foreach (action; [
                Action(1, 3, 110, "job_accept"), Action(2, 0, 140, "job_submit"),
                Action(3, 4, 160, "job_pay")
            ])
            {
                ubyte[] next;
                maximum = max(maximum, checkStep(image, action, state, agent, fill, next));
                state = next;
            }
        }
    return maximum;
}

JSONValue kernelChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/kernel.so"), kernelImports.dup);
    size_t runs;
    ulong maximum;
    foreach (phase; 1 .. 5)
        foreach (op; [8, 9])
            foreach (agent; [false, true])
                foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
                {
                    JobCase fixture;
                    fixture.record = jobRecord(cast(ubyte) phase, true);
                    fixture.record[28 .. 60] = derived[];
                    bindJobTerms(fixture.record);
                    fixture.wire = agent ? little(fnv(op == 8 ? "job_status" : "job_result")) : [
                        cast(ubyte) op
                    ];
                    auto envelope = jobEnvelope(fixture);
                    envelope[10] = 0;
                    envelope[16 .. 48] = derived[];
                    auto result = execute(image, envelope, false, fill, 200_000, toDelegate(&observe));
                    const r = fixture.record;
                    const expected = op == 8 ? [r[9], r[452]] ~ r[20 .. 28] ~ r[360 .. 368]
                        ~ r[384 .. 392] ~ r[400 .. 416] ~ r[224 .. 256] : jobOutput(true);
                    const available = op == 8 || phase >= 3;
                    enforce((result.status == 0) == available, "record disposition");
                    enforce(result.calls == (available ? 1 : 0), "kernel publication count");
                    enforce(result.output == (available ? expected : null), "kernel return bytes");
                    enforce(result.input == envelope, "readonly kernel postimage");
                    maximum = max(maximum, result.instructions);
                    ++runs;
                }
    auto report = parseJSON("{}");
    report["discoveryRuns"] = discoveryChecks(image);
    report["publicReadRuns"] = runs;
    report["transitionRuns"] = 24;
    report["maximumTransitionInstructions"] = paidLifecycles(image);
    report["maximum_vm_instructions"] = maximum;
    report["pdaSyscallModeled"] = true;
    report["liveSlonanaExecution"] = false;
    return report;
}
