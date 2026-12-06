/// Compiled snapshot admission and restart, with independent SHA and byte oracles.
module host.snapshot_checks;

import host.elf;
import host.vm;
import host.snapshot_fixtures;
import std.algorithm : max;
import std.conv : to;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

enum string[] snapshotImports = ["sol_sha256", "sol_set_return_data"];

JSONValue snapshotChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/snapshot_entry.so"), snapshotImports.dup);
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        void check(string name, ubyte[] input, ulong status, const(ubyte)[] expected,
                const(ubyte)[] postimage, size_t failHash = 0)
        {
            size_t hashes;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_sha256" && args[1] == 3, "snapshot SHA ABI");
                auto output = memory(args[2], 32, true);
                if (++hashes == failHash)
                {
                    output[] = 255;
                    return 7;
                }
                auto slices = memory(args[0], 48, false);
                SHA256 digest;
                digest.start();
                foreach (size_t i; 0 .. 3)
                {
                    const size_t length = cast(size_t) readLE(slices, i * 16 + 8, 8);
                    if (length)
                        digest.put(memory(readLE(slices, i * 16, 8), length, false));
                }
                const hash = digest.finish();
                output[] = hash[];
                return 0;
            }

            auto result = execute(image, input, true, fill, 300_000, &syscall);
            enforce(result.status == status, name ~ ": " ~ to!string(result.status) ~ " expected " ~ to!string(
                    status));
            enforce(result.output == expected && result.calls == (status == 0 ? 1 : 0), name ~ ": return bytes");
            enforce(result.input == postimage, name ~ ": complete postimage");
            maximum = max(maximum, result.instructions);
            runs++;
        }

        foreach (test; snapshotCases())
        {
            auto envelope = snapshotEnvelope(0, test.bytes);
            auto expected = test.status == 0 ? snapshotDigest(test.bytes) ~ snapshotId(test.bytes) : null;
            check(test.name, envelope, test.status, expected, envelope);
        }
        foreach (purse; [false, true])
        {
            auto snapshot = snapshotFixture(purse);
            auto envelope = snapshotEnvelope(1, snapshot);
            auto expected = admittedOutput(snapshot);
            auto postimage = envelope.dup;
            postimage[1761 .. 3201] = snapshotRecord(snapshot);
            check("admit and persist full intent", envelope, 0, expected, postimage);
            auto reload = snapshotEnvelope(2, snapshot);
            check("reload and verify intent", reload, 0, expected, reload);
            foreach (size_t failure; [1, 2])
                foreach (mode; [cast(ubyte) 1, cast(ubyte) 2])
                {
                    auto failed = snapshotEnvelope(mode, snapshot);
                    check("hash failure leaves input unchanged", failed, 667, null, failed, failure);
                }
        }
        const snapshot = snapshotFixture();
        foreach (size_t at; 0 .. 1440)
        {
            auto corrupt = snapshotEnvelope(2, snapshot);
            corrupt[1761 + at] ^= 1;
            // All single-byte corruption must fail; exact status depends on which
            // independently bound field was changed. Classify with a VM run below.
            size_t hashes;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_sha256" && args[1] == 3, "restart SHA ABI");
                hashes++;
                SHA256 digest;
                digest.start();
                auto slices = memory(args[0], 48, false);
                foreach (size_t i; 0 .. 3)
                {
                    const size_t length = cast(size_t) readLE(slices, i * 16 + 8, 8);
                    if (length)
                        digest.put(memory(readLE(slices, i * 16, 8), length, false));
                }
                const result = digest.finish();
                memory(args[2], 32, true)[] = result[];
                return 0;
            }

            auto result = execute(image, corrupt, true, fill, 300_000, &syscall);
            enforce(result.status != 0 && result.calls == 0, "corrupt durable record accepted at " ~ to!string(
                    at));
            enforce(result.input == corrupt, "failed reload changed bytes");
            maximum = max(maximum, result.instructions);
            runs++;
        }
        foreach (slot; [105UL, 106UL, 110UL, 111UL])
        {
            auto envelope = snapshotEnvelope(2, snapshot);
            writeLE(envelope, 17, slot, 8);
            const ulong status = slot >= 106 && slot <= 110 ? 0 : 664;
            check("execution deadline", envelope, status, status == 0 ? admittedOutput(snapshot) : null, envelope);
        }
        auto paused = snapshotEnvelope(2, snapshot);
        paused[33 + 208] = 0;
        check("pause blocks discretionary execution", paused, 666, null, paused);
        auto terminal = snapshotEnvelope(2, snapshot);
        terminal[33 + 210] = 2;
        writeLE(terminal, 1761 + 20, 3, 8);
        writeLE(terminal, 1761 + 84, 3, 8);
        terminal[1761 + 128] = 2;
        terminal[1761 + 336] = 2;
        writeLE(terminal, 1761 + 344, 111, 8);
        check("terminal record verifies but cannot execute twice", terminal, 666, null, terminal);
        auto protectedSnapshot = snapshotFixture();
        protectedSnapshot[608 .. 640] = 3;
        auto rejected = snapshotEnvelope(1, protectedSnapshot);
        check("treasury cannot be a callee account", rejected, 662, null, rejected);
        auto wrongProgram = snapshotEnvelope(0, snapshot);
        wrongProgram[$ - 32 .. $] = 43;
        check("cross-program replay", wrongProgram, 661, null, wrongProgram);
    }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["fullPostimagesChecked"] = true;
    report["everyRecordByteCorrupted"] = true;
    report["sha256AbiHook"] = true;
    report["liveSlonanaExecution"] = false;
    report["publicPrepareOrExecuteEnabled"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
