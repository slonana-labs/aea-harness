/// Execute the compiled CPI probe against ABI-checking test doubles only.
module host.cpi_checks;
import host.elf;
import host.vm;
import std.file : read;
import std.exception : enforce;
import std.json : JSONValue, parseJSON;
import std.algorithm : max;

private ubyte[] record(ubyte key, ubyte owner, size_t length, ubyte flags)
{
    auto b = new ubyte[96 + length + 10_240 + (8 - length % 8) % 8];
    b[0] = 255;
    b[1] = flags & 1;
    b[2] = (flags >> 1) & 1;
    b[3] = (flags >> 2) & 1;
    b[8 .. 40] = key;
    b[40 .. 72] = owner;
    writeLE(b, 72, 500, 8);
    writeLE(b, 80, length, 8);
    return b;
}

JSONValue cpiChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/cpi_entry.so"), [
        "sol_set_return_data", "sol_invoke_signed_c", "sol_create_program_address"
    ]);
    auto input = little(4) ~ record(1, 0, 7, 2) ~ record(2, 9, 0, 4) ~ record(3, 42, 9,
            2) ~ little(0) ~ little(2) ~ cast(ubyte[])[7, 9] ~ new ubyte[32];
    input[$ - 32 .. $] = 42;
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (mode; 0 .. 16)
        {
            auto data = input.dup;
            if (mode == 7)
                data[10] = 0; // readonly purse
            if (mode == 8)
                data[16] = 8; // mismatched purse key
            if (mode == 9)
                data[48] = 8; // mismatched purse owner
            if (mode == 10)
                data[8 + 10_344 + 3] = 0; // nonexecutable target
            if (mode == 11)
                data[8 + 10_344 + 40] = 8; // target owner mismatch
            auto expected = data.dup;
            if (mode == 1)
            {
                writeLE(expected, 88, 19, 8);
                foreach (i; 0 .. 19)
                    expected[96 + i] = cast(ubyte) i;
            }
            if (mode == 3)
                expected[16] ^= 1;
            if (mode == 4)
                expected[10] = 0;
            if (mode == 12)
                writeLE(expected, 88, 10_247, 8);
            if (mode == 13)
                writeLE(expected, 88, 10_248, 8);
            if (mode == 14)
                writeLE(expected, 8 + 10_344 + 10_336 + 80, 10_249, 8);
            if (mode == 15)
                writeLE(expected, 88, 0, 8);
            size_t calls, derivations;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                if (name == "sol_create_program_address")
                {
                    derivations++;
                    enforce(args[1] == 2, "seed count");
                    auto desc = memory(args[0], 32, false), program = memory(args[2], 32, false);
                    foreach (b; program)
                        enforce(b == 42, "derivation caller program");
                    enforce(readLE(desc, 8, 8) == 3 && readLE(desc, 24, 8) == 1, "seed lengths");
                    enforce(memory(readLE(desc, 0, 8), 3, false) == [11, 12, 13]
                            && memory(readLE(desc, 16, 8), 1, false) == [254], "seed bytes");
                    auto output = memory(args[3], 32, true);
                    output[] = cast(ubyte)(mode == 5 ? 8 : 1);
                    return mode == 6 ? 1 : 0;
                }
                enforce(name == "sol_invoke_signed_c", "unexpected syscall");
                calls++;
                auto ix = memory(args[0], 40, false);
                enforce(readLE(ix, 16, 8) == 1 && readLE(ix, 32, 8) == 2, "instruction bounds");
                foreach (b; memory(readLE(ix, 0, 8), 32, false))
                    enforce(b == 2, "target key");
                enforce(memory(readLE(ix, 24, 8), 2, false) == [7, 9], "instruction data");
                auto meta = memory(readLE(ix, 8, 8), 16, false);
                foreach (b; memory(readLE(meta, 0, 8), 32, false))
                    enforce(b == 1, "meta key");
                enforce(meta[8] == 1 && meta[9] == 1, "meta flags");
                foreach (b; meta[10 .. 16])
                    enforce(b == 0, "meta padding");
                enforce(args[2] == 3 && args[4] == 1, "infos/signers count");
                auto infos = memory(args[1], 3 * 56, false), signer = memory(args[3], 16, false);
                enforce(readLE(signer, 8, 8) == 2, "signer seed count");
                auto seeds = memory(readLE(signer, 0, 8), 32, false);
                enforce(readLE(seeds, 8, 8) == 3 && readLE(seeds, 24, 8) == 1, "signer seed sizes");
                enforce(memory(readLE(seeds, 0, 8), 3, false) == [11, 12, 13]
                        && memory(readLE(seeds, 16, 8), 1, false) == [254], "signer bytes");
                const account = readLE(infos, 24, 8);
                enforce(account == inputBase + 96, "info data pointer");
                enforce(readLE(infos, 16, 8) == 7, "info data length");
                enforce(readLE(infos, 8, 8) == account - 16, "info lamports pointer");
                enforce(readLE(infos, 32, 8) == account - 48, "info owner pointer");
                enforce(infos[48] == 0 && infos[49] == 1, "info signer/writable flags");
                enforce(infos[56 + 50] == 1 && infos[56 + 49] == 0, "target executable/readonly flags");
                enforce(readLE(infos, 112 + 16, 8) == 9, "other account length");
                if (mode == 1)
                {
                    auto destination = memory(account, 19, true);
                    foreach (i; 0 .. 19)
                        destination[i] = cast(ubyte) i;
                    writeLE(memory(account - 8, 8, true), 0, 19, 8);
                    writeLE(memory(args[1] + 16, 8, true), 0, 19, 8);
                }
                if (mode == 3)
                    memory(inputBase + 16, 1, true)[0] ^= 1;
                if (mode == 4)
                    memory(inputBase + 10, 1, true)[0] = 0;
                switch (mode)
                {
                case 12:
                    writeLE(memory(account - 8, 8, true), 0, 10_247, 8);
                    break;
                case 13:
                    writeLE(memory(account - 8, 8, true), 0, 10_248, 8);
                    break;
                case 14:
                    writeLE(memory(readLE(infos, 112 + 24, 8) - 8, 8, true), 0, 10_249, 8);
                    break;
                case 15:
                    writeLE(memory(account - 8, 8, true), 0, 0, 8);
                    break;
                default:
                    break;
                }
                return mode == 2 ? 77 : 0;
            }

            enum ulong[16] statuses = [
                0, 0, 408, 409, 409, 407, 407, 404, 403, 403, 402, 402, 0, 409, 0, 0
            ];
            const wanted = statuses[mode];
            auto result = execute(image, data, true, fill, 200_000, &syscall);
            enforce(result.status == wanted, "CPI probe status");
            const expectedCalls = mode < 5 || mode >= 12 ? 1 : 0;
            const expectedDerivations = mode < 7 || mode >= 12 ? 1 : 0;
            enforce(calls == expectedCalls, "unexpected CPI count");
            enforce(derivations == expectedDerivations, "unexpected PDA derivation count");
            enforce(result.input == expected, "CPI complete input postimage");
            enum size_t[16] lengths = [7, 19, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 10_247, 7, 7, 0];
            const length = lengths[mode];
            enforce(result.calls == (wanted == 0 ? 1 : 0), "return count");
            enforce(result.output == (wanted == 0 ? little(length) ~ little(length) : null), "return bytes");
            maximum = max(maximum, result.instructions);
            runs++;
        }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["abiTestDoubles"] = true;
    report["realPdaDerivation"] = false;
    report["liveSlonanaExecution"] = false;
    report["inputPostimageChecked"] = true;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
