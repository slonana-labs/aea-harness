/// Independent AEA wire fixtures. No production instruction/descriptor imports.
module host.mcp_fixtures;

import host.elf : little, readLE, writeLE;

enum string[] names = [
    "create", "configure", "coordinate", "discover", "expire",
    "pause", "archive", "create_control", "discover_config", "probe_prepare", "probe_run",
    "probe_expire", "probe_prep_raw", "probe_run_raw", "detail_prepare", "detail_run",
    "detail_expire", "detail_prep_raw", "detail_run_raw", "cap_admit", "prepare_read", "execute_read",
    "prepare_infer", "abandon_infer", "issue_infer", "cleanup_infer", "consume_infer",
    "admit_decision", "prepare_worker", "execute_worker"
];
enum ubyte[] opcodes = [
    0, 1, 2, 3, 7, 11, 15, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
    0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 5, 6, 8, 0x0e, 0x3d, 0x3e, 9, 10, 0x10, 0x11
];

ulong fnv(string text)
{
    ulong result = 14_695_981_039_346_656_037UL;
    foreach (ch; text)
    {
        result ^= ch;
        result *= 1_099_511_628_211UL;
    }
    return result;
}

size_t instructionOffset(const(ubyte)[] input)
{
    if (input.length < 8)
        return size_t.max;
    const count = readLE(input, 0, 8);
    if (count > 9)
        return size_t.max;
    size_t at = 8;
    foreach (i; 0 .. count)
    {
        if (at > input.length || input.length - at < 8)
            return size_t.max;
        if (input[at] != 255)
        {
            at += 8;
            continue;
        }
        if (input.length - at < 88)
            return size_t.max;
        const length = readLE(input, at + 80, 8);
        if (length > input.length - at - 88)
            return size_t.max;
        at += 88 + cast(size_t) length + 10_240;
        at = (at + 7) & ~cast(size_t) 7;
        at += 8;
    }
    if (at > input.length || input.length - at < 41)
        return size_t.max;
    return at + 8;
}

/// Replaces only the selector and envelope length; all account bytes remain exact.
ubyte[] agentEnvelope(const(ubyte)[] input, size_t at)
{
    if (at >= input.length || input.length - at <= 32)
        return input.dup;
    foreach (i, opcode; opcodes)
        if (input[at] == opcode)
        {
            auto result = input[0 .. at] ~ little(fnv(names[i])) ~ input[at + 1 .. $];
            writeLE(result, at - 8, readLE(input, at - 8, 8) + 7, 8);
            return result;
        }
    return input.dup;
}

ubyte[] accountless(const(ubyte)[] wire)
{
    return new ubyte[8] ~ little(wire.length) ~ wire ~ new ubyte[32];
}
