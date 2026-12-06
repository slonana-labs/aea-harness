/// Independent byte-level expected poststates for the compiled state probe.
/// Does not import production state codecs or transitions.
module host.state_checks;
import host.elf;
import host.vm;
import std.file : read;
import std.exception : enforce;
import std.json : JSONValue, parseJSON;
import std.algorithm : max;
import std.conv : to;

private ubyte[] header(size_t size, ubyte kind)
{
    auto b = new ubyte[size];
    b[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    b[8] = 1;
    b[10] = kind;
    b[12] = 64;
    writeLE(b, 16, size - 64, 4);
    writeLE(b, 20, 1, 8);
    b[28 .. 60] = 1;
    return b;
}

private ubyte[] core()
{
    auto b = header(352, 1);
    b[64 .. 96] = 2;
    b[96 .. 128] = 3;
    b[128 .. 160] = 4;
    b[160 .. 192] = 5;
    b[304 .. 336] = 6;
    b[209] = 1;
    b[211] = 16;
    foreach (pair; [
            [192UL, 1UL], [200UL, 1UL], [216UL, 100UL], [224UL, 80UL], [232UL, 120UL], [
                248UL, 100UL
            ], [256UL, 20UL], [264UL, 1000UL], [272UL, 1100UL]
        ])
        writeLE(b, cast(size_t) pair[0], pair[1], 8);
    return b;
}

private void u64(ubyte[] b, size_t at, ulong value)
{
    writeLE(b, at, value, 8);
}

private ubyte[] intent(ulong sequence, ulong earliest, ulong deadline)
{
    auto b = new ubyte[112];
    b[0 .. 32] = 7;
    b[32 .. 64] = 8;
    u64(b, 64, 1);
    u64(b, 72, sequence);
    u64(b, 80, earliest);
    u64(b, 88, deadline);
    u64(b, 96, 30);
    u64(b, 104, 20);
    return b;
}

private ubyte[] settlement()
{
    auto b = new ubyte[49];
    b[0 .. 32] = 9;
    u64(b, 32, 25);
    u64(b, 40, 40);
    b[48] = 1;
    return b;
}

JSONValue stateChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/state_entry.so"));
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        ubyte[] check(ubyte op, ulong slot, ulong cash, const(ubyte)[] c, const(ubyte)[] j,
                const(ubyte)[] args, ulong status, const(ubyte)[] expected)
        {
            auto ix = [op] ~ little(slot) ~ little(cash) ~ c ~ j ~ args;
            auto envelope = little(0) ~ little(ix.length) ~ ix ~ new ubyte[32];
            auto result = execute(image, envelope, false, fill);
            enforce(result.status == status, "state op " ~ to!string(op) ~ " status " ~ to!string(
                    result.status) ~ " expected " ~ to!string(status));
            enforce(result.output == expected && result.calls == (status == 0 ? 1 : 0),
                    "state output op " ~ to!string(op));
            enforce(result.input == envelope, "state probe changed its input");
            runs++;
            maximum = max(maximum, result.instructions);
            return result.output;
        }

        auto c = core(), j = header(288, 2);
        check(0, 105, 200, c, j, null, 0, c ~ j);
        // Exercise malformed enum bytes in the compiled artifact. Each must
        // produce a total error before reaching an exhaustive internal match.
        foreach (tag; 6 .. 256)
        {
            auto bad = c.dup;
            bad[208] = cast(ubyte) tag;
            check(0, 105, 200, bad, j, null, 502, null);
        }
        foreach (tag; 3 .. 256)
        {
            auto bad = c.dup;
            bad[210] = cast(ubyte) tag;
            check(0, 105, 200, bad, j, null, 502, null);
            auto badJournal = j.dup;
            badJournal[64] = cast(ubyte) tag;
            check(0, 105, 200, c, badJournal, null, 502, null);
            badJournal = j.dup;
            badJournal[272] = cast(ubyte) tag;
            check(0, 105, 200, c, badJournal, null, 502, null);
        }
        foreach (at; [0, 8, 9, 10, 11, 12, 14, 60, 212, 215])
        {
            auto bad = c.dup;
            bad[at] ^= 128;
            check(0, 105, 200, bad, j, null, 501, null);
        }
        foreach (at; [65, 71, 273, 279])
        {
            auto bad = j.dup;
            bad[at] ^= 128;
            check(0, 105, 200, c, bad, null, 501, null);
        }
        auto desired = c.dup;
        desired[208] = 1;
        u64(desired, 20, 2);
        auto loaded = check(6, 105, 200, c, j, [cast(ubyte) 0], 0, desired ~ j);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        auto proposal = intent(1, 105, 110);
        check(1, 105, 149, c, j, proposal, 508, null);
        auto bad = proposal.dup;
        u64(bad, 104, ulong.max);
        check(1, 105, 200, c, j, bad, 503, null);
        bad = proposal.dup;
        u64(bad, 72, 2);
        check(1, 105, 200, c, j, bad, 504, null);
        desired = c.dup;
        auto next = j.dup;
        u64(desired, 20, 3);
        u64(desired, 200, 2);
        desired[210] = 1;
        desired[211] = 15;
        u64(desired, 280, 50);
        u64(desired, 288, 1);
        u64(next, 20, 2);
        next[64] = 1;
        u64(next, 72, 1);
        u64(next, 80, 1);
        u64(next, 88, 105);
        u64(next, 96, 105);
        u64(next, 104, 110);
        u64(next, 112, 30);
        u64(next, 120, 20);
        next[144 .. 176] = 7;
        next[176 .. 208] = 6;
        next[208 .. 240] = 8;
        loaded = check(1, 105, 200, c, j, proposal, 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        check(1, 105, 200, c, j, proposal, 505, null);
        check(2, 104, 200, c, j, settlement(), 507, null);
        check(3, 110, 200, c, j, null, 507, null);
        desired = c.dup;
        next = j.dup;
        u64(desired, 20, 4);
        desired[210] = 2;
        u64(desired, 280, 0);
        u64(desired, 240, 25);
        u64(desired, 336, 25);
        u64(desired, 344, 40);
        u64(next, 20, 3);
        next[64] = 2;
        next[272] = 1;
        u64(next, 280, 110);
        u64(next, 128, 25);
        u64(next, 136, 40);
        next[240 .. 272] = 9;
        // Completion permissions are exhaustive, including every malformed tag.
        // Each success is compared with independent terminal record bytes.
        foreach (mode; 0 .. 256)
        {
            auto observed = c.dup;
            observed[208] = cast(ubyte) mode;
            switch (mode)
            {
            case 0:
                check(2, 110, 200, observed, j, settlement(), 506, null);
                break;
            case 1:
            case 2:
            case 3:
            case 4:
                auto terminal = desired.dup;
                terminal[208] = cast(ubyte) mode;
                check(2, 110, 200, observed, j, settlement(), 0, terminal ~ next);
                break;
            default:
                check(2, 110, 200, observed, j, settlement(), 502, null);
                break;
            }
        }
        loaded = check(2, 110, 200, c, j, settlement(), 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        check(2, 110, 200, c, j, settlement(), 505, null);
        desired = c.dup;
        u64(desired, 20, 5);
        desired[210] = 0;
        u64(desired, 288, 0);
        u64(desired, 296, 1);
        next = header(288, 2);
        u64(next, 20, 4);
        loaded = check(5, 110, 200, c, j, null, 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        desired = c.dup;
        next = j.dup;
        u64(desired, 20, 6);
        u64(desired, 200, 3);
        desired[210] = 1;
        desired[211] = 14;
        u64(desired, 280, 50);
        u64(desired, 288, 2);
        u64(next, 20, 5);
        next[64] = 1;
        u64(next, 72, 2);
        u64(next, 80, 1);
        u64(next, 88, 115);
        u64(next, 96, 115);
        u64(next, 104, 119);
        u64(next, 112, 30);
        u64(next, 120, 20);
        next[144 .. 176] = 7;
        next[176 .. 208] = 6;
        next[208 .. 240] = 8;
        loaded = check(1, 115, 200, c, j, intent(2, 115, 119), 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        desired = c.dup;
        desired[208] = 0;
        u64(desired, 20, 7);
        loaded = check(6, 115, 200, c, j, [cast(ubyte) 1], 0, desired ~ j);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        check(2, 119, 200, c, j, settlement(), 506, null);
        desired = c.dup;
        next = j.dup;
        u64(desired, 20, 8);
        desired[210] = 2;
        u64(next, 20, 6);
        next[64] = 2;
        next[272] = 2;
        u64(next, 280, 120);
        loaded = check(3, 120, 200, c, j, null, 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        check(5, 120, 200, c, j, null, 505, null);
        // A separate branch proves late paid cleanup while paused, including
        // window rollover. Returned principal must never become earnings.
        auto recoveredCore = c.dup;
        auto recoveredJournal = j.dup;
        u64(recoveredCore, 20, 9);
        u64(recoveredCore, 280, 0);
        u64(recoveredCore, 240, 25);
        u64(recoveredCore, 248, 120);
        u64(recoveredCore, 336, 50);
        u64(recoveredJournal, 20, 7);
        recoveredJournal[272] = 3;
        u64(recoveredJournal, 128, 25);
        recoveredJournal[240 .. 272] = 9;
        auto paid = settlement();
        check(9, 120, 200, c, j, paid, 502, null);
        u64(paid, 40, 0);
        check(9, 119, 200, c, j, paid, 507, null);
        check(9, 120, 200, c, j, paid, 0, recoveredCore ~ recoveredJournal);
        check(0, 120, 200, recoveredCore, recoveredJournal, null, 0, recoveredCore ~ recoveredJournal);
        check(9, 120, 200, recoveredCore, recoveredJournal, paid, 505, null);
        check(4, 120, 200, recoveredCore, recoveredJournal, null, 505, null);
        auto archivedCore = recoveredCore.dup;
        u64(archivedCore, 20, 10);
        archivedCore[210] = 0;
        u64(archivedCore, 288, 0);
        u64(archivedCore, 296, 2);
        auto archivedJournal = header(288, 2);
        u64(archivedJournal, 20, 8);
        check(5, 120, 200, recoveredCore, recoveredJournal, null, 0, archivedCore ~ archivedJournal);
        desired = c.dup;
        next = j.dup;
        u64(desired, 20, 9);
        u64(desired, 280, 0);
        u64(next, 20, 7);
        loaded = check(4, 120, 200, c, j, null, 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        desired = c.dup;
        u64(desired, 20, 10);
        desired[210] = 0;
        u64(desired, 288, 0);
        u64(desired, 296, 2);
        next = header(288, 2);
        u64(next, 20, 8);
        loaded = check(5, 120, 200, c, j, null, 0, desired ~ next);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        foreach (n; 0 .. 4)
        {
            enum ulong[4] balances = [90, 100, 200, 200];
            enum ubyte[4] modes = [3, 2, 1, 4];
            const ulong slot = n == 3 ? 1001 : 120, cash = balances[n];
            desired = c.dup;
            u64(desired, 20, 11 + n);
            desired[209] = modes[n];
            u64(desired, 248, n == 3 ? 1000 : 120);
            u64(desired, 240, 0);
            loaded = check(7, slot, cash, c, j, null, 0, desired ~ j);
            c = loaded[0 .. 352].dup;
            j = loaded[352 .. $].dup;
        }
        desired = c.dup;
        u64(desired, 20, 15);
        desired[208] = 4;
        loaded = check(6, 1001, 200, c, j, [cast(ubyte) 0], 0, desired ~ j);
        c = loaded[0 .. 352].dup;
        j = loaded[352 .. $].dup;
        check(1, 1001, 200, c, j, intent(3, 1001, 1002), 506, null);
        c = core();
        j = header(288, 2);
        auto policy = new ubyte[80];
        policy[0 .. 32] = 10;
        u64(policy, 32, 100);
        u64(policy, 40, 40);
        u64(policy, 48, 100);
        u64(policy, 56, 20);
        u64(policy, 64, 900);
        u64(policy, 72, 1000);
        desired = c.dup;
        u64(desired, 20, 2);
        u64(desired, 192, 2);
        u64(desired, 224, 40);
        u64(desired, 232, 100);
        u64(desired, 264, 900);
        u64(desired, 272, 1000);
        desired[304 .. 336] = 10;
        check(8, 105, 200, c, j, policy, 0, desired ~ j);
        auto badPolicy = policy.dup;
        u64(badPolicy, 72, 1200);
        check(8, 105, 200, c, j, badPolicy, 502, null);
    }
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["independentExpectedPoststates"] = true;
    report["durableReloadBetweenSteps"] = true;
    report["liveSlonanaExecution"] = false;
    report["authorityOrCustodyProven"] = false;
    report["stackFill"] = JSONValue([0, 165]);
    return report;
}
