/// Execute public preparation, Request, decision retention, Close and archive.
module host.oracle_consume_checks;

import host.creation_checks : harnessImports;
import host.decision_fixtures : model, adviceBytes;
import host.oracle_prepare_checks : executeOraclePreparation;
import host.oracle_issue_checks : executeOracleIssue;
import host.oracle_prepare_fixtures;
import host.oracle_issue_fixtures;
import host.oracle_cleanup_fixtures;
import host.oracle_cleanup_checks : Machine, Fault;
import host.oracle_consume_fixtures;
import host.oracle_abandon_fixtures;
import host.elf;
import host.vm;
import std.algorithm : max;
import std.array : replicate;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;
import std.string : replace;

private string answer(ubyte kind, ulong sequence)
{
    string fields;
    switch (kind)
    {
    case 1:
        break;
    case 2:
        fields = `,"capability_id":"` ~ "0d".replicate(32) ~ `","args":[]`;
        break;
    case 3:
        fields = `,"capability_id":"` ~ "0d".replicate(32) ~ `"`;
        break;
    case 4:
        fields = `,"job_id":"` ~ "0d".replicate(32) ~ `","capability_id":"` ~ "0e".replicate(32) ~ `","args":[]`;
        break;
    case 5:
        fields = `,"goal_id":"` ~ "0d".replicate(32) ~ `","agreement_id":"` ~ "0e".replicate(32) ~ `"`;
        break;
    default:
        assert(false);
    }
    return model(["", "wait", "call", "inspect", "offer", "propose_swarm"][kind], fields)
        .replace(`"request_nonce":"7"`, `"request_nonce":"` ~ to!string(sequence) ~ `"`)
        .replace(`"policy_epoch":"3"`, `"policy_epoch":"1"`);
}

private struct Runner
{
    ElfImage image;
    size_t runs, archives, replays, history, preparations, issues, lastHashes, maximumHashes;
    ulong maximum;

    VmResult check(OracleCleanupFixture f, ubyte fill, bool success, Fault fault = Fault.none,
            size_t position = 0, size_t role = 2)
    {
        auto machine = new Machine(f, fault, position, role);
        auto result = execute(image, f.bytes, true, fill, 1_250_000, &machine.syscall);
        enforce((result.status == 0) == success, "consume status " ~ to!string(result.status)
                ~ " fault " ~ to!string(fault) ~ " at " ~ to!string(position) ~ " role " ~ to!string(
                    role));
        enforce(result.calls == 0 && result.output.length == 0, "no return publication");
        const expected = success ? f.expected : machine.working;
        enforce(result.input.length == expected.length, "unchanged envelope extent");
        foreach (i, value; expected)
            enforce(result.input[i] == value, "consume postimage byte " ~ to!string(
                    i)
                    ~ " actual " ~ to!string(result.input[i]) ~ " expected " ~ to!string(value));
        if (success && f.consume)
            enforce(machine.finds == 5 && machine.invokes == (f.decisionDebit ? 5 : 4), "exact funding and Close path");
        if (fault == Fault.hash)
            enforce(machine.hashes == position, "failed hash reached");
        if (fault == Fault.find)
            enforce(machine.finds == position, "failed PDA reached");
        if (fault == Fault.derive)
            enforce(machine.derives == position, "failed signer reached");
        if (fault == Fault.invoke)
            enforce(machine.invokes == position, "failed CPI reached");
        lastHashes = machine.hashes;
        maximumHashes = max(maximumHashes, lastHashes);
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    void complete(OracleCleanupFixture f, ubyte fill, bool agent)
    {
        const saved = check(f, fill, true);
        auto replay = reloadOracleCleanup(f, saved.input, agent);
        cast(void) check(replay, fill, false);
        ++replays;
        const view = cleanupRecoveryView(f);
        const archived = archiveOracleFixture(view, saved.input, agent);
        cast(void) check(cleanupMaintenance(archived), fill, true);
        ++archives;
    }

    void failures(OracleCleanupFixture f, ubyte fill)
    {
        cast(void) check(f, fill, true);
        const count = lastHashes;
        foreach (at; 1 .. count + 1)
            cast(void) check(f, fill, false, Fault.hash, at);
        foreach (fault; [Fault.clock, Fault.rent, Fault.threshold])
            cast(void) check(f, fill, false, fault);
        foreach (at; 1 .. 6)
        {
            foreach (fault; [Fault.find, Fault.derive, Fault.invoke, Fault.instruction])
                cast(void) check(f, fill, false, fault, at);
            foreach (role; 0 .. 8)
                foreach (fault; [Fault.balance, Fault.owner, Fault.length, Fault.rentEpoch])
                    cast(void) check(f, fill, false, fault, at, role);
            foreach (role; [0, 1, 2, 5, 7])
                cast(void) check(f, fill, false, Fault.account, at, role);
        }
    }
}

private void scenarios(ref Runner runner, ref const OracleCleanupFixture base, ubyte fill, bool agent)
{
    const format = base.bytes[base.offsets[2] + 547];
    const sequence = readLE(base.bytes, base.offsets[2] + 416, 8);
    foreach (ubyte kind; 1 .. 6)
    {
        auto advice = adviceBytes(kind);
        writeLE(advice, 8, sequence, 8);
        writeLE(advice, 16, 1, 8);
        const text = answer(kind, sequence);
        const payload = format ? JSONValue(text).toString : text;
        foreach (prefunding; [0UL, 80_639UL, 100_000UL])
        {
            auto f = oracleConsumeFixture(base, payload, advice, 0, prefunding, agent);
            runner.complete(f, fill, agent);
        }
    }
    foreach (text; ["{}", "null", "", answer(1, sequence + 1), "not JSON"])
    {
        // Explicit independent expected rejection status for each malformed response.
        const status = rejectionStatus(text);
        const payload = format ? JSONValue(text).toString : text;
        auto f = oracleConsumeFixture(base, payload, null, status, 0, agent);
        runner.complete(f, fill, agent);
    }
}

private ulong rejectionStatus(string text)
{
    switch (text)
    {
    case "{}":
    case "null":
        return 1161;
    case "":
    case "not JSON":
        return 760;
    default:
        return 1162;
    }
}

private void budgets(ref Runner runner, ubyte fill, bool agent)
{
    auto advice = adviceBytes();
    writeLE(advice, 8, 1, 8);
    writeLE(advice, 16, 1, 8);
    foreach (cap; [0UL, 80_639UL, 80_640UL])
    {
        auto prepared = oraclePrepareFixture(true, 0, true, agent, 0, cap);
        const saved = executeOraclePreparation(runner.image, prepared, fill);
        ++runner.preparations;
        auto issued = oracleIssueFixture(prepared, saved.input, agent);
        const pending = executeOracleIssue(runner.image, issued, fill);
        ++runner.issues;
        auto base = oracleCleanupFixture(issued, pending.input, CleanupKind.ready, agent);
        foreach (prefunding; [0UL, 80_640UL])
        {
            auto f = oracleConsumeFixture(base, answer(1, 1), advice, 0, prefunding, agent);
            const affordable = prefunding == 80_640 || cap == 80_640;
            cast(void) runner.check(f, fill, affordable);
        }
        if (cap != 80_640)
            continue;
        foreach (shortfall; [0UL, 1UL])
        {
            auto f = oracleConsumeFixture(base, answer(1, 1), advice, 0, 0, agent);
            const floor = readLE(f.bytes, f.offsets[0] + 216, 8);
            writeLE(f.bytes, f.offsets[3] - 16, floor + 80_640 - shortfall, 8);
            cleanupExpected(f);
            cast(void) runner.check(f, fill, shortfall == 0);
        }
        foreach (offset; [20, 336])
        {
            auto f = oracleConsumeFixture(base, answer(1, 1), advice, 0, 0, agent);
            writeLE(f.bytes, f.offsets[0] + offset, ulong.max, 8);
            if (offset == 20)
                writeLE(f.bytes, f.instruction + (agent ? 7 : 0) + 4, ulong.max, 8);
            cast(void) runner.check(f, fill, false);
        }
    }
}

JSONValue oracleConsumeChecks()
{
    Runner runner;
    runner.image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            budgets(runner, fill, agent);
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (ubyte format; [0, 1])
            {
                auto prepared = oraclePrepareFixture(true, 0, true, agent, format);
                const saved = executeOraclePreparation(runner.image, prepared, fill);
                ++runner.preparations;
                auto issued = oracleIssueFixture(prepared, saved.input, agent);
                const pending = executeOracleIssue(runner.image, issued, fill);
                ++runner.issues;
                foreach (ubyte mode; [0, 1, 2, 3, 4])
                    foreach (erase; [false, true])
                    {
                        const ready = CleanupKind.ready;
                        auto base = oracleCleanupFixture(issued, pending.input, ready, agent, mode, 777, false, erase);
                        scenarios(runner, base, fill, agent);
                    }
                auto base = oracleCleanupFixture(issued, pending.input, CleanupKind.ready, agent);
                const historical = cleanupWithHistory(base, agent);
                scenarios(runner, historical, fill, agent);
                foreach (pubkeys; [false, true])
                    runner.complete(maximumConsumeFixture(historical, pubkeys, agent), fill, agent);
                ++runner.history;
                auto advice = adviceBytes();
                writeLE(advice, 8, 1, 8);
                writeLE(advice, 16, 1, 8);
                const text = answer(1, 1);
                const payload = format ? JSONValue(text).toString : text;
                auto f = oracleConsumeFixture(base, payload, advice, 0, 0, agent);
                runner.failures(f, fill);
                foreach (role; 0 .. 8)
                    foreach (offset; [80, 48, 87, 86, 85])
                    {
                        auto bad = oracleConsumeFixture(base, payload, advice, 0, 0, agent);
                        bad.bytes[bad.offsets[role] - offset] ^= 1;
                        cast(void) runner.check(bad, fill, false);
                    }
                foreach (offset; [547, 560, 320])
                {
                    auto bad = oracleConsumeFixture(base, payload, advice, 0, 0, agent);
                    bad.bytes[bad.offsets[2] + offset] ^= 1;
                    cast(void) runner.check(bad, fill, false);
                }
                foreach (kind; [
                    CleanupKind.failedHttp, CleanupKind.expired, CleanupKind.stale,
                    CleanupKind.pending, CleanupKind.overdue
                ])
                {
                    const unavailable = oracleCleanupFixture(issued, pending.input, kind, agent);
                    auto bad = oracleConsumeFixture(unavailable, payload, advice, 0, 0, agent);
                    cast(void) runner.check(bad, fill, false);
                }
            }
    auto report = parseJSON("{}");
    report["runs"] = runner.runs;
    report["preparationRuns"] = runner.preparations;
    report["issueRuns"] = runner.issues;
    report["archiveRuns"] = runner.archives;
    report["restartReplayRejections"] = runner.replays;
    report["syntheticHistoryRuns"] = runner.history;
    report["maximum_vm_instructions"] = runner.maximum;
    report["maximumHashCalls"] = runner.maximumHashes;
    report["instructionCeiling"] = 1_250_000;
    report["maximumAnswerRuns"] = 16;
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
