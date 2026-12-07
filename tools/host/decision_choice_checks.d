/// Public inference-to-call lifecycle; independent syscall ABI and byte postimages.
module host.decision_choice_checks;

import host.creation_checks : harnessImports;
import host.decision_choice_fixtures;
import host.elf;
import host.mcp_fixtures : agentEnvelope;
import host.oracle_prepare_checks : executeOraclePreparation;
import host.oracle_issue_checks : executeOracleIssue;
import host.oracle_prepare_fixtures;
import host.oracle_issue_fixtures;
import host.oracle_cleanup_fixtures;
import host.oracle_consume_fixtures;
import host.oracle_abandon_fixtures;
import host.oracle_cleanup_checks : OracleMachine = Machine, OracleFault = Fault;
import host.read_action_checks : ReadMachine = Machine, ReadFault = Fault;
import host.read_action_fixtures;
import host.tool_fixtures;
import host.vm;
import std.algorithm : max;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;

private struct Runner
{
    ElfImage image;
    size_t runs, lifecycles, rejections, lastHashes;
    ulong maximum;

    VmResult oracle(OracleCleanupFixture f, ubyte fill)
    {
        auto machine = new OracleMachine(f, OracleFault.none, 0, 2);
        auto result = execute(image, f.bytes, true, fill, 1_250_000, &machine.syscall);
        enforce(result.status == 0, "choice upstream status " ~ to!string(result.status));
        enforce(result.input == f.expected, "choice upstream full postimage");
        return result;
    }

    VmResult call(string label, ReadFixture f, const(ubyte)[] expected, ulong slot,
            ubyte fill, bool success = true, ReadFault fault = ReadFault.none, size_t failure = 0)
    {
        auto machine = new ReadMachine(f, slot, fault, failure);
        auto result = execute(image, f.bytes, true, fill, 750_000, &machine.syscall, true);
        enforce((result.status == 0) == success, label ~ ": status " ~ to!string(result.status));
        foreach (i, value; expected)
            enforce(result.input[i] == value, label ~ ": byte " ~ to!string(
                    i)
                    ~ " actual " ~ to!string(result.input[i]) ~ " expected " ~ to!string(value));
        enforce(result.input.length == expected.length && result.calls == 0, label ~ ": envelope and publication");
        if (!f.executing)
            enforce(machine.invokes == 0 && machine.clears == 0, label ~ ": no CPI during admission");
        if (fault == ReadFault.hash)
            enforce(machine.hashes == failure, label ~ ": reached injected hash failure");
        maximum = max(maximum, result.instructions);
        lastHashes = machine.hashes;
        ++runs;
        if (!success)
            ++rejections;
        return result;
    }
}

private ReadFixture form(ReadFixture f, bool agent)
{
    if (agent)
        f.bytes = agentEnvelope(f.bytes, f.instruction);
    return f;
}

private void failures(ref Runner runner, ref ReadFixture base, ubyte fill, size_t hashes)
{
    foreach (at; 1 .. hashes + 1)
        runner.call("admission hash failure", base, base.bytes, 151, fill, false, ReadFault.hash, at);
    foreach (fault; [ReadFault.clock, ReadFault.find])
        runner.call("admission syscall failure", base, base.bytes, 151, fill, false, fault);
    runner.call("decision PDA syscall failure", base, base.bytes, 151, fill, false, ReadFault.find, 2);
    foreach (role; 0 .. 8)
    {
        if (role == 6 && base.offsets[6] == base.offsets[5])
            continue;
        // Role 6 is ProgramData. Its executable flag (distance 85) is not part of its role.
        foreach (distance; role == 6 ? [80, 87, 86] : [80, 87, 86, 85])
        {
            auto bad = base;
            bad.bytes = base.bytes.dup;
            bad.bytes[bad.offsets[role] - distance] ^= 1;
            runner.call("admission account substitution", bad, bad.bytes, 151, fill, false);
        }
    }
    foreach (role; [0, 1, 2, 3, 4, 7])
    {
        auto bad = base;
        bad.bytes = base.bytes.dup;
        bad.bytes[bad.offsets[role] - 48] ^= 1;
        runner.call("admission wrong owner", bad, bad.bytes, 151, fill, false);
    }
    foreach (offset; [
        1, 2, 4, 12, 20, 28, 29, 31, 39, 40, 47, 79, 111, 143, 151, 159, 191, 223, 231
    ])
    {
        auto bad = base;
        bad.bytes = base.bytes.dup;
        bad.bytes[bad.instruction + offset] ^= 1;
        runner.call("admission wire corruption", bad, bad.bytes, 151, fill, false);
    }
    foreach (offset; [8, 20, 28, 64, 224, 288, 296, 304, 328, 337, 353, 376, 408, 488])
    {
        auto bad = base;
        bad.bytes = base.bytes.dup;
        bad.bytes[bad.offsets[7] + offset] ^= 1;
        // A later retention slot still before admission is legal; the selected mutation is 150 -> 151.
        if (offset == 304)
            writeLE(bad.bytes, bad.offsets[7] + 304, 152, 8);
        runner.call("retained decision corruption", bad, bad.bytes, 151, fill, false);
    }
    foreach (offset; [208, 304])
    {
        auto bad = base;
        bad.bytes = base.bytes.dup;
        bad.bytes[bad.offsets[0] + offset] ^= 1;
        runner.call("current policy revocation", bad, bad.bytes, 151, fill, false);
    }
    foreach (slot; [149UL, 200UL, 201UL])
        runner.call("choice outside interval", base, base.bytes, slot, fill, false);
}

private void lifecycle(ref Runner runner, ToolFixture tool, const(ubyte)[] types,
        bool agent, ubyte fill, ubyte selected = 0)
{
    tool = choiceTool(tool);
    const menu = choiceManifest(tool, types, selected ? 4 : 1, selected);
    const candidates = manifestHash(menu);
    auto prepared = oraclePrepareFixture(true, 0, true, agent, 0, 100_000, 1,
            candidates, tool.core[304 .. 336]);
    const preparedResult = executeOraclePreparation(runner.image, prepared, fill);
    auto issued = oracleIssueFixture(prepared, preparedResult.input, agent);
    const issuedResult = executeOracleIssue(runner.image, issued, fill);
    auto ready = oracleCleanupFixture(issued, issuedResult.input, CleanupKind.ready, agent);
    auto consumed = oracleConsumeFixture(ready, choiceAnswer(tool, types, menu),
            choiceAdvice(tool, types, menu), 0, 0, agent);
    const consumedResult = runner.oracle(consumed, fill);
    const view = cleanupRecoveryView(consumed);
    const archive = archiveOracleFixture(view, consumedResult.input, agent);
    const archived = runner.oracle(cleanupMaintenance(archive), fill);
    const decision = consumedResult.input[consumed.offsets[7] .. consumed.offsets[7] + 1024];
    auto admit = choiceAdmission(tool, archived.input, archive.offsets[0 .. 4], decision, menu, selected);
    const expected = admittedChoiceExpected(admit, menu, selected);
    auto publicAdmit = form(admit, agent);
    const admitted = runner.call("model choice admission", publicAdmit,
            agent ? agentEnvelope(expected, admit.instruction) : expected, 151, fill);
    const hashes = runner.lastHashes;
    auto replay = publicAdmit;
    replay.bytes = admitted.input.dup;
    runner.call("immediate decision replay", replay, replay.bytes, 151, fill, false);
    if (!agent && selected == 0)
        failures(runner, admit, fill, hashes);
    auto executeCall = executeFixture(admit, admitted.input);
    const completed = completedExpected(executeCall, 152);
    auto publicExecute = form(executeCall, agent);
    const executed = runner.call("execute selected call", publicExecute,
            agent ? agentEnvelope(completed, executeCall.instruction) : completed, 152, fill);
    // Reuse the general append oracle with real receipts from the inference archive.
    OracleRecoveryFixture completedView;
    completedView.bytes = admit.bytes.dup;
    completedView.slot = 153;
    completedView.offsets[0] = admit.offsets[0];
    completedView.offsets[1] = admit.offsets[1];
    completedView.offsets[3] = admit.offsets[2];
    completedView.offsets[4] = admit.offsets[3];
    foreach (i, length; [352, 1440])
        completedView.bytes[admit.offsets[i] .. admit.offsets[i] + length]
            = executed.input[executeCall.offsets[i] .. executeCall.offsets[i] + length];
    const finalArchive = archiveOracleFixture(completedView, completedView.bytes, agent);
    const finalState = runner.oracle(cleanupMaintenance(finalArchive), fill);
    auto reused = choiceAdmission(tool, finalState.input, finalArchive.offsets[0 .. 4], decision, menu, selected);
    reused = form(reused, agent);
    runner.call("decision replay after next action archive", reused, reused.bytes, 154, fill, false);
    ++runner.lifecycles;
}

JSONValue decisionChoiceChecks()
{
    Runner runner;
    runner.image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            foreach (ubyte kind; [1, 2, 3])
            {
                lifecycle(runner, toolFixture(0, kind), [5, 1], agent, fill);
                const schema = accountSample(4, true);
                lifecycle(runner, toolFixtureWith(schema, null, kind), null, agent, fill, 3);
            }
    const ubyte[] types = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
    const maximum = fixedSample(types, false);
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (agent; [false, true])
            lifecycle(runner, toolFixtureWith(maximum, new ubyte[16]), types, agent, fill, 3);
    auto report = parseJSON("{}");
    report["runs"] = runner.runs;
    report["runScope"] = "admission, readonly execution and their rejections";
    report["upstreamOracleRuns"] = runner.lifecycles * 5;
    report["fullInferenceToCallLifecycles"] = runner.lifecycles;
    report["rejections"] = runner.rejections;
    report["maximum_vm_instructions"] = runner.maximum;
    report["maximumScope"] = "admission and readonly execution; upstream oracle ceilings checked separately";
    report["instructionCeiling"] = 750_000;
    report["fullPostimagesChecked"] = true;
    report["stackFill"] = JSONValue([0, 165]);
    report["capabilityInventory"] = "independent canonical fixture";
    report["nativeFulfillment"] = "independent modeled response";
    report["liveSlonanaExecution"] = false;
    return report;
}
