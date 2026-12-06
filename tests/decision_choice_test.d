module aea.decision_choice_test;

import aea.decision_choice;
import aea.decision_format;
import aea.decision_record;
import aea.descriptor;
import aea.capability_record;
import aea.capability;
import aea.hashing;
import aea.slonad;
import aea.state;
import host.decision_choice_fixtures;
import host.elf : writeLE;
import host.tool_fixtures;
import std.digest.sha : SHA256;
import std.conv : to;
import std.stdio : writeln;

private bool failHash;
private size_t checks;

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 digest;
    digest.start();
    foreach (i; 0 .. count)
        if (slices[i].length)
            digest.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    output[0 .. 32] = digest.finish()[];
    return 0;
}

private RetainedDecision record(const(ubyte)[] bytes)
{
    Result!RetainedDecision result;
    readRetainedDecision(bytes, result);
    RetainedDecision output;
    result.match!((SlonError _) { assert(false); }, (ref const RetainedDecision value) {
        output = value;
    });
    return output;
}

private void check(const(ubyte)[] menu, ref const ChoiceContext context,
        ref const RetainedDecision retained, bool valid)
{
    const before = menu.dup;
    const oldContext = context;
    const oldRetained = retained;
    Result!ChoiceView result;
    authenticateChoice(menu, context, retained, result);
    const status = result.match!((SlonError error) => error.detail, (ref const ChoiceView _) => 0UL);
    assert((status == 0) == valid, "check " ~ to!string(checks) ~ " status " ~ to!string(status));
    assert(menu == before && context == oldContext && retained == oldRetained);
    ++checks;
}

private void mutations(ref const ToolFixture tool, const(ubyte)[] types)
{
    auto menu = choiceManifest(tool, types);
    auto retained = record(choiceRecord(tool, types, menu));
    ChoiceContext context;
    assert(decodeCore(tool.core, context.core) == StateStatus.ok);
    context.core.nextSequence = 2;
    context.core.archivedSequence = 1;
    context.program[] = 42;
    context.slot = 151;
    check(menu, context, retained, true);
    foreach (length; 0 .. menu.length)
        check(menu[0 .. length], context, retained, false);
    foreach (at; 0 .. menu.length)
    {
        auto changed = menu.dup;
        changed[at] ^= 1;
        check(changed, context, retained, false);
    }
    // Recommit malformed menus so shape validation is tested independently of SHA equality.
    foreach (at; [8, 9, 10, 128 + 72, 128 + 73, 128 + 74, 128 + 76, 128 + 80, 128 + 351])
    {
        auto changed = menu.dup;
        changed[at] = 255;
        auto committed = retained;
        committed.advice.binding.candidates[] = manifestHash(changed);
        check(changed, context, committed, false);
    }
    foreach (ubyte mode; [0, 2, 3, 4, 5, 255])
    {
        auto changed = context;
        changed.core.mode = cast(Mode) mode;
        check(menu, changed, retained, false);
    }
    foreach (ubyte phase; [1, 2, 255])
    {
        auto changed = context;
        changed.core.phase = cast(Phase) phase;
        check(menu, changed, retained, false);
    }
    foreach (ulong next; [0, 1, 3, ulong.max])
    {
        auto changed = context;
        changed.core.nextSequence = next;
        check(menu, changed, retained, false);
    }
    foreach (permission; [DecisionPermission.none, cast(DecisionPermission) 255])
    {
        auto changed = retained;
        changed.meta.permission = permission;
        check(menu, context, changed, false);
    }
    auto rejected = retained;
    rejected.meta.parseStatus = 1161;
    check(menu, context, rejected, false);
    auto stale = context;
    stale.core.policyEpoch = 2;
    check(menu, stale, retained, false);
    stale = context;
    stale.core.policyHash[0] ^= 1;
    check(menu, stale, retained, false);
    stale = context;
    stale.slot = 149;
    check(menu, stale, retained, false);
    failHash = true;
    check(menu, context, retained, false);
    ubyte[32] hash;
    hash[] = 165;
    assert(!choiceHash(menu, context.program, hash));
    assert(hash == typeof(hash).init);
    failHash = false;
    CapabilityMeta capability;
    ToolClaim claim;
    assert(decodeCapability(tool.capability, capability, claim) == CapabilityStatus.ok);
    Result!ChoiceView result;
    authenticateChoice(menu, context, retained, result);
    result.match!((SlonError _) { assert(false); }, (ref const ChoiceView choice) {
        assert(bindChoice(choice, retained.advice, claim) == ChoiceStatus.ok);
        auto advice = retained.advice;
        advice.target[0] ^= 1;
        assert(bindChoice(choice, advice, claim) == ChoiceStatus.selection);
        if (advice.argumentCount)
        {
            advice = retained.advice;
            advice.arguments[0] ^= 1;
            assert(bindChoice(choice, advice, claim) == ChoiceStatus.arguments);
            advice = retained.advice;
            advice.types[0] = ValueType.pubkey;
            assert(bindChoice(choice, advice, claim) == ChoiceStatus.arguments);
        }
    });
    foreach (ubyte selected; 0 .. 4)
    {
        auto multiple = choiceManifest(tool, types, 4, selected);
        auto multipleRecord = record(choiceRecord(tool, types, multiple));
        auto chosen = context;
        chosen.selected = selected;
        check(multiple, chosen, multipleRecord, true);
        multiple[128 + 608 .. 128 + 608 + 32] = multiple[128 .. 160];
        multipleRecord.advice.binding.candidates[] = manifestHash(multiple);
        check(multiple, chosen, multipleRecord, false);
    }
}

void main()
{
    auto tool = toolFixture();
    mutations(tool, [5, 1]);
    auto inputs = accountSample(4, false);
    auto accounts = toolFixtureWith(inputs, null);
    mutations(accounts, null);
    const allTypes = fixedSample([1, 2, 3, 4, 5, 6, 7]);
    auto typed = toolFixtureWith(allTypes, new ubyte[allTypes.argumentBytes]);
    mutations(typed, [1, 2, 3, 4, 5, 6, 7]);
    writeln("PASS ", checks, " delegated-choice purity, canonicality, binding and revocation checks");
}
