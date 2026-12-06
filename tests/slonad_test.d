module slonad_test;

import aea.slonad;
import aea.handler;
import aea.state;
import std.stdio : writeln;

struct Counter
{
    ulong value;
}

void tick(scope ref const Counter state, scope ref const ubyte instruction, ref Result!(Plan!Counter) output)
@safe pure nothrow @nogc
{
    if (state.value == ulong.max)
    {
        fail(ErrKind.overflow, 503, output);
        return;
    }
    const next = Counter(state.value + 1);
    Plan!Counter plan;
    pure_(next, plan);
    const effect = Fx(FxTag.persistCore, next.value, state.value);
    emit(plan, effect, output);
}

void receipt(scope ref const Counter state, scope ref const ubyte instruction, ref Result!(Plan!Counter) output)
@safe pure nothrow @nogc
{
    Plan!Counter plan;
    pure_(state, plan);
    const effect = Fx(FxTag.appendReceipt, state.value, 0);
    emit(plan, effect, output);
}

void identity(scope ref const Counter state, scope ref const ubyte instruction, ref Result!(Plan!Counter) output)
@safe pure nothrow @nogc
{
    identityHandler!(Counter, ubyte)(state, instruction, output);
}

void tickReceipt(scope ref const Counter state, scope ref const ubyte instruction, ref Result!(Plan!Counter) output)
@safe pure nothrow @nogc
{
    kleisli!(tick, receipt)(state, instruction, output);
}

void receiptTick(scope ref const Counter state, scope ref const ubyte instruction, ref Result!(Plan!Counter) output)
@safe pure nothrow @nogc
{
    kleisli!(receipt, tick)(state, instruction, output);
}

bool same(scope ref const Result!(Plan!Counter) firstResult, scope ref const Result!(Plan!Counter) secondResult)
@safe pure nothrow @nogc
{
    return firstResult.match!((SlonError first) => secondResult.match!(
            (SlonError second) => first == second,
            (ref const Plan!Counter _) => false), (ref const Plan!Counter first) => secondResult.match!(
            (SlonError _) => false, (ref const Plan!Counter second) => first == second));
}

void plusOne(scope ref const ulong value, ref Result!ulong output) @safe pure nothrow @nogc
{
    if (value == ulong.max)
        fail(ErrKind.overflow, 503, output);
    else
    {
        const next = value + 1;
        ok(next, output);
    }
}

void doubleValue(scope ref const ulong value, ref ulong output) @safe pure nothrow @nogc
{
    output = value * 2;
}

AgentState initial()
{
    AgentState state;
    state.core.agent[] = 1;
    state.core.admin[] = 2;
    state.core.treasury[] = 3;
    state.core.journal[] = 4;
    state.core.receipts[] = 5;
    state.core.policyHash[] = 6;
    state.core.reserveFloor = 100;
    state.core.actionCap = 80;
    state.core.windowCap = 120;
    state.core.windowStart = 100;
    state.core.windowSlots = 20;
    state.core.lastAdmission = 1_000;
    state.core.mandateEnd = 1_100;
    state.journal.agent = state.core.agent;
    return state;
}

private size_t effectBoundaries()
{
    size_t checks;
    foreach (firstCount; 0 .. 256)
        foreach (secondCount; 0 .. 256)
        {
            Plan!Counter first, second;
            first.state.value = 7;
            second.state.value = 9;
            first.effectCount = cast(ubyte) firstCount;
            second.effectCount = cast(ubyte) secondCount;
            foreach (size_t i; 0 .. maxEffects)
            {
                first.effects[i] = Fx(FxTag.persistCore, i, 7);
                second.effects[i] = Fx(FxTag.appendReceipt, i, 9);
            }
            const beforeFirst = first;
            const beforeSecond = second;
            Result!(Plan!Counter) result;
            ok(first, result); // A failed operation must also replace an old success.
            concatenate(first, second, result);
            const accepted = result.match!((SlonError error) {
                assert(error.kind == ErrKind.capacity);
                return false;
            }, (ref const Plan!Counter plan) {
                assert(plan.state == second.state);
                assert(plan.effectCount == firstCount + secondCount);
                foreach (size_t i; 0 .. firstCount)
                    assert(plan.effects[i] == first.effects[i]);
                foreach (size_t i; 0 .. secondCount)
                    assert(plan.effects[firstCount + i] == second.effects[i]);
                return true;
            });
            assert(accepted == (firstCount + secondCount <= maxEffects));
            assert(first == beforeFirst && second == beforeSecond);
            checks++;
        }
    return checks;
}

private size_t algebraChecks()
{
    size_t checks = effectBoundaries();
    Result!ulong uninitialized;
    assert(uninitialized.match!((SlonError e) => e.detail != 0,
            (ref const ulong _) => false), "default result must fail closed");
    checks++;
    const ubyte instruction = 0;
    foreach (ulong value; 0 .. 1_000)
    {
        const state = Counter(value);
        Result!(Plan!Counter) expected, left, right;
        tick(state, instruction, expected);
        kleisli!(identity, tick)(state, instruction, left);
        kleisli!(tick, identity)(state, instruction, right);
        assert(same(expected, left) && same(expected, right), "handler identities");
        kleisli!(tickReceipt, tick)(state, instruction, left);
        kleisli!(tick, receiptTick)(state, instruction, right);
        assert(same(left, right), "ordered effect associativity");
        assert(state.value == value, "handlers changed immutable input");
        Result!ulong result, mapped;
        ok(value, result);
        bind!plusOne(result, mapped);
        assert(mapped.match!((SlonError _) => false, (ref const ulong n) => n == value + 1), "Result bind");
        fmap!doubleValue(result, mapped);
        assert(mapped.match!((SlonError _) => false, (ref const ulong n) => n == value * 2), "Result fmap");
        checks += 5;
    }
    const exhausted = Counter(ulong.max);
    Result!(Plan!Counter) failed;
    kleisli!(tick, receipt)(exhausted, instruction, failed);
    assert(failed.match!((SlonError e) => e.kind == ErrKind.overflow,
            (ref const Plan!Counter _) => false), "failure must short-circuit effects");
    Plan!Counter full;
    full.effectCount = maxEffects;
    Result!(Plan!Counter) overflow;
    planBind!receipt(full, instruction, overflow);
    assert(overflow.match!((SlonError e) => e.kind == ErrKind.capacity,
            (ref const Plan!Counter _) => false), "bounded effect overflow");
    checks += 2;

    return checks;
}

private size_t lifecycleChecks()
{
    size_t checks;
    const original = initial();
    foreach (tag; cast(uint) Op.settleExpense + 1 .. 256)
    {
        Instruction unknown;
        unknown.op = cast(Op) tag;
        Result!(Plan!AgentState) rejected;
        agentHandler(original, unknown, rejected);
        assert(rejected.match!((SlonError e) => e.kind == ErrKind.badInstruction,
                (ref const Plan!AgentState _) => false), "unknown command must be a total error");
        checks++;
    }
    Instruction resume;
    resume.op = Op.setPaused;
    Result!(Plan!AgentState) result;
    agentHandler(original, resume, result);
    assert(result.match!((SlonError e) => e.kind == ErrKind.unauthorized,
            (ref const Plan!AgentState _) => false), "missing authority proof");
    resume.adminAuthorized = true;
    agentHandler(original, resume, result);
    AgentState active;
    result.match!((SlonError _) { assert(false, "authorized resume failed"); }, (ref const Plan!AgentState plan) {
        assert(plan.effectCount == 1 && plan.effects[0].tag == FxTag.persistCore);
        active = plan.state;
    });
    assert(original.core.mode == Mode.paused, "plan construction changed caller state");
    Instruction prepareInstruction;
    prepareInstruction.op = Op.prepare;
    prepareInstruction.slot = 105;
    prepareInstruction.cash = 200;
    prepareInstruction.intent.policyEpoch = 1;
    prepareInstruction.intent.sequence = 1;
    prepareInstruction.intent.earliestSlot = 105;
    prepareInstruction.intent.deadlineSlot = 110;
    prepareInstruction.intent.maximumDebit = 30;
    prepareInstruction.intent.maximumLocked = 20;
    prepareInstruction.intent.commitment[] = 7;
    prepareInstruction.intent.capability[] = 8;
    const before = active;
    agentHandler(before, prepareInstruction, result);
    AgentState prepared;
    result.match!((SlonError _) { assert(false, "prepare failed"); }, (ref const Plan!AgentState plan) {
        assert(plan.state.core.reserved == 50 && plan.effectCount == 2);
        assert(plan.effects[0].tag == FxTag.persistJournal);
        assert(plan.effects[1].tag == FxTag.persistCore);
        prepared = plan.state;
    });
    assert(before == active, "preparation must preserve input");
    checks += expenseCleanupChecks(prepared);
    Instruction expired;
    expired.op = Op.expire;
    expired.slot = 111;
    agentHandler(prepared, expired, result);
    AgentState terminal;
    result.match!((SlonError _) { assert(false); }, (ref const Plan!AgentState plan) {
        terminal = plan.state;
    });
    checks += paidRecoveryChecks(terminal);
    Instruction recovery;
    recovery.op = Op.recoverExpired;
    agentHandler(terminal, recovery, result);
    assert(result.match!((SlonError e) => e.kind == ErrKind.unauthorized,
            (ref const Plan!AgentState _) => false), "cleanup needs account evidence");
    recovery.recoveryVerified = true;
    agentHandler(terminal, recovery, result);
    AgentState recovered;
    result.match!((SlonError _) { assert(false); }, (ref const Plan!AgentState plan) {
        recovered = plan.state;
    });
    Instruction archiveInstruction;
    archiveInstruction.op = Op.archive;
    agentHandler(recovered, archiveInstruction, result);
    result.match!((SlonError _) { assert(false, "archive failed"); }, (ref const Plan!AgentState plan) {
        assert(plan.effectCount == 3);
        assert(plan.effects[0].tag == FxTag.appendReceipt && plan.effects[0].a == 1);
        assert(plan.effects[1].tag == FxTag.persistJournal);
        assert(plan.effects[2].tag == FxTag.persistCore);
        assert(plan.state.journal.phase == Phase.idle);
    });
    checks += 7;
    return checks;
}

private size_t expenseCleanupChecks(ref const AgentState prepared)
{
    Instruction instruction;
    instruction.op = Op.settleExpense;
    instruction.slot = 105;
    instruction.recoveryVerified = instruction.settlementVerified = true;
    instruction.settlement.resourcesReleased = true;
    instruction.settlement.commitment[] = 13;
    instruction.settlement.spent = 25;
    Result!(Plan!AgentState) result;
    size_t checks;
    foreach (tag; 0 .. 256)
    {
        AgentState state = prepared;
        state.core.mode = cast(Mode) tag;
        const before = state;
        agentHandler(state, instruction, result);
        const success = result.match!((SlonError _) => false, (ref const Plan!AgentState plan) {
            assert(plan.effectCount == 2 && plan.state.core.reserved == 0);
            assert(plan.state.core.mode == state.core.mode);
            assert(plan.state.core.totalSpent == 25 && plan.state.core.totalEarned == 0);
            assert(plan.state.journal.spent == 25 && plan.state.journal.received == 0);
            return true;
        });
        assert(success == (tag <= cast(uint) Mode.windDown));
        assert(state == before);
        ++checks;
    }
    AgentState paused = prepared;
    paused.core.mode = Mode.paused;
    const before = paused;
    foreach (flags; 0 .. 4)
    {
        Instruction candidate = instruction;
        candidate.recoveryVerified = (flags & 1) != 0;
        candidate.settlementVerified = (flags & 2) != 0;
        agentHandler(paused, candidate, result);
        assert(result.match!((SlonError e) => e.kind == ErrKind.unauthorized && flags != 3,
                (ref const Plan!AgentState _) => flags == 3));
        assert(paused == before);
        ++checks;
    }
    foreach (fault; 0 .. 6)
    {
        Instruction candidate = instruction;
        switch (fault)
        {
        case 0:
            candidate.settlement.received = 1;
            break;
        case 1:
            candidate.settlement.resourcesReleased = false;
            break;
        case 2:
            candidate.settlement.spent = 31;
            break;
        case 3:
            candidate.settlement.commitment[] = 0;
            break;
        case 4:
            candidate.slot = 0;
            break;
        case 5:
            candidate.slot = 111;
            break;
        default:
            assert(false);
        }
        agentHandler(paused, candidate, result);
        assert(result.match!((SlonError _) => true, (ref const Plan!AgentState _) => false));
        assert(paused == before);
        ++checks;
    }
    instruction.op = Op.complete;
    agentHandler(paused, instruction, result);
    assert(result.match!((SlonError e) => e.detail == StateStatus.paused,
            (ref const Plan!AgentState _) => false), "expense cleanup must not enable ordinary completion");
    assert(paused == before);
    return checks + 1;
}

private size_t paidRecoveryChecks(ref const AgentState terminal)
{
    Instruction instruction;
    instruction.op = Op.reconcileExpired;
    instruction.slot = 120;
    instruction.settlement.resourcesReleased = true;
    instruction.settlement.commitment[] = 12;
    instruction.settlement.spent = 25;
    Result!(Plan!AgentState) result;
    const before = terminal;
    foreach (flags; 0 .. 4)
    {
        instruction.recoveryVerified = (flags & 1) != 0;
        instruction.settlementVerified = (flags & 2) != 0;
        agentHandler(terminal, instruction, result);
        if (flags != 3)
        {
            assert(result.match!((SlonError e) => e.kind == ErrKind.unauthorized,
                    (ref const Plan!AgentState _) => false));
            continue;
        }
        result.match!((SlonError _) { assert(false); }, (ref const Plan!AgentState plan) {
            assert(plan.effectCount == 2);
            assert(plan.effects[0] == Fx(FxTag.persistJournal, terminal.journal.revision + 1,
                terminal.journal.revision));
            assert(plan.effects[1] == Fx(FxTag.persistCore, terminal.core.revision + 1,
                terminal.core.revision));
            assert(plan.state.journal.outcome == Outcome.deadlineReconciled);
            assert(plan.state.core.totalSpent == 25 && plan.state.core.totalEarned == 0);
            assert(plan.state.core.reserved == 0);
        });
    }
    instruction.settlement.received = 1;
    agentHandler(terminal, instruction, result);
    assert(result.match!((SlonError e) => e.detail == StateStatus.invalid,
            (ref const Plan!AgentState _) => false), "failure must replace the successful plan");
    assert(terminal == before, "reconciliation must preserve its input");
    return 6;
}

private bool positiveCounter(ref const Counter value) @safe pure nothrow @nogc
{
    return value.value != 0;
}

private ulong boundedCounter(ref const Counter value) @safe pure nothrow @nogc
{
    return value.value <= 10 ? 0 : 901;
}

private void incrementCounter(ref const Counter value, ref Result!Counter output) @safe pure nothrow @nogc
{
    const next = Counter(value.value + 1);
    ok(next, output);
}

private void projectCounter(ref const Counter value, ref Result!ulong output) @safe pure nothrow @nogc
{
    const projected = value.value * 2;
    ok(projected, output);
}

private struct Prefix
{
    const(ubyte)[] bytes;
}

private bool hasPrefix(ref const Prefix value) @safe pure nothrow @nogc
{
    return value.bytes.length != 0;
}

private bool prefixOne(ref const Prefix value) @safe pure nothrow @nogc
{
    return value.bytes[0] == 1;
}

private size_t pipelineChecks()
{
    size_t checks;
    foreach (ulong value; 0 .. 12)
    {
        const input = Counter(value);
        Result!ulong output;
        const previous = 999UL;
        ok(previous, output);
        pipeline!(
                require!(positiveCounter, 900, ErrKind.unauthorized),
                incrementCounter,
                validated!boundedCounter,
                projectCounter
        )(input, output);
        output.match!((ref const SlonError error) {
            assert(value == 0 || value >= 10);
            assert(error.detail == (value == 0 ? 900 : 901));
            assert(error.kind == (value == 0 ? ErrKind.unauthorized : ErrKind.badInstruction));
        }, (ref const ulong result) { assert(value > 0 && value < 10); assert(result == (value + 1) * 2); });
        assert(input.value == value);
        checks++;
    }
    const absent = Prefix(null);
    assert(!allOf!(hasPrefix, prefixOne)(absent), "bounded lazy conjunction");
    Result!Prefix prefix;
    pipeline!(require!(hasPrefix, 902), require!(prefixOne, 903))(absent, prefix);
    assert(prefix.match!((ref const SlonError error) => error.detail == 902,
            (ref const Prefix _) => false), "later predicate must not evaluate an invalid view");
    assert(allOf!()(absent), "empty conjunction is identity");
    const valid = Counter(7);
    Result!Counter same;
    pipeline!(require!(positiveCounter, 900))(valid, same);
    assert(same.match!((ref const SlonError _) => false,
            (ref const Counter value) => value == valid), "final validation retains value");
    struct Record
    {
        ulong first, second;
    }

    struct Patch
    {
        ulong second;
    }

    const before = Record(3, 5);
    const change = Patch(9);
    Record after;
    updated(before, change, after);
    assert(before == Record(3, 5) && after == Record(3, 9), "typed patch preserves untouched fields and source");
    return checks + 5;
}

private struct FalseValidationMarker
{
    enum preservesInput = false;
}

private struct NonBooleanValidationMarker
{
    enum preservesInput = 1;
}

private struct InvalidValidationWitness
{
    enum preservesInput = true;

    static void run(ref const Counter input, ref Result!Counter output) @safe pure nothrow @nogc
    {
        ok(input, output);
    }

    static void verify(ref const Counter _, ref Result!bool output) @safe pure nothrow @nogc
    {
        const invalid = false;
        ok(invalid, output);
    }
}

private void stopPipeline(ref const Counter _, ref Result!Counter output) @safe pure nothrow @nogc
{
    fail(ErrKind.insufficient, 904, output);
}

private void unreachableProjection(ref const Counter _, ref Result!ulong output) @safe pure nothrow @nogc
{
    fail(ErrKind.badState, 905, output);
    assert(false, "A failed pipeline must not evaluate its continuation");
}

private size_t pipelineBoundaryChecks()
{
    const input = Counter(7);
    Result!ulong result;
    static assert(!__traits(compiles, pipeline!(FalseValidationMarker, projectCounter)(input, result)),
            "A false marker must not be interpreted as input preservation");
    static assert(!__traits(compiles, pipeline!(NonBooleanValidationMarker, projectCounter)(input, result)),
            "A similarly named non-boolean member must not select the validation protocol");
    pipeline!(InvalidValidationWitness, unreachableProjection)(input, result);
    assert(result.match!((ref const SlonError error) => error.kind == ErrKind.badState && error
            .detail == 502,
            (ref const ulong _) => false), "An invalid validation witness fails closed");
    pipeline!(require!(positiveCounter, 900), stopPipeline, unreachableProjection)(input, result);
    assert(result.match!((ref const SlonError error) => error.kind == ErrKind.insufficient && error
            .detail == 904,
            (ref const ulong _) => false), "Transform errors stop later arrows unchanged");

    struct Record
    {
        ulong first, second;
        ubyte[32] identity;
    }

    struct Patch
    {
        ulong second;
    }

    Record aliased;
    aliased.first = 3;
    aliased.second = 5;
    aliased.identity[] = 17;
    const before = aliased;
    const patch = Patch(9);
    updated(aliased, patch, aliased);
    assert(aliased.first == before.first && aliased.second == 9 && aliased.identity == before.identity,
            "An explicitly aliased destination receives the complete staged patch");
    struct UnknownPatch
    {
        ulong absent;
    }

    const unknown = UnknownPatch(1);
    static assert(!__traits(compiles, updated(before, unknown, aliased)),
            "Unknown patch fields are compile-time errors");
    assert(input.value == 7, "All pipeline inputs remain unchanged");
    return 7;
}

int main()
{
    const checks = algebraChecks() + lifecycleChecks() + pipelineChecks() + pipelineBoundaryChecks();
    writeln("PASS ", checks,
            " Slonad checks: identities, associativity, total errors, " ~
            "bounded effects and immutable state");
    return 0;
}
