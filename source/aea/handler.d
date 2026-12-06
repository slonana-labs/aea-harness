/// Slonad business core. The input state is immutable to every handler. Effects
/// are inspected as data; only an interpreter may persist their described result.
module aea.handler;

import aea.slonad;
import aea.state;

@safe pure nothrow @nogc:

struct AgentState
{
    Core core;
    Journal journal;
}

enum Op : ubyte
{
    prepare,
    complete,
    expire,
    recoverExpired,
    archive,
    setPaused,
    configure,
    coordinate,
    reconcileExpired,
    settleExpense,
}

/// Observations and administrative/settlement proofs come from an authenticated
/// boundary. This is a typed internal instruction, not a public wire capability.
struct Instruction
{
    Op op;
    ulong slot;
    ulong cash;
    bool paused;
    bool adminAuthorized;
    bool settlementVerified;
    bool recoveryVerified;
    Intent intent;
    Settlement settlement;
    Policy policy;
}

alias Handler(S, I = Instruction) = void function(
        scope ref const S, scope ref const I, ref Result!(Plan!S))
pure @safe nothrow @nogc;

private enum Changes : ubyte
{
    core,
    coreAndJournal,
    archive,
}

private struct HandlerInput
{
    AgentState state;
    Instruction instruction;
}

private struct Predecessor
{
    ulong coreRevision, journalRevision, sequence, archivedSequence;
}

private struct Candidate
{
    AgentState state;
    Predecessor previous;
    StateStatus status;
    Changes changes;
}

static assert(Result!Candidate.sizeof <= 1024);

private ErrKind failureKind(StateStatus status)
{
    switch (status)
    {
    case StateStatus.budget:
        return ErrKind.insufficient;
    case StateStatus.overflow:
        return ErrKind.overflow;
    case StateStatus.capacity:
        return ErrKind.capacity;
    default:
        return ErrKind.badState;
    }
}

private bool validInput(ref const HandlerInput input)
{
    return validatePair(input.state.core, input.state.journal) == StateStatus.ok;
}

private bool knownInstruction(ref const HandlerInput input)
{
    return input.instruction.op <= Op.settleExpense;
}

private bool authorized(ref const HandlerInput input)
{
    switch (input.instruction.op)
    {
    case Op.setPaused:
    case Op.configure:
        return input.instruction.adminAuthorized;
    case Op.complete:
        return input.instruction.settlementVerified;
    case Op.recoverExpired:
        return input.instruction.recoveryVerified;
    case Op.reconcileExpired:
    case Op.settleExpense:
        return input.instruction.recoveryVerified && input.instruction.settlementVerified;
    case Op.prepare:
    case Op.expire:
    case Op.archive:
    case Op.coordinate:
        return true;
    default:
        return false;
    }
}

private void validConstruction(ref const Candidate candidate, ref Result!Candidate output)
{
    candidate.status == StateStatus.ok ? ok(candidate, output) : fail(failureKind(candidate.status), cast(
            ulong) candidate.status, output);
}

private bool validCandidate(ref const Candidate candidate)
{
    return validatePair(candidate.state.core, candidate.state.journal) == StateStatus.ok;
}

/// Explicit destination construction avoids the SBF backend's aggregate-literal
/// temporaries. Only this fresh value is populated; no input or account aliases it.
pragma(inline, false)
private void planValue(ubyte count)(ref const AgentState state,
        ref const Fx[maxEffects] effects, ref Result!(Plan!AgentState) output)
{
    Plan!AgentState plan;
    plan.state = state;
    plan.effects = effects;
    plan.effectCount = count;
    ok(plan, output);
}

private void corePlan(ref const Candidate candidate, ref Result!(Plan!AgentState) output)
{
    const Fx[maxEffects] effects = [
        Fx(FxTag.persistCore, candidate.state.core.revision, candidate.previous.coreRevision),
        Fx.init, Fx.init, Fx.init, Fx.init
    ];
    planValue!1(candidate.state, effects, output);
}

private void journalPlan(ref const Candidate candidate, ref Result!(Plan!AgentState) output)
{
    const Fx[maxEffects] effects = [
        Fx(FxTag.persistJournal, candidate.state.journal.revision, candidate.previous.journalRevision),
        Fx(FxTag.persistCore, candidate.state.core.revision, candidate.previous.coreRevision),
        Fx.init, Fx.init, Fx.init
    ];
    planValue!2(candidate.state, effects, output);
}

private void archivePlan(ref const Candidate candidate, ref Result!(Plan!AgentState) output)
{
    const Fx[maxEffects] effects = [
        Fx(FxTag.appendReceipt, candidate.previous.sequence, candidate.previous.archivedSequence),
        Fx(FxTag.persistJournal, candidate.state.journal.revision, candidate.previous.journalRevision),
        Fx(FxTag.persistCore, candidate.state.core.revision, candidate.previous.coreRevision),
        Fx.init, Fx.init
    ];
    planValue!3(candidate.state, effects, output);
}

private void planned(ref const Candidate candidate, ref Result!(Plan!AgentState) output)
{
    switch (candidate.changes)
    {
    case Changes.core:
        return corePlan(candidate, output);
    case Changes.coreAndJournal:
        return journalPlan(candidate, output);
    case Changes.archive:
        return archivePlan(candidate, output);
    default:
        return fail(ErrKind.badState, StateStatus.invalid, output);
    }
}

/// The legacy state constructors fill a private fresh value. Their explicit
/// destination is confined here; the composed handler exposes only an owned plan.
private void constructed(alias recipe, Changes changes)(ref const HandlerInput input,
        ref Result!(Plan!AgentState) output)
{
    AgentState next = input.state;
    const status = recipe(next, input.instruction);
    const previous = Predecessor(input.state.core.revision, input.state.journal.revision,
            input.state.journal.sequence, input.state.core.archivedSequence);
    const candidate = Candidate(next, previous, status, changes);
    pipeline!(
            validConstruction,
            require!(validCandidate, StateStatus.invalid, ErrKind.badState),
            planned
    )(candidate, output);
}

private StateStatus prepared(ref AgentState next, ref const Instruction instruction)
{
    return prepare(next.core, next.journal, instruction.intent, instruction.slot, instruction.cash);
}

private StateStatus completed(ref AgentState next, ref const Instruction instruction)
{
    return complete(next.core, next.journal, instruction.settlement, instruction.slot);
}

private StateStatus expired(ref AgentState next, ref const Instruction instruction)
{
    return expire(next.core, next.journal, instruction.slot);
}

private StateStatus recovered(ref AgentState next, ref const Instruction _)
{
    return recoverExpired(next.core, next.journal);
}

private StateStatus archived(ref AgentState next, ref const Instruction _)
{
    return archive(next.core, next.journal);
}

private StateStatus paused(ref AgentState next, ref const Instruction instruction)
{
    return setPaused(next.core, instruction.paused);
}

private StateStatus configured(ref AgentState next, ref const Instruction instruction)
{
    return configure(next.core, instruction.policy, instruction.slot);
}

private StateStatus coordinated(ref AgentState next, ref const Instruction instruction)
{
    return coordinate(next.core, instruction.slot, instruction.cash);
}

private StateStatus reconciled(ref AgentState next, ref const Instruction instruction)
{
    return reconcileExpired(next.core, next.journal, instruction.settlement, instruction.slot);
}

private StateStatus expenseSettled(ref AgentState next, ref const Instruction instruction)
{
    return settleExpense(next.core, next.journal, instruction.settlement, instruction.slot);
}

private void selected(ref const HandlerInput input, ref Result!(Plan!AgentState) output)
{
    switch (input.instruction.op)
    {
    case Op.prepare:
        return constructed!(prepared, Changes.coreAndJournal)(input, output);
    case Op.complete:
        return constructed!(completed, Changes.coreAndJournal)(input, output);
    case Op.expire:
        return constructed!(expired, Changes.coreAndJournal)(input, output);
    case Op.recoverExpired:
        return constructed!(recovered, Changes.coreAndJournal)(input, output);
    case Op.archive:
        return constructed!(archived, Changes.archive)(input, output);
    case Op.setPaused:
        return constructed!(paused, Changes.core)(input, output);
    case Op.configure:
        return constructed!(configured, Changes.core)(input, output);
    case Op.coordinate:
        return constructed!(coordinated, Changes.core)(input, output);
    case Op.reconcileExpired:
        return constructed!(reconciled, Changes.coreAndJournal)(input, output);
    case Op.settleExpense:
        return constructed!(expenseSettled, Changes.coreAndJournal)(input, output);
    default:
        return fail(ErrKind.badInstruction, StateStatus.schema, output);
    }
}

/// A pure composition over owned input values. No caller state or effect list
/// is mutated, and every successful result owns its complete state and effects.
void agentHandler(scope ref const AgentState state, scope ref const Instruction instruction,
        ref Result!(Plan!AgentState) output)
{
    const input = HandlerInput(state, instruction);
    pipeline!(
            require!(validInput, StateStatus.invalid, ErrKind.badState),
            require!(knownInstruction, StateStatus.schema),
            require!(authorized, 601, ErrKind.unauthorized),
            selected
    )(input, output);
}
