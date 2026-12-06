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

private void reject(StateStatus status, ref Result!(Plan!AgentState) output)
{
    ErrKind kind;
    switch (status)
    {
    case StateStatus.budget:
        kind = ErrKind.insufficient;
        break;
    case StateStatus.overflow:
        kind = ErrKind.overflow;
        break;
    case StateStatus.capacity:
        kind = ErrKind.capacity;
        break;
    default:
        kind = ErrKind.badState;
        break;
    }
    fail(kind, cast(ulong) status, output);
}

private bool authorized(scope ref const Instruction instruction)
{
    if (instruction.op > Op.settleExpense)
        return false;
    final switch (instruction.op)
    {
    case Op.setPaused:
    case Op.configure:
        return instruction.adminAuthorized;
    case Op.complete:
        return instruction.settlementVerified;
    case Op.recoverExpired:
        return instruction.recoveryVerified;
    case Op.reconcileExpired:
    case Op.settleExpense:
        return instruction.recoveryVerified && instruction.settlementVerified;
    case Op.prepare:
    case Op.expire:
    case Op.archive:
    case Op.coordinate:
        return true;
    }
}

/// Local construction may use mutation, as in the book's handlers. Neither the
/// caller's state nor any external account is mutated by this pure computation.
void agentHandler(scope ref const AgentState state, scope ref const Instruction instruction,
        ref Result!(Plan!AgentState) output)
{
    if (validatePair(state.core, state.journal) != StateStatus.ok)
    {
        reject(StateStatus.invalid, output);
        return;
    }
    if (instruction.op > Op.settleExpense)
    {
        fail(ErrKind.badInstruction, 501, output);
        return;
    }
    if (!authorized(instruction))
    {
        fail(ErrKind.unauthorized, 601, output);
        return;
    }

    AgentState next = state;
    StateStatus status;
    Changes changes;
    final switch (instruction.op)
    {
    case Op.prepare:
        status = prepare(next.core, next.journal, instruction.intent, instruction.slot, instruction
                .cash);
        changes = Changes.coreAndJournal;
        break;
    case Op.complete:
        status = complete(next.core, next.journal, instruction.settlement, instruction.slot);
        changes = Changes.coreAndJournal;
        break;
    case Op.expire:
        status = expire(next.core, next.journal, instruction.slot);
        changes = Changes.coreAndJournal;
        break;
    case Op.recoverExpired:
        status = recoverExpired(next.core, next.journal);
        changes = Changes.coreAndJournal;
        break;
    case Op.archive:
        status = archive(next.core, next.journal);
        changes = Changes.archive;
        break;
    case Op.setPaused:
        status = setPaused(next.core, instruction.paused);
        break;
    case Op.configure:
        status = configure(next.core, instruction.policy, instruction.slot);
        break;
    case Op.coordinate:
        status = coordinate(next.core, instruction.slot, instruction.cash);
        break;
    case Op.reconcileExpired:
        status = reconcileExpired(next.core, next.journal, instruction.settlement, instruction.slot);
        changes = Changes.coreAndJournal;
        break;
    case Op.settleExpense:
        status = settleExpense(next.core, next.journal, instruction.settlement, instruction.slot);
        changes = Changes.coreAndJournal;
        break;
    }
    if (status != StateStatus.ok)
    {
        reject(status, output);
        return;
    }
    if (validatePair(next.core, next.journal) != StateStatus.ok)
    {
        reject(StateStatus.invalid, output);
        return;
    }

    Plan!AgentState plan;
    pure_(next, plan);
    final switch (changes)
    {
    case Changes.archive:
        plan.effects[plan.effectCount++] = Fx(FxTag.appendReceipt, state.journal.sequence,
                state.core.archivedSequence);
        goto case Changes.coreAndJournal;
    case Changes.coreAndJournal:
        plan.effects[plan.effectCount++] = Fx(FxTag.persistJournal, next.journal.revision, state
                .journal.revision);
        goto case Changes.core;
    case Changes.core:
        plan.effects[plan.effectCount++] = Fx(FxTag.persistCore, next.core.revision, state.core
                .revision);
        break;
    }
    ok(plan, output);
}
