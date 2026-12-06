/// Detail attempts are children of immutable observed list records, not queue entries.
module aea.detail_state;

import aea.bytes;
import aea.executable;
import aea.probe_state;
import aea.slonad;
import aea.state;

@safe pure nothrow @nogc:

struct BeginDetail
{
    BeginProbe funding;
    ubyte ordinal, opcode;
}

private bool equalCode(ref const CodeIdentity left, ref const CodeIdentity right)
{
    ubyte[192] a, b;
    if (encodeIdentity(left, a[]) != ExecutableStatus.ok)
        return false;
    if (encodeIdentity(right, b[]) != ExecutableStatus.ok)
        return false;
    return equalBytes(a[], b[]);
}

private AttemptStatus source(ref const Core core, ref const ProbeAttempt parent)
{
    if (validateCore(core) != StateStatus.ok || validateAttempt(parent) != AttemptStatus.ok)
        return AttemptStatus.shape;
    if (parent.method != 0 || parent.phase != AttemptPhase.observed)
        return AttemptStatus.shape;
    return equalBytes(core.agent[], parent.agent[]) ? AttemptStatus.ok : AttemptStatus.binding;
}

private bool currentPolicy(ref const Core core, ref const ProbeAttempt attempt)
{
    return core.policyEpoch == attempt.policyEpoch && equalBytes(core.policyHash[], attempt
            .policyHash[]);
}

void beginDetail(ref const Core core, ref const ProbeAttempt parent,
        ref const BeginDetail observed, ref Result!(Plan!ProbeAttempt) result)
{
    auto status = source(core, parent);
    if (status == AttemptStatus.ok)
        status = active(core, observed.funding.slot);
    if (status != AttemptStatus.ok)
    {
        fail(ErrKind.badState, status, result);
        return;
    }
    if (observed.funding.rejection != 0)
    {
        fail(ErrKind.badState, AttemptStatus.observation, result);
        return;
    }
    if (!currentPolicy(core, parent) || !equalCode(parent.code, observed.funding.code))
    {
        fail(ErrKind.badState, AttemptStatus.stale, result);
        return;
    }
    const slot = observed.funding.slot;
    if (slot < parent.finishedSlot || slot == core.lastAdmission)
    {
        fail(ErrKind.badState, AttemptStatus.deadline, result);
        return;
    }
    ref const BeginProbe funding = observed.funding;
    const debit = funding.rent > funding.balance ? funding.rent - funding.balance : 0;
    if (funding.rent == 0 || debit > funding.maximumDebit || debit > funding.payerBalance)
    {
        fail(ErrKind.badState, AttemptStatus.budget, result);
        return;
    }
    Plan!ProbeAttempt plan;
    pure_(parent, plan);
    ref ProbeAttempt next = plan.state;
    next.revision = 1;
    next.coreRevision = core.revision;
    next.discoveryRevision = parent.revision;
    next.payer = funding.payer;
    next.debit = debit;
    next.preparedSlot = slot;
    const remaining = core.lastAdmission - slot;
    next.deadline = slot + (remaining < probeLifetimeSlots ? remaining : probeLifetimeSlots);
    next.finishedSlot = 0;
    next.responseLength = 0;
    next.responseHash[] = 0;
    next.transportCode = 0;
    next.phase = AttemptPhase.prepared;
    next.parentHash = parent.responseHash;
    next.method = 1;
    next.opcode = observed.opcode;
    next.ordinal = observed.ordinal;
    if (validateAttempt(next) != AttemptStatus.ok)
    {
        fail(ErrKind.badState, AttemptStatus.shape, result);
        return;
    }
    plan.effects[0] = Fx(FxTag.provisionAccount, 2, debit);
    plan.effects[1] = Fx(FxTag.persistProbe, 1, 0);
    plan.effectCount = 2;
    ok(plan, result);
}

private AttemptStatus pendingDetail(ref const Core core, ref const ProbeAttempt parent,
        ref const ProbeAttempt attempt)
{
    const status = source(core, parent);
    if (status != AttemptStatus.ok)
        return status;
    if (validateAttempt(attempt) != AttemptStatus.ok || attempt.phase != AttemptPhase.prepared)
        return AttemptStatus.shape;
    if (attempt.method != 1 || attempt.nonce != parent.nonce || attempt.discoveryRevision != parent
            .revision)
        return AttemptStatus.binding;
    if (!equalBytes(attempt.agent[], parent.agent[]) || !equalBytes(attempt.parentHash[], parent
            .responseHash[]))
        return AttemptStatus.binding;
    if (attempt.generation != parent.generation || attempt.position != parent.position)
        return AttemptStatus.binding;
    if (!equalBytes(attempt.page[], parent.page[]) || !equalCode(attempt.code, parent.code))
        return AttemptStatus.binding;
    return AttemptStatus.ok;
}

AttemptStatus canRunDetail(ref const Core core, ref const ProbeAttempt parent,
        ref const ProbeAttempt attempt, ulong slot)
{
    auto status = pendingDetail(core, parent, attempt);
    if (status == AttemptStatus.ok)
        status = active(core, slot);
    if (status != AttemptStatus.ok)
        return status;
    if (slot <= attempt.preparedSlot || slot > attempt.deadline)
        return AttemptStatus.deadline;
    return currentPolicy(core, attempt) ? AttemptStatus.ok : AttemptStatus.stale;
}

void finishDetail(ref const Core core, ref const ProbeAttempt parent, ref const ProbeAttempt attempt,
        ref const ProbeObservation observed, ref Result!(Plan!ProbeAttempt) result)
{
    auto status = pendingDetail(core, parent, attempt);
    if (!observed.timeout)
        status = canRunDetail(core, parent, attempt, observed.slot);
    if (status != AttemptStatus.ok)
    {
        fail(ErrKind.badState, status, result);
        return;
    }
    if (observed.timeout && observed.slot <= attempt.deadline)
    {
        fail(ErrKind.badState, AttemptStatus.deadline, result);
        return;
    }
    Plan!ProbeAttempt plan;
    pure_(attempt, plan);
    ref ProbeAttempt next = plan.state;
    next.revision = 2;
    next.finishedSlot = observed.slot;
    next.phase = observed.timeout ? AttemptPhase.unresolved : observed.transportCode
        ? AttemptPhase.rejected : AttemptPhase.observed;
    next.transportCode = observed.transportCode;
    next.responseLength = observed.length;
    next.responseHash = observed.responseHash;
    if (validateAttempt(next) != AttemptStatus.ok)
    {
        fail(ErrKind.badState, AttemptStatus.observation, result);
        return;
    }
    plan.effects[0] = Fx(FxTag.persistProbe, 2, 1);
    plan.effectCount = 1;
    ok(plan, result);
}
