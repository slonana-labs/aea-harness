/// Durable accountless probe decisions. Every attempt is a separate retained PDA.
module aea.probe_state;

import aea.bytes;
import aea.discovery;
import aea.executable;
import aea.executable_rejection : validRejection;
import aea.slonad;
import aea.state;

@safe pure nothrow @nogc:

enum size_t attemptHeaderBytes = 512;
enum size_t attemptBytes = 1536;
enum ulong probeLifetimeSlots = 10_000;

enum AttemptStatus : ulong
{
    ok,
    shape = 820,
    binding,
    stale,
    paused,
    busy,
    deadline,
    budget,
    address,
    observation,
    postcondition,
}

enum AttemptPhase : ubyte
{
    invalid,
    prepared,
    observed,
    rejected,
    unresolved,
    incompatible
}

struct ProbeAttempt
{
    ulong revision;
    ubyte[32] agent, policyHash, page, responseHash, payer;
    CodeIdentity code;
    ulong nonce, policyEpoch, coreRevision, discoveryRevision, generation;
    ulong preparedSlot, deadline, finishedSlot, debit, transportCode;
    uint position;
    ushort responseLength;
    AttemptPhase phase;
    ubyte[32] parentHash;
    ubyte method, opcode, ordinal; // list=0; detail=1, authenticated parent-list ordinal
}

struct BeginProbe
{
    CodeIdentity code;
    ubyte[32] payer;
    ulong slot, rent, balance, payerBalance, maximumDebit;
    ulong rejection;
}

struct ProbeObservation
{
    ulong slot, transportCode;
    ushort length;
    ubyte[32] responseHash;
    bool timeout;
}

private bool blank(const(ubyte)[] bytes)
{
    return allZero(bytes);
}

private bool validCode(ref const CodeIdentity code)
{
    if (code.kind == LoaderKind.invalid || code.kind > LoaderKind.upgradeable)
        return false;
    if (blank(code.program[]) || blank(code.loader[]) || blank(code.digest[]))
        return false;
    if (code.programBytes > 1_048_576 || code.dataBytes > 1_048_576)
        return false;
    if (!code.authorityPresent && !blank(code.authority[]))
        return false;
    if (code.kind == LoaderKind.upgradeable)
    {
        if (code.programBytes != 36 || code.dataBytes < 109)
            return false;
        return !blank(code.programData[]);
    }
    if (code.programBytes < 64 || code.dataBytes != 0)
        return false;
    if (code.authorityPresent || code.upgradeSlot != 0)
        return false;
    return blank(code.programData[]) && blank(code.authority[]);
}

private bool validOutcome(ref const ProbeAttempt state)
{
    if (state.phase < AttemptPhase.prepared || state.phase > AttemptPhase.incompatible)
        return false;
    final switch (state.phase)
    {
    case AttemptPhase.invalid:
        return false;
    case AttemptPhase.incompatible:
        return incompatibleOutcome(state);
    case AttemptPhase.prepared:
        return preparedOutcome(state);
    case AttemptPhase.observed:
        if (state.responseLength == 0 || state.responseLength > 1024 || state.transportCode != 0)
            return false;
        return !blank(state.responseHash[]);
    case AttemptPhase.rejected:
        if (state.transportCode < 722 || state.transportCode > 724)
            return false;
        return state.responseLength == 0 && blank(state.responseHash[]);
    case AttemptPhase.unresolved:
        if (state.finishedSlot <= state.deadline || state.transportCode != 0)
            return false;
        return state.responseLength == 0 && blank(state.responseHash[]);
    }
}

private bool incompatibleOutcome(ref const ProbeAttempt state)
{
    if (state.method != 0 || state.revision != 1 || state.finishedSlot != state.preparedSlot)
        return false;
    return state.responseLength == 0 && blank(state.responseHash[]);
}

private bool initialDisposition(AttemptPhase phase)
{
    return phase == AttemptPhase.prepared || phase == AttemptPhase.incompatible;
}

private bool preparedOutcome(ref const ProbeAttempt state)
{
    if (state.revision != 1 || state.finishedSlot != 0 || state.transportCode != 0)
        return false;
    return state.responseLength == 0 && blank(state.responseHash[]);
}

AttemptStatus validateAttempt(ref const ProbeAttempt state)
{
    if (!validMethod(state))
        return AttemptStatus.shape;
    if (state.revision == 0 || state.nonce == 0 || state.policyEpoch == 0)
        return AttemptStatus.shape;
    if (state.coreRevision == 0 || state.discoveryRevision == 0 || state.generation == 0)
        return AttemptStatus.shape;
    if (blank(state.agent[]) || blank(state.page[]) || blank(state.payer[]))
        return AttemptStatus.shape;
    const codeValid = state.phase == AttemptPhase.incompatible
        ? validRejection(state.code, state.transportCode) : validCode(state.code);
    if (!codeValid || !validOutcome(state))
        return AttemptStatus.shape;
    if (state.deadline <= state.preparedSlot)
        return AttemptStatus.shape;
    if (state.deadline - state.preparedSlot > probeLifetimeSlots)
        return AttemptStatus.shape;
    return validFinishedSlot(state) ? AttemptStatus.ok : AttemptStatus.shape;
}

private bool validFinishedSlot(ref const ProbeAttempt state)
{
    if (!initialDisposition(state.phase))
    {
        if (state.revision != 2 || state.finishedSlot <= state.preparedSlot)
            return false;
        if (state.phase != AttemptPhase.unresolved && state.finishedSlot > state.deadline)
            return false;
    }
    return true;
}

private bool validMethod(ref const ProbeAttempt state)
{
    switch (state.method)
    {
    case 0:
        return state.opcode == 0 && state.ordinal == 0 && blank(state.parentHash[]);
    case 1:
        return state.ordinal < 27 && !blank(state.parentHash[]);
    default:
        return false;
    }
}

package(aea) AttemptStatus active(ref const Core core, ulong slot)
{
    if (core.mode > Mode.closed)
        return AttemptStatus.shape;
    final switch (core.mode)
    {
    case Mode.active:
    case Mode.conserve:
        break;
    case Mode.paused:
    case Mode.hibernate:
    case Mode.windDown:
    case Mode.closed:
        return AttemptStatus.paused;
    }
    if (core.phase != Phase.idle)
        return AttemptStatus.busy;
    if (slot < core.windowStart || slot > core.lastAdmission)
        return AttemptStatus.deadline;
    return AttemptStatus.ok;
}

private AttemptStatus binding(ref const Core core, ref const DiscoveryState discovery)
{
    if (validateCore(core) != StateStatus.ok || validateDiscovery(discovery) != DiscoveryStatus.ok)
        return AttemptStatus.shape;
    if (!equalBytes(core.agent[], discovery.agent[]))
        return AttemptStatus.binding;
    if (discovery.revision == ulong.max)
        return AttemptStatus.stale;
    if (discovery.queued == 0)
        return AttemptStatus.busy;
    return AttemptStatus.ok;
}

private void reject(AttemptStatus status, ref Result!(Plan!ProbeAttempt) result)
{
    fail(ErrKind.badState, status, result);
}

void beginProbe(ref const Core core, ref const DiscoveryState discovery,
        ref const BeginProbe observed, ref Result!(Plan!ProbeAttempt) result)
{
    auto status = binding(core, discovery);
    if (status == AttemptStatus.ok)
        status = active(core, observed.slot);
    if (status != AttemptStatus.ok)
    {
        reject(status, result);
        return;
    }
    if (discovery.activeProbe != 0)
    {
        reject(AttemptStatus.busy, result);
        return;
    }
    const codeValid = observed.rejection ? validRejection(observed.code, observed.rejection) : validCode(
            observed.code);
    if (!codeValid || !equalBytes(observed.code.program[], discovery.candidates[0]
            .program[]))
    {
        reject(AttemptStatus.binding, result);
        return;
    }
    if (observed.slot < discovery.lastScanSlot || observed.slot == core.lastAdmission)
    {
        reject(AttemptStatus.deadline, result);
        return;
    }
    const debit = observed.rent > observed.balance ? observed.rent - observed.balance : 0;
    if (observed.rent == 0 || debit > observed.maximumDebit || debit > observed.payerBalance)
    {
        reject(AttemptStatus.budget, result);
        return;
    }
    Plan!ProbeAttempt plan;
    ref ProbeAttempt next = plan.state;
    next.revision = 1;
    next.agent = core.agent;
    next.policyHash = core.policyHash;
    next.page = discovery.page;
    next.payer = observed.payer;
    next.code = observed.code;
    next.nonce = discovery.probeSequence + 1;
    next.policyEpoch = core.policyEpoch;
    next.coreRevision = core.revision;
    next.discoveryRevision = discovery.revision;
    next.generation = discovery.generation;
    next.preparedSlot = observed.slot;
    const remaining = core.lastAdmission - observed.slot;
    next.deadline = observed.slot + (remaining < probeLifetimeSlots ? remaining : probeLifetimeSlots);
    next.debit = debit;
    next.position = discovery.candidates[0].position;
    next.phase = AttemptPhase.prepared;
    if (observed.rejection)
    {
        next.phase = AttemptPhase.incompatible;
        next.finishedSlot = observed.slot;
        next.transportCode = observed.rejection;
    }
    status = validateAttempt(next);
    if (status != AttemptStatus.ok)
    {
        reject(status, result);
        return;
    }
    plan.effects[0] = Fx(FxTag.provisionAccount, 2, debit);
    plan.effects[1] = Fx(FxTag.persistProbe, 1, 0);
    plan.effects[2] = Fx(FxTag.persistDiscovery, discovery.revision + 1, discovery.revision);
    plan.effectCount = 3;
    ok(plan, result);
}

private AttemptStatus pending(ref const Core core, ref const DiscoveryState discovery, ref const ProbeAttempt attempt)
{
    const status = binding(core, discovery);
    if (status != AttemptStatus.ok)
        return status;
    if (validateAttempt(attempt) != AttemptStatus.ok || attempt.phase != AttemptPhase.prepared)
        return AttemptStatus.shape;
    if (attempt.method != 0)
        return AttemptStatus.shape;
    if (!equalBytes(attempt.agent[], core.agent[]) || !equalBytes(attempt.page[], discovery.page[]))
        return AttemptStatus.binding;
    if (attempt.nonce != discovery.activeProbe || attempt.generation != discovery.generation)
        return AttemptStatus.stale;
    if (attempt.discoveryRevision + 1 != discovery.revision)
        return AttemptStatus.stale;
    if (attempt.position != discovery.candidates[0].position)
        return AttemptStatus.binding;
    return equalBytes(attempt.code.program[], discovery.candidates[0].program[])
        ? AttemptStatus.ok : AttemptStatus.binding;
}

AttemptStatus canRunProbe(ref const Core core, ref const DiscoveryState discovery,
        ref const ProbeAttempt attempt, ulong slot)
{
    auto status = pending(core, discovery, attempt);
    if (status == AttemptStatus.ok)
        status = active(core, slot);
    if (status != AttemptStatus.ok)
        return status;
    if (slot <= attempt.preparedSlot || slot > attempt.deadline)
        return AttemptStatus.deadline;
    if (attempt.policyEpoch != core.policyEpoch || !equalBytes(attempt.policyHash[], core.policyHash[]))
        return AttemptStatus.stale;
    return AttemptStatus.ok;
}

void finishProbe(ref const Core core, ref const DiscoveryState discovery, ref const ProbeAttempt attempt,
        ref const ProbeObservation observed, ref Result!(Plan!ProbeAttempt) result)
{
    const status = observed.timeout ? pending(core, discovery, attempt) : canRunProbe(core, discovery, attempt, observed
            .slot);
    if (status != AttemptStatus.ok)
    {
        reject(status, result);
        return;
    }
    if (observed.timeout && observed.slot <= attempt.deadline)
    {
        reject(AttemptStatus.deadline, result);
        return;
    }
    Plan!ProbeAttempt plan;
    pure_(attempt, plan);
    ref ProbeAttempt next = plan.state;
    next.revision = 2;
    next.finishedSlot = observed.slot;
    next.phase = observed.timeout ? AttemptPhase.unresolved : observed.transportCode ? AttemptPhase
        .rejected : AttemptPhase.observed;
    next.transportCode = observed.transportCode;
    next.responseLength = observed.length;
    next.responseHash = observed.responseHash;
    if (validateAttempt(next) != AttemptStatus.ok)
    {
        reject(AttemptStatus.observation, result);
        return;
    }
    plan.effects[0] = Fx(FxTag.persistProbe, 2, 1);
    plan.effects[1] = Fx(FxTag.persistDiscovery, discovery.revision + 1, discovery.revision);
    plan.effectCount = 2;
    ok(plan, result);
}

/// Derive the matching queue transition from the validated attempt plan.
AttemptStatus probeDiscovery(ref const DiscoveryState before, ref const ProbeAttempt attempt,
        ref DiscoveryState output)
{
    output = DiscoveryState.init;
    if (validateDiscovery(before) != DiscoveryStatus.ok || validateAttempt(attempt) != AttemptStatus
            .ok)
        return AttemptStatus.shape;
    if (attempt.method != 0)
        return AttemptStatus.shape;
    if (before.revision == ulong.max || before.queued == 0)
        return AttemptStatus.stale;
    if (!equalBytes(before.agent[], attempt.agent[]) || !equalBytes(before.page[], attempt.page[]))
        return AttemptStatus.binding;
    if (!equalBytes(before.candidates[0].program[], attempt.code.program[]))
        return AttemptStatus.binding;
    if (before.candidates[0].position != attempt.position || before.generation != attempt.generation)
        return AttemptStatus.binding;
    DiscoveryState next = before;
    ++next.revision;
    if (initialDisposition(attempt.phase))
    {
        if (before.activeProbe != 0 || attempt.nonce != before.probeSequence + 1)
            return AttemptStatus.stale;
        if (before.revision != attempt.discoveryRevision)
            return AttemptStatus.stale;
        next.probeSequence = attempt.nonce;
        if (attempt.phase == AttemptPhase.incompatible)
            consumeHead(next);
        else
            next.activeProbe = attempt.nonce;
    }
    else
    {
        if (before.activeProbe != attempt.nonce || before.revision != attempt.discoveryRevision + 1)
            return AttemptStatus.stale;
        consumeHead(next);
    }
    if (validateDiscovery(next) != DiscoveryStatus.ok)
        return AttemptStatus.shape;
    output = next;
    return AttemptStatus.ok;
}

private void consumeHead(ref DiscoveryState next)
{
    next.activeProbe = 0;
    foreach (i; 1 .. next.queued)
        next.candidates[i - 1] = next.candidates[i];
    next.candidates[--next.queued] = Candidate.init;
}
