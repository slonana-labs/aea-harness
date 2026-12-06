/// Durable oracle question values and pure Slonad transitions. No IO authority.
module aea.oracle_intent;

import aea.bytes;
import aea.handler;
import aea.oracle_close;
import aea.oracle_request;
import aea.oracle_response;
import aea.protocol;
import aea.slonad;
import aea.state;
import aea.decision_format;

@safe pure nothrow @nogc:

enum size_t oracleIntentBytes = 6144, oracleIntentHeader = 576, oracleWireLimit = 4740;

enum OracleIntentStatus : ulong
{
    ok,
    shape = 1020,
    binding,
    phase,
    temporal,
    budget,
    commitment,
    hash,
    overlap,
}

enum OracleIntentPhase : ubyte
{
    invalid,
    prepared,
    pending,
    closed,
    abandoned,
}

struct OracleIntent
{
    ulong revision;
    ubyte[32] agent, journal, purse, response, policy, profile, candidates;
    ubyte[32] requestHash, intentHash, id, bodyHash, fulfiller;
    ulong sequence, policyEpoch, preparedSlot, earliestSlot, deadlineSlot;
    ulong requestedSlot, closedSlot, fulfilledSlot, storageDebit;
    ulong responseRent, registryTopup, requestDebit, closeRefund;
    ulong purseOpeningBalance, purseClosingBalance, purseFunding;
    ulong maximumDecisionDebit;
    DecisionFormat decisionFormat;
    DecisionPermission decisionPermission;
    OracleIntentPhase phase;
    OracleDisposition disposition;
    ubyte outcome;
    ushort httpStatus, requestLength;
    uint received, total;
}

/// Borrowed wire bytes; only the enclosing account boundary establishes owner,
/// canonical PDA, snapshot and hash provenance before using this as authority.
struct OracleIntentView
{
    OracleIntent state;
    const(ubyte)[] wire;
}

/// Exact observations from purse funding and successful Request in one transaction.
struct OracleIssue
{
    OracleRequestReceipt receipt;
    ulong openingBalance, funded;
}

private bool identities(ref const OracleIntent state)
{
    static foreach (name; [
        "agent", "journal", "purse", "response", "policy", "profile",
        "candidates", "requestHash", "intentHash", "id"
    ])
        if (allZero(__traits(getMember, state, name)[]))
            return false;
    static foreach (i, left; ["agent", "journal", "purse", "response"])
        static foreach (j, right; ["agent", "journal", "purse", "response"])
            static if (i < j)
                if (equalBytes(__traits(getMember, state, left)[], __traits(getMember, state, right)[]))
                    return false;
    return true;
}

private bool noFunding(ref const OracleIntent state)
{
    static foreach (name; [
        "requestedSlot", "responseRent", "registryTopup", "requestDebit",
        "purseOpeningBalance", "purseFunding"
    ])
        if (__traits(getMember, state, name) != 0)
            return false;
    return true;
}

private bool noReply(ref const OracleIntent state)
{
    static foreach (name; [
        "fulfilledSlot", "closeRefund", "purseClosingBalance", "outcome",
        "httpStatus", "received", "total"
    ])
        if (__traits(getMember, state, name) != 0)
            return false;
    return state.disposition == OracleDisposition.pending && allZero(state.bodyHash[])
        && allZero(state.fulfiller[]);
}

private OracleIntentStatus timing(ref const OracleIntent state, ref const OracleRequest request)
{
    if (state.sequence == 0 || state.policyEpoch == 0)
        return OracleIntentStatus.shape;
    if (state.preparedSlot >= state.earliestSlot || state.earliestSlot > state.deadlineSlot)
        return OracleIntentStatus.temporal;
    if (request.expirySlots > state.deadlineSlot - state.earliestSlot)
        return OracleIntentStatus.temporal;
    if (state.requestedSlot < state.earliestSlot || state.requestedSlot > state.deadlineSlot)
        return OracleIntentStatus.temporal;
    return request.expirySlots <= state.deadlineSlot - state.requestedSlot
        ? OracleIntentStatus.ok
        : OracleIntentStatus.temporal;
}

private OracleIntentStatus issued(ref const OracleIntent state, ref const OracleRequest request)
{
    const time = timing(state, request);
    if (time != OracleIntentStatus.ok)
        return time;
    if (state.responseRent == 0 || state.purseFunding > state.purseOpeningBalance)
        return OracleIntentStatus.budget;
    if (request.fee > ulong.max - state.responseRent)
        return OracleIntentStatus.budget;
    const base = request.fee + state.responseRent;
    if (state.registryTopup > ulong.max - base)
        return OracleIntentStatus.budget;
    if (state.requestDebit != base + state.registryTopup)
        return OracleIntentStatus.budget;
    return state.requestDebit <= state.purseOpeningBalance
        ? OracleIntentStatus.ok : OracleIntentStatus.budget;
}

private OracleIntentStatus terminalReply(ref const OracleIntent state, ref const OracleRequest request)
{
    if (state.disposition > OracleDisposition.stale || state.outcome > 6)
        return OracleIntentStatus.shape;
    if (state.received > state.total || state.total > request.maxResponse)
        return OracleIntentStatus.shape;
    const expiry = state.requestedSlot + request.expirySlots;
    final switch (state.disposition)
    {
    case OracleDisposition.pending:
    case OracleDisposition.needsExpiry:
        return OracleIntentStatus.phase;
    case OracleDisposition.expired:
        return expiredReply(state, expiry);
    case OracleDisposition.ready:
    case OracleDisposition.failed:
    case OracleDisposition.stale:
        return fulfilledReply(state, expiry);
    }
}

private OracleIntentStatus expiredReply(ref const OracleIntent state, ulong expiry)
{
    if (state.closedSlot <= expiry || state.fulfilledSlot != 0)
        return OracleIntentStatus.temporal;
    if (state.received != 0)
        return state.received < state.total && !allZero(state.fulfiller[])
            ? OracleIntentStatus.ok
            : OracleIntentStatus.shape;
    if (state.total != 0 || state.outcome != 0 || state.httpStatus != 0)
        return OracleIntentStatus.shape;
    return allZero(state.bodyHash[]) && allZero(state.fulfiller[])
        ? OracleIntentStatus.ok : OracleIntentStatus.shape;
}

private OracleIntentStatus fulfilledReply(ref const OracleIntent state, ulong expiry)
{
    if (state.received != state.total || allZero(state.fulfiller[]))
        return OracleIntentStatus.shape;
    if (state.fulfilledSlot < state.requestedSlot || state.fulfilledSlot > expiry)
        return OracleIntentStatus.temporal;
    if (state.fulfilledSlot > state.closedSlot)
        return OracleIntentStatus.temporal;
    const timely = state.closedSlot <= state.deadlineSlot;
    const usable = state.outcome == 0 && state.httpStatus >= 200 && state.httpStatus < 300;
    const expected = !timely ? OracleDisposition.stale : usable
        ? OracleDisposition.ready : OracleDisposition.failed;
    return state.disposition == expected ? OracleIntentStatus.ok : OracleIntentStatus.phase;
}

private OracleIntentStatus closedFunding(ref const OracleIntent state, ref const OracleRequest request)
{
    if (state.closeRefund < state.responseRent)
        return OracleIntentStatus.budget;
    const remainder = state.purseOpeningBalance - state.requestDebit;
    if (state.closeRefund > ulong.max - remainder)
        return OracleIntentStatus.budget;
    ulong required = remainder + state.closeRefund;
    if (state.disposition == OracleDisposition.expired)
    {
        if (request.fee > ulong.max - required)
            return OracleIntentStatus.budget;
        required += request.fee;
    }
    // Extra capital cannot reduce the native fee or become eligible revenue.
    return state.purseClosingBalance >= required ? OracleIntentStatus.ok : OracleIntentStatus.budget;
}

private OracleIntentStatus phaseShape(ref const OracleIntent state, ref const OracleRequest request)
{
    if (state.phase > OracleIntentPhase.abandoned)
        return OracleIntentStatus.shape;
    final switch (state.phase)
    {
    case OracleIntentPhase.invalid:
        return OracleIntentStatus.shape;
    case OracleIntentPhase.prepared:
        if (state.revision != 1 || state.closedSlot != 0)
            return OracleIntentStatus.shape;
        return noFunding(state) && noReply(state) ? OracleIntentStatus.ok : OracleIntentStatus.shape;
    case OracleIntentPhase.abandoned:
        if (state.revision != 2 || state.closedSlot <= state.deadlineSlot)
            return OracleIntentStatus.temporal;
        return noFunding(state) && noReply(state) ? OracleIntentStatus.ok : OracleIntentStatus.shape;
    case OracleIntentPhase.pending:
        if (state.revision != 2 || state.closedSlot != 0 || !noReply(state))
            return OracleIntentStatus.shape;
        return issued(state, request);
    case OracleIntentPhase.closed:
        return closedShape(state, request);
    }
}

private OracleIntentStatus closedShape(ref const OracleIntent state, ref const OracleRequest request)
{
    if (state.revision != 3 || state.closedSlot < state.requestedSlot)
        return OracleIntentStatus.temporal;
    auto status = issued(state, request);
    if (status == OracleIntentStatus.ok)
        status = terminalReply(state, request);
    return status == OracleIntentStatus.ok ? closedFunding(state, request) : status;
}

/// Structural validation only. Request/id/body hashes require authenticated IO.
OracleIntentStatus validateOracleIntent(ref const OracleIntent state, const(ubyte)[] wire)
{
    if (state.decisionFormat > DecisionFormat.quotedObject || state.decisionPermission > DecisionPermission
            .exactReadChoice)
        return OracleIntentStatus.shape;
    if (wire.length != state.requestLength || wire.length > oracleWireLimit)
        return OracleIntentStatus.shape;
    OracleRequest request;
    if (decodeOracle(wire, request) != WireStatus.ok || !allZero(request.callback[]))
        return OracleIntentStatus.shape;
    if (request.nonce != state.sequence || !identities(state))
        return OracleIntentStatus.binding;
    if (state.sequence == 0 || state.policyEpoch == 0)
        return OracleIntentStatus.shape;
    if (state.preparedSlot >= state.earliestSlot || state.earliestSlot > state.deadlineSlot)
        return OracleIntentStatus.temporal;
    if (request.expirySlots > state.deadlineSlot - state.earliestSlot)
        return OracleIntentStatus.temporal;
    const bytes = 184 + request.url.length + request.post.length + request.path.length + request
        .maxResponse;
    if (bytes > 10_240)
        return OracleIntentStatus.shape;
    return phaseShape(state, request);
}

OracleIntentStatus bindOracleIntent(ref const Core core, ref const Journal journal,
        ref const OracleIntentView view)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return OracleIntentStatus.binding;
    const checked = validateOracleIntent(view.state, view.wire);
    if (checked != OracleIntentStatus.ok)
        return checked;
    ref const OracleIntent state = view.state;
    if (core.phase == Phase.idle || !equalBytes(core.agent[], state.agent[]))
        return OracleIntentStatus.binding;
    if (!equalBytes(core.journal[], state.journal[]) || !equalBytes(core.policyHash[], state.policy[]))
        return OracleIntentStatus.binding;
    if (!equalBytes(journal.intentHash[], state.intentHash[]) || !equalBytes(journal.capabilityHash[], state
            .profile[]))
        return OracleIntentStatus.commitment;
    static foreach (name; [
        "sequence", "policyEpoch", "preparedSlot", "earliestSlot", "deadlineSlot"
    ])
        if (__traits(getMember, state, name) != __traits(getMember, journal, name))
            return OracleIntentStatus.binding;
    return budget(journal, view);
}

private OracleIntentStatus budget(ref const Journal journal, ref const OracleIntentView view)
{
    ref const OracleIntent state = view.state;
    if (state.storageDebit > journal.maximumDebit)
        return OracleIntentStatus.budget;
    OracleRequest request;
    decodeOracle(view.wire, request);
    const remaining = journal.maximumDebit - state.storageDebit;
    if (request.fee > remaining || state.registryTopup > remaining - request.fee)
        return OracleIntentStatus.budget;
    if (state.maximumDecisionDebit > remaining - request.fee - state.registryTopup)
        return OracleIntentStatus.budget;
    if (noFunding(state))
        return OracleIntentStatus.ok;
    if (state.responseRent > journal.maximumLocked)
        return OracleIntentStatus.budget;
    const exposure = journal.maximumDebit + journal.maximumLocked;
    return state.purseFunding <= exposure - state.storageDebit
        ? OracleIntentStatus.ok : OracleIntentStatus.budget;
}

private void plan(ref const OracleIntent before, ref const OracleIntent next,
        ref Result!(Plan!OracleIntent) output)
{
    Plan!OracleIntent proposed;
    pure_(next, proposed);
    const effect = Fx(FxTag.persistOracleIntent, next.revision, before.revision);
    emit(proposed, effect, output);
}

/// Prepared metadata already carries independently computed commitments. The
/// enclosing transaction must also reserve Core budget and fund this record.
void prepareOracleIntent(ref const Core core, ref const Journal journal,
        ref const OracleIntentView view, ref Result!(Plan!OracleIntent) output)
{
    const status = bindOracleIntent(core, journal, view);
    if (status != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (core.phase != Phase.prepared || core.mode != Mode.active || view.state.phase != OracleIntentPhase
            .prepared)
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    const previous = OracleIntent.init;
    plan(previous, view.state, output);
}

void issueOracleIntent(ref const Core core, ref const Journal journal, ref const OracleIntentView before,
        ref const OracleIssue observed, ref Result!(Plan!OracleIntent) output)
{
    const status = bindOracleIntent(core, journal, before);
    if (status != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (core.mode != Mode.active || core.phase != Phase.prepared || before.state.phase != OracleIntentPhase
            .prepared)
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    const checked = issueReceipt(before, observed);
    if (checked != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, checked, output);
        return;
    }
    OracleIntentView next = before;
    next.state.revision = 2;
    next.state.phase = OracleIntentPhase.pending;
    next.state.requestedSlot = observed.receipt.createdSlot;
    next.state.responseRent = observed.receipt.responseRent;
    next.state.registryTopup = observed.receipt.registryTopup;
    next.state.requestDebit = observed.receipt.debit;
    next.state.purseOpeningBalance = observed.openingBalance;
    next.state.purseFunding = observed.funded;
    const bound = bindOracleIntent(core, journal, next);
    if (bound != OracleIntentStatus.ok)
        fail(ErrKind.badState, bound, output);
    else
        plan(before.state, next.state, output);
}

private OracleIntentStatus issueReceipt(ref const OracleIntentView view, ref const OracleIssue observed)
{
    OracleRequest request;
    decodeOracle(view.wire, request);
    ref const OracleRequestReceipt receipt = observed.receipt;
    if (!equalBytes(receipt.response[], view.state.response[]) || receipt.nonce != view.state
            .sequence)
        return OracleIntentStatus.binding;
    if (receipt.fee != request.fee || receipt.createdSlot > ulong.max - request.expirySlots)
        return OracleIntentStatus.binding;
    if (receipt.expirySlot != receipt.createdSlot + request.expirySlots)
        return OracleIntentStatus.temporal;
    if (receipt.debit > observed.openingBalance)
        return OracleIntentStatus.budget;
    return receipt.payerRemaining == observed.openingBalance - receipt.debit
        ? OracleIntentStatus.ok
        : OracleIntentStatus.budget;
}

/// Rehydrate only an issued, unconsumed intent. The slot must be actual Clock.
void oracleIntentExpectation(ref const OracleIntentView view, ulong slot,
        ref Result!OracleExpectation output)
{
    const valid = validateOracleIntent(view.state, view.wire);
    if (valid != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, valid, output);
        return;
    }
    if (view.state.phase != OracleIntentPhase.pending || slot < view.state.requestedSlot)
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    OracleExpectation next;
    decodeOracle(view.wire, next.request);
    next.payer = view.state.purse;
    next.createdSlot = view.state.requestedSlot;
    next.observedSlot = slot;
    next.deadline = view.state.deadlineSlot;
    ok(next, output);
}

struct OracleCloseObservation
{
    OracleCloseReceipt receipt;
    ulong slot;
}

void closeOracleIntent(ref const Core core, ref const Journal journal, ref const OracleIntentView before,
        ref const OracleCloseObservation observed, ref Result!(Plan!OracleIntent) output)
{
    const status = bindOracleIntent(core, journal, before);
    if (status != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (!unsettled(core, journal) || before.state.phase != OracleIntentPhase.pending
            || observed.receipt.evidence.body.length != 0)
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    OracleIntentView next = before;
    ref OracleIntent state = next.state;
    ref const OracleObservation evidence = observed.receipt.evidence;
    state.phase = OracleIntentPhase.closed;
    state.revision = 3;
    state.closedSlot = observed.slot;
    state.fulfilledSlot = evidence.fulfilledSlot;
    state.closeRefund = observed.receipt.refunded;
    state.purseClosingBalance = observed.receipt.payerBalance;
    state.disposition = evidence.disposition;
    state.outcome = evidence.outcome;
    state.httpStatus = evidence.httpStatus;
    state.received = evidence.received;
    state.total = evidence.total;
    state.bodyHash = evidence.digest;
    state.fulfiller = evidence.fulfiller;
    const bound = bindOracleIntent(core, journal, next);
    if (bound != OracleIntentStatus.ok)
        fail(ErrKind.badState, bound, output);
    else
        plan(before.state, next.state, output);
}

/// A prepared question that never committed Request can expire without an
/// external oracle refund. Only its retained storage debit remains an expense.
void abandonOracleIntent(ref const Core core, ref const Journal journal, ref const OracleIntentView before,
        ulong slot, ref Result!(Plan!OracleIntent) output)
{
    const status = bindOracleIntent(core, journal, before);
    if (status != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (!unsettled(core, journal) || before.state.phase != OracleIntentPhase.prepared
            || slot <= before.state.deadlineSlot)
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    OracleIntent next = before.state;
    next.phase = OracleIntentPhase.abandoned;
    next.revision = 2;
    next.closedSlot = slot;
    plan(before.state, next, output);
}

private bool unsettled(ref const Core core, ref const Journal journal)
{
    if (core.reserved == 0)
        return false;
    return core.phase == Phase.prepared
        || (core.phase == Phase.terminal && journal.outcome == Outcome.deadlineExceeded);
}

/// Completion hash must be computed from the exact terminal record. The caller
/// also must drain/reconcile the canonical purse before setting recovery proofs.
void oracleIntentSettlement(ref const Core core, ref const Journal journal, ref const OracleIntentView view,
        ref const ubyte[32] completion, ref Result!Instruction output)
{
    const status = bindOracleIntent(core, journal, view);
    if (status != OracleIntentStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    if (!unsettled(core, journal) || allZero(completion[]) || (
            view.state.phase != OracleIntentPhase.closed
            && view.state.phase != OracleIntentPhase.abandoned))
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    Instruction next;
    next.slot = view.state.closedSlot;
    if (core.phase == Phase.prepared && next.slot <= journal.deadlineSlot)
        next.op = Op.settleExpense;
    else if (core.phase == Phase.terminal && journal.outcome == Outcome.deadlineExceeded)
        next.op = Op.reconcileExpired;
    else
    {
        fail(ErrKind.badState, OracleIntentStatus.phase, output);
        return;
    }
    next.settlement.spent = view.state.storageDebit;
    if (view.state.phase == OracleIntentPhase.closed)
    {
        OracleRequest request;
        decodeOracle(view.wire, request);
        next.settlement.spent += view.state.registryTopup;
        if (view.state.disposition != OracleDisposition.expired)
            next.settlement.spent += request.fee;
    }
    next.settlement.commitment = completion;
    // Deliberately leave resourcesReleased and both proof flags false. Owned
    // amounts are not proof of returning the purse to its fixed treasury.
    ok(next, output);
}
