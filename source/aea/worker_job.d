/// Pure atomic worker admission and earned-revenue evidence. Inputs must be
/// authenticated by the account adapter; these values grant no CPI authority.
module aea.worker_job;

import aea.aggregate : aggregate, Status, maxOutputBytes;
import aea.bytes : equalBytes;
import aea.job_record : JobState, JobPayload, validatePayload;
import aea.job_state : JobMeta, JobPhase, RefundReason, JobStatus, zeroBytes;
import aea.slonad : Result, SlonError, ErrKind, ok, fail, match, pipeline, require;
import aea.state : Settlement;
public import aea.snapshot : workerJobVerifier;

@safe pure nothrow @nogc:

enum WorkerStatus : ulong
{
    ok,
    state = 1200,
    policy,
    identity,
    phase,
    deadline,
    margin,
    funding,
    result,
    settlement,
}

/// Controller/delegation-approved terms. maximumCost is a conservative economic
/// quote used only for margin admission: it does not authorize treasury debits.
/// This profile's actual settlement expense is always zero. All times are slots.
struct WorkerPolicy
{
    ubyte[32] kernel, worker, treasury;
    ulong minimumProfit, maximumCost, deadline, minimumSlack;
    ushort minimumMarginBps;
}

struct WorkerObservation
{
    ulong slot, jobBalance, currentRentFloor;
}

/// Owned recomputation, usable after the borrowed input buffer changes. The
/// adapter persists the approved economics and input/terms/output commitments,
/// then reconstructs this value from authenticated offered state on execution.
struct WorkerAdmission
{
    JobMeta offered;
    ubyte[maxOutputBytes] result;
    ushort resultLength;
    ulong preparedSlot, earliestSlot, deadlineSlot, storageFloor;
}

/// Before/after balances must bracket the exact accept/submit/pay transaction.
/// completionHash is computed by the adapter over the action and paid evidence.
struct WorkerPayment
{
    ulong slot, jobBefore, jobAfter, treasuryBefore, treasuryAfter;
    ubyte[32] completionHash;
}

private struct AdmissionInput
{
    JobState offered;
    WorkerPolicy policy;
    WorkerObservation observed;
}

private bool validOffer(ref const AdmissionInput input)
{
    return validatePayload(input.offered.meta, input.offered.payload) == JobStatus.ok;
}

private bool validPolicy(ref const AdmissionInput input)
{
    return !zeroBytes(input.policy.kernel[]) && !zeroBytes(input.policy.worker[])
        && !zeroBytes(input.policy.treasury[]) && input.policy.minimumProfit != 0
        && input.policy.minimumSlack != 0 && input.policy.minimumMarginBps <= 10_000;
}

private bool isolatedAuthority(ref const AdmissionInput input)
{
    return !equalBytes(input.policy.worker[], input.policy.treasury[])
        && !equalBytes(
                input.policy.worker[], input.policy.kernel[])
        && !equalBytes(input.policy.treasury[], input.policy.kernel[]);
}

private bool boundOffer(ref const AdmissionInput input)
{
    return equalBytes(input.offered.meta.program[], input.policy.kernel[])
        && equalBytes(input.offered.meta.worker[], input.policy.worker[])
        && equalBytes(input.offered.meta.beneficiary[], input.policy.treasury[]);
}

private bool offeredPhase(ref const AdmissionInput input)
{
    return input.offered.meta.phase == JobPhase.offered && input.offered.meta.revision == 1;
}

private bool futureWindow(ref const AdmissionInput input)
{
    return input.observed.slot >= input.offered.meta.createdSlot
        && input.observed.slot < input.policy.deadline;
}

private bool sufficientSlack(ref const AdmissionInput input)
{
    return input.policy.minimumSlack <= input.policy.deadline - input.observed.slot;
}

private bool beforeKernelDeadlines(ref const AdmissionInput input)
{
    return input.policy.deadline < input.offered.meta.acceptBy
        && input.policy.deadline < input.offered.meta.deliverBy;
}

private bool costCovered(ref const AdmissionInput input)
{
    return input.offered.meta.price >= input.policy.maximumCost;
}

private bool positiveMargin(ref const AdmissionInput input)
{
    const profit = input.offered.meta.price - input.policy.maximumCost;
    return profit >= input.policy.minimumProfit;
}

private ulong requiredMargin(ulong cost, ushort basisPoints)
{
    // basisPoints <= 10000 is established first. The quotient product is <=
    // cost, and the remainder product is < 1e8, so this ceiling cannot overflow.
    const quotient = cost / 10_000;
    const remainderProduct = (cost % 10_000) * basisPoints;
    return quotient * basisPoints + remainderProduct / 10_000
        + cast(ulong)(remainderProduct % 10_000 != 0);
}

private bool marginRateCovered(ref const AdmissionInput input)
{
    return input.offered.meta.price - input.policy.maximumCost
        >= requiredMargin(
                input.policy.maximumCost, input.policy.minimumMarginBps);
}

private ulong storageFloor(ref const AdmissionInput input)
{
    return input.observed.currentRentFloor > input.offered.meta.storageFloor
        ? input.observed.currentRentFloor : input.offered.meta.storageFloor;
}

private bool rentObserved(ref const AdmissionInput input)
{
    return input.observed.currentRentFloor != 0;
}

private bool storageCovered(ref const AdmissionInput input)
{
    return input.observed.jobBalance >= storageFloor(input);
}

private bool priceCovered(ref const AdmissionInput input)
{
    return input.observed.jobBalance - storageFloor(input) >= input.offered.meta.price;
}

private void admissionValue(ref const AdmissionInput input, ref Result!WorkerAdmission output)
{
    // Fresh destination construction only. No caller storage or account changes.
    WorkerAdmission value;
    size_t written;
    switch (aggregate(input.offered.payload.input, value.result[], written))
    {
    case Status.ok:
        value.offered = input.offered.meta;
        value.resultLength = cast(ushort) written;
        value.preparedSlot = input.observed.slot;
        value.earliestSlot = input.observed.slot + 1;
        value.deadlineSlot = input.policy.deadline;
        value.storageFloor = storageFloor(input);
        return ok(value, output);
    default:
        return fail(ErrKind.badState, WorkerStatus.result, output);
    }
}

/// Admission neither accepts the kernel job nor reserves/copies any funds.
/// Core mode, mandate, receipts and policy-epoch admission remain adapter gates.
void planWorkerJob(ref const JobState offered, ref const WorkerPolicy policy,
        ref const WorkerObservation observed, ref Result!WorkerAdmission output)
{
    const input = AdmissionInput(offered, policy, observed);
    pipeline!(
            require!(validOffer, WorkerStatus.state),
            require!(validPolicy, WorkerStatus.policy),
            require!(isolatedAuthority, WorkerStatus.identity),
            require!(boundOffer, WorkerStatus.identity),
            require!(offeredPhase, WorkerStatus.phase),
            require!(futureWindow, WorkerStatus.deadline),
            require!(sufficientSlack, WorkerStatus.deadline),
            require!(beforeKernelDeadlines, WorkerStatus.deadline),
            require!(costCovered, WorkerStatus.margin),
            require!(positiveMargin, WorkerStatus.margin),
            require!(marginRateCovered, WorkerStatus.margin),
            require!(rentObserved, WorkerStatus.funding),
            require!(storageCovered, WorkerStatus.funding),
            require!(priceCovered, WorkerStatus.funding),
            admissionValue
    )(input, output);
}

private struct SettlementInput
{
    JobMeta before;
    const(ubyte)[] expectedResult;
    ushort resultLength;
    ulong preparedSlot, earliestSlot, deadlineSlot, storageFloor;
    JobState paid;
    WorkerPayment observed;
}

private bool validAdmission(ref const SettlementInput input)
{
    const payload = JobPayload(input.paid.payload.input, null);
    return input.before.phase == JobPhase.offered && input.before.revision == 1
        && input.resultLength >= 67 && input.resultLength <= maxOutputBytes
        && input.storageFloor >= input.before.storageFloor
        && !equalBytes(input.before.worker[], input.before.beneficiary[])
        && validatePayload(input.before, payload) == JobStatus.ok;
}

private bool validPaidState(ref const SettlementInput input)
{
    return validatePayload(input.paid.meta, input.paid.payload) == JobStatus.ok;
}

private bool paidPhase(ref const SettlementInput input)
{
    return input.paid.meta.phase == JobPhase.paid && input.paid.meta.revision == 4
        && input.paid.meta.reason == RefundReason.none;
}

private bool sameTerm(string field)(ref const SettlementInput input)
{
    alias Member = typeof(__traits(getMember, input.before, field));
    static if (is(Member == const(ubyte[32])))
        return equalBytes(__traits(getMember, input.before, field)[],
                __traits(getMember, input.paid.meta, field)[]);
    else
        return __traits(getMember, input.before, field)
            == __traits(getMember, input.paid.meta, field);
}

private bool immutableTerms(ref const SettlementInput input)
{
    import aea.slonad : allOf;

    return allOf!(sameTerm!"job", sameTerm!"customer", sameTerm!"worker", sameTerm!"beneficiary",
            sameTerm!"refund", sameTerm!"program", sameTerm!"termsHash", sameTerm!"inputHash", sameTerm!"payer",
            sameTerm!"nonce", sameTerm!"price", sameTerm!"createdSlot", sameTerm!"acceptBy", sameTerm!"deliverBy",
            sameTerm!"storageFloor", sameTerm!"openingBalance", sameTerm!"fundingDebit", sameTerm!"inputLength")(
            input);
}

private bool exactResult(ref const SettlementInput input)
{
    return equalBytes(input.paid.payload.result, input.expectedResult[0 .. input.resultLength]);
}

private bool validWindow(ref const SettlementInput input)
{
    return input.preparedSlot < input.earliestSlot
        && input.earliestSlot - input.preparedSlot == 1
        && input.preparedSlot >= input.before.createdSlot
        && input.earliestSlot <= input.deadlineSlot
        && input.deadlineSlot < input.before.acceptBy
        && input.deadlineSlot < input.before.deliverBy;
}

private bool currentExecution(ref const SettlementInput input)
{
    return input.observed.slot >= input.earliestSlot
        && input.observed.slot <= input.deadlineSlot;
}

private bool atomicPayment(ref const SettlementInput input)
{
    return input.paid.meta.acceptedSlot == input.observed.slot
        && input.paid.meta.completedSlot == input.observed.slot
        && input.paid.meta.settledSlot == input.observed.slot;
}

private bool jobDebit(ref const SettlementInput input)
{
    return input.observed.jobBefore >= input.observed.jobAfter
        && input.observed.jobBefore - input.observed.jobAfter == input.before.price
        && input.observed.jobAfter >= input.storageFloor;
}

private bool treasuryCredit(ref const SettlementInput input)
{
    return input.observed.treasuryAfter >= input.observed.treasuryBefore
        && input.observed.treasuryAfter - input.observed.treasuryBefore == input.before.price;
}

private bool provenPayment(ref const SettlementInput input)
{
    return input.paid.meta.settledAmount == input.before.price
        && !zeroBytes(input.observed.completionHash[]);
}

private void settlementValue(ref const SettlementInput input, ref Result!Settlement output)
{
    const value = Settlement(input.observed.completionHash, 0, input.before.price, true);
    ok(value, output);
}

/// Inputs are borrowed synchronously and never escape. Adapter-authenticated
/// before/after evidence must belong to the same atomic accept/submit/pay action.
void settleWorkerJob(scope ref const WorkerAdmission admitted, scope ref const JobState paid,
        scope ref const WorkerPayment observed, ref Result!Settlement output)
{
    const input = SettlementInput(admitted.offered, admitted.result[], admitted.resultLength,
            admitted.preparedSlot, admitted.earliestSlot, admitted.deadlineSlot, admitted
            .storageFloor, paid, observed);
    pipeline!(
            require!(validAdmission, WorkerStatus.state),
            require!(validPaidState, WorkerStatus.state),
            require!(paidPhase, WorkerStatus.phase),
            require!(immutableTerms, WorkerStatus.identity),
            require!(exactResult, WorkerStatus.result),
            require!(validWindow, WorkerStatus.deadline),
            require!(currentExecution, WorkerStatus.deadline),
            require!(atomicPayment, WorkerStatus.settlement),
            require!(jobDebit, WorkerStatus.settlement),
            require!(treasuryCredit, WorkerStatus.settlement),
            require!(provenPayment, WorkerStatus.settlement),
            settlementValue
    )(input, output);
}

static assert(Result!WorkerAdmission.sizeof <= 1024);
