/// BoundedAggregateV1 state predicates and funding algebra. No account effects.
module aea.job_state;

import aea.aggregate : maxInputBytes;
import aea.bytes;
import aea.slonad;

@safe pure nothrow @nogc:

enum size_t jobBytes = 1280;
enum size_t jobInputOffset = 480;
enum size_t jobOutputOffset = 808;

enum JobStatus : ulong
{
    ok,
    shape = 1100,
    state,
    terms,
    stale,
    phase,
    authority,
    deadline,
    result,
    balance,
    overflow,
    funding,
    hash,
}

enum JobPhase : ubyte
{
    invalid,
    offered,
    accepted,
    earned,
    paid,
    refunded,
}

enum RefundReason : ubyte
{
    none,
    unacceptedExpiry,
    deliveryExpiry,
    customerCancel,
    workerFailure,
}

/// Lamport-denominated terms and lifecycle facts. Opening balance and debit
/// preserve the distinction between prefunding and newly contributed money.
struct JobMeta
{
    ubyte[32] job, customer, worker, beneficiary, refund, program;
    ubyte[32] termsHash, inputHash, outputHash, payer;
    ulong revision, nonce, price, createdSlot, acceptBy, deliverBy;
    ulong acceptedSlot, completedSlot, settledSlot;
    ulong storageFloor, openingBalance, fundingDebit, settledAmount;
    ushort inputLength, outputLength;
    JobPhase phase;
    RefundReason reason;
}

bool zeroBytes(const(ubyte)[] bytes)
{
    uint combined;
    foreach (value; bytes)
        combined |= value;
    return combined == 0;
}

private bool nonzeroField(string name)(ref const JobMeta state)
{
    return !zeroBytes(__traits(getMember, state, name)[]);
}

private bool distinctFromJob(string name)(ref const JobMeta state)
{
    return !equalBytes(state.job[], __traits(getMember, state, name)[]);
}

private bool identitiesValid(ref const JobMeta state)
{
    return allOf!(
            nonzeroField!"job", nonzeroField!"customer", nonzeroField!"worker",
            nonzeroField!"beneficiary", nonzeroField!"refund", nonzeroField!"program",
            nonzeroField!"payer", nonzeroField!"termsHash", nonzeroField!"inputHash",
            distinctFromJob!"customer", distinctFromJob!"worker", distinctFromJob!"beneficiary",
            distinctFromJob!"refund", distinctFromJob!"program", distinctFromJob!"payer"
    )(state);
}

private bool fundingTermsPresent(ref const JobMeta state)
{
    return state.nonce != 0 && state.price != 0 && state.storageFloor != 0;
}

private bool fundingTotalFits(ref const JobMeta state)
{
    return state.price <= ulong.max - state.storageFloor;
}

private bool debitMatches(ref const JobMeta state)
{
    const required = state.storageFloor + state.price;
    const deficit = state.openingBalance < required ? required - state.openingBalance : 0;
    return state.fundingDebit == deficit;
}

private bool fundingValid(ref const JobMeta state)
{
    return allOf!(fundingTermsPresent, fundingTotalFits, debitMatches)(state);
}

private bool deadlinesValid(ref const JobMeta state)
{
    return state.createdSlot != 0 && state.createdSlot < state.acceptBy && state.acceptBy < state
        .deliverBy;
}

private bool inputLengthValid(ref const JobMeta state)
{
    return state.inputLength >= 43 && state.inputLength <= maxInputBytes;
}

private bool acceptedAtValid(ref const JobMeta state)
{
    return state.acceptedSlot >= state.createdSlot && state.acceptedSlot < state.acceptBy;
}

private bool completedAtValid(ref const JobMeta state)
{
    return state.completedSlot >= state.acceptedSlot && state.completedSlot < state.deliverBy;
}

private bool noOutput(ref const JobMeta state)
{
    return state.outputLength == 0 && zeroBytes(state.outputHash[]) && state.completedSlot == 0;
}

private bool noSettlement(ref const JobMeta state)
{
    return state.settledSlot == 0 && state.settledAmount == 0;
}

private bool fullSettlement(ref const JobMeta state)
{
    return state.settledAmount == state.price;
}

private bool noRefundReason(ref const JobMeta state)
{
    return state.reason == RefundReason.none;
}

private bool revisionIs(ulong revision)(ref const JobMeta state)
{
    return state.revision == revision;
}

private bool notAccepted(ref const JobMeta state)
{
    return state.acceptedSlot == 0;
}

private bool settledAfter(string field)(ref const JobMeta state)
{
    return state.settledSlot >= __traits(getMember, state, field);
}

private bool refundTiming(ref const JobMeta state)
{
    switch (state.reason)
    {
    case RefundReason.unacceptedExpiry:
        return allOf!(revisionIs!2, notAccepted, settledAfter!"acceptBy")(state);
    case RefundReason.customerCancel:
        return allOf!(revisionIs!2, notAccepted, settledAfter!"createdSlot")(state);
    case RefundReason.deliveryExpiry:
        return allOf!(revisionIs!3, acceptedAtValid, settledAfter!"deliverBy")(state);
    case RefundReason.workerFailure:
        return allOf!(revisionIs!3, acceptedAtValid, settledAfter!"acceptedSlot")(state);
    default:
        return false;
    }
}

private bool outputPresent(ref const JobMeta state)
{
    return state.outputLength == state.inputLength + 24 && !zeroBytes(state.outputHash[]);
}

private bool deliveredValid(ref const JobMeta state)
{
    return allOf!(acceptedAtValid, completedAtValid, outputPresent, noRefundReason)(state);
}

private bool phaseValid(ref const JobMeta state)
{
    switch (state.phase)
    {
    case JobPhase.offered:
        return allOf!(noOutput, noSettlement, revisionIs!1, notAccepted, noRefundReason)(state);
    case JobPhase.accepted:
        return allOf!(noOutput, noSettlement, revisionIs!2, acceptedAtValid, noRefundReason)(state);
    case JobPhase.earned:
        return allOf!(revisionIs!3, deliveredValid, noSettlement)(state);
    case JobPhase.paid:
        return allOf!(revisionIs!4, deliveredValid, fullSettlement, settledAfter!"completedSlot")(state);
    case JobPhase.refunded:
        return allOf!(noOutput, fullSettlement, refundTiming)(state);
    default:
        return false;
    }
}

JobStatus validateJob(ref const JobMeta state)
{
    Result!JobMeta result;
    pipeline!(
            require!(identitiesValid, JobStatus.terms),
            require!(fundingValid, JobStatus.terms),
            require!(deadlinesValid, JobStatus.terms),
            require!(inputLengthValid, JobStatus.shape),
            require!(phaseValid, JobStatus.state)
    )(state, result);
    return result.match!((ref const SlonError error) => cast(JobStatus) error.detail,
            (ref const JobMeta _) => JobStatus.ok);
}

/// These observations require interpreter authentication; a value alone cannot
/// establish payer authority, account ownership or current rent policy.
struct FundingObservation
{
    ulong floor, opening, payerBalance, payerFloor, maximumRent, maximumDebit;
}

struct FundingPlan
{
    ulong debit, jobBalance, payerBalance;
}

private struct FundingInput
{
    ulong price;
    FundingObservation observation;
}

private bool payerRentPresent(ref const FundingInput input)
{
    return input.observation.payerFloor != 0;
}

private bool pricePresent(ref const FundingInput input)
{
    return input.price != 0;
}

private bool rentAdmitted(ref const FundingInput input)
{
    return input.observation.floor != 0 && input.observation.floor <= input.observation.maximumRent;
}

private bool totalFits(ref const FundingInput input)
{
    return input.price <= ulong.max - input.observation.floor;
}

private ulong debit(ref const FundingInput input)
{
    const required = input.price + input.observation.floor;
    return input.observation.opening < required ? required - input.observation.opening : 0;
}

private bool debitAdmitted(ref const FundingInput input)
{
    return debit(input) <= input.observation.maximumDebit;
}

private bool debitFunded(ref const FundingInput input)
{
    return debit(input) <= input.observation.payerBalance;
}

private bool payerRetained(ref const FundingInput input)
{
    const remaining = input.observation.payerBalance - debit(input);
    return remaining == 0 || remaining >= input.observation.payerFloor;
}

private void fundingValue(ref const FundingInput input, ref Result!FundingPlan output)
{
    const amount = debit(input);
    const plan = FundingPlan(amount, input.observation.opening + amount, input.observation
            .payerBalance - amount);
    ok(plan, output);
}

void planFunding(ulong price, ref const FundingObservation observation, ref Result!FundingPlan output)
{
    const input = FundingInput(price, observation);
    pipeline!(
            require!(payerRentPresent, JobStatus.funding),
            require!(pricePresent, JobStatus.funding),
            require!(rentAdmitted, JobStatus.funding),
            require!(totalFits, JobStatus.overflow, ErrKind.overflow),
            require!(debitAdmitted, JobStatus.funding, ErrKind.insufficient),
            require!(debitFunded, JobStatus.funding, ErrKind.insufficient),
            require!(payerRetained, JobStatus.funding, ErrKind.insufficient),
            fundingValue
    )(input, output);
}
