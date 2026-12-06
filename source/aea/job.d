/// Functional obligation kernel. Named validation arrows compose into a pure
/// Result pipeline; variants select fresh plans, never mutate the caller's state.
module aea.job;

import aea.aggregate : accepts, maxOutputBytes;
import aea.bytes;
import aea.job_state;
import aea.job_record;
import aea.slonad;

@safe pure nothrow @nogc:

enum JobOp : ubyte
{
    invalid,
    accept,
    submit,
    pay,
    expire,
    cancel,
    declareFailure,
    sweep,
}

enum PaymentKind : ubyte
{
    none,
    earnedPrice,
    refundPrice,
    surplus,
}

struct JobCommand
{
    JobOp op;
    ulong revision;
    ubyte[32] termsHash;
    const(ubyte)[] result;
}

/// Interpreter observations, never public claims. actor is populated only from
/// a real signer; resultHash is computed over the exact submitted bytes.
struct JobObservation
{
    ulong slot, balance, currentFloor, destinationBalance;
    ubyte[32] actor, resultHash;
}

struct JobPayment
{
    PaymentKind kind;
    ubyte[32] destination;
    ulong amount, remaining, credited;
}

struct JobPlan
{
    JobMeta state;
    ubyte[maxOutputBytes] result;
    JobPayment payment;
    bool writeResult;
}

private struct JobContext
{
    JobState state;
    JobCommand command;
    JobObservation observation;
}

static assert(Result!JobPlan.sizeof <= 1024);
static assert(Result!JobContext.sizeof <= 1024);

private ulong latestSlot(ref const JobMeta state)
{
    switch (state.phase)
    {
    case JobPhase.offered:
        return state.createdSlot;
    case JobPhase.accepted:
        return state.acceptedSlot;
    case JobPhase.earned:
        return state.completedSlot;
    case JobPhase.paid:
    case JobPhase.refunded:
        return state.settledSlot;
    default:
        return ulong.max;
    }
}

private bool principalLocked(JobPhase phase)
{
    switch (phase)
    {
    case JobPhase.offered:
    case JobPhase.accepted:
    case JobPhase.earned:
        return true;
    default:
        return false;
    }
}

private ulong storageFloor(ref const JobContext context)
{
    const original = context.state.meta.storageFloor;
    const current = context.observation.currentFloor;
    return original > current ? original : current;
}

private JobStatus validState(ref const JobContext context)
{
    return validatePayload(context.state.meta, context.state.payload);
}

private bool knownOperation(ref const JobContext context)
{
    return context.command.op > JobOp.invalid && context.command.op <= JobOp.sweep;
}

private bool currentRevision(ref const JobContext context)
{
    return context.command.revision == context.state.meta.revision;
}

private bool originalTerms(ref const JobContext context)
{
    return equalBytes(context.command.termsHash[], context.state.meta.termsHash[]);
}

private bool commandShape(ref const JobContext context)
{
    return context.command.op == JobOp.submit || context.command.result.length == 0;
}

private bool currentSlot(ref const JobContext context)
{
    return context.observation.slot >= latestSlot(context.state.meta);
}

private bool rentObserved(ref const JobContext context)
{
    return context.observation.currentFloor != 0;
}

private bool storageCovered(ref const JobContext context)
{
    return context.observation.balance >= storageFloor(context);
}

private bool principalCovered(ref const JobContext context)
{
    return !principalLocked(context.state.meta.phase)
        || context.observation.balance - storageFloor(context) >= context.state.meta.price;
}

private bool phaseIs(JobPhase phase)(ref const JobContext context)
{
    return context.state.meta.phase == phase;
}

private bool actorIs(string role)(ref const JobContext context)
{
    return equalBytes(context.observation.actor[], __traits(getMember, context.state.meta, role)[]);
}

private bool beforeAcceptance(ref const JobContext context)
{
    return context.observation.slot < context.state.meta.acceptBy;
}

private bool beforeDelivery(ref const JobContext context)
{
    return context.observation.slot < context.state.meta.deliverBy;
}

private bool exactResult(ref const JobContext context)
{
    return accepts(context.state.payload.input, context.command.result);
}

private bool resultHasDigest(ref const JobContext context)
{
    return !zeroBytes(context.observation.resultHash[]);
}

private bool offerExpired(ref const JobContext context)
{
    return context.observation.slot >= context.state.meta.acceptBy;
}

private bool deliveryExpired(ref const JobContext context)
{
    return context.observation.slot >= context.state.meta.deliverBy;
}

private bool terminal(ref const JobContext context)
{
    return phaseIs!(JobPhase.paid)(context) || phaseIs!(JobPhase.refunded)(context);
}

private struct Acceptance
{
    ulong acceptedSlot;
    JobPhase phase = JobPhase.accepted;
    ulong revision = 2;
}

private struct Submission
{
    ulong completedSlot;
    ushort outputLength;
    ubyte[32] outputHash;
    JobPhase phase = JobPhase.earned;
    ulong revision = 3;
}

private struct Collection
{
    ulong settledSlot, settledAmount;
    JobPhase phase = JobPhase.paid;
    ulong revision = 4;
}

private struct Refund
{
    ulong settledSlot, settledAmount, revision;
    RefundReason reason;
    JobPhase phase = JobPhase.refunded;
}

private void acceptedPlan(ref const JobContext context, ref Result!JobPlan output)
{
    const change = Acceptance(context.observation.slot);
    JobMeta next;
    updated(context.state.meta, change, next);
    const plan = JobPlan(next);
    ok(plan, output);
}

private void submittedPlan(ref const JobContext context, ref Result!JobPlan output)
{
    const change = Submission(context.observation.slot,
            cast(ushort) context.command.result.length, context.observation.resultHash);
    JobMeta next;
    updated(context.state.meta, change, next);
    ubyte[maxOutputBytes] owned;
    copyBytes(context.command.result, owned[]);
    const plan = JobPlan(next, owned, JobPayment.init, true);
    ok(plan, output);
}

private void acceptJob(ref const JobContext context, ref Result!JobPlan output)
{
    pipeline!(
            require!(phaseIs!(JobPhase.offered), JobStatus.phase),
            require!(actorIs!"worker", JobStatus.authority),
            require!(beforeAcceptance, JobStatus.deadline),
            acceptedPlan
    )(context, output);
}

private void submitJob(ref const JobContext context, ref Result!JobPlan output)
{
    pipeline!(
            require!(phaseIs!(JobPhase.accepted), JobStatus.phase),
            require!(beforeDelivery, JobStatus.deadline),
            require!(exactResult, JobStatus.result),
            require!(resultHasDigest, JobStatus.hash),
            submittedPlan
    )(context, output);
}

private struct PaymentInput
{
    PaymentKind kind;
    ubyte[32] destination;
    ulong amount, balance, floor, destinationBalance;
}

private bool positiveAmount(ref const PaymentInput value)
{
    return value.amount != 0;
}

private bool fundedAmount(ref const PaymentInput value)
{
    return value.balance >= value.floor && value.amount <= value.balance - value.floor;
}

private bool recipientRoom(ref const PaymentInput value)
{
    return value.amount <= ulong.max - value.destinationBalance;
}

private void paymentValue(ref const PaymentInput value, ref Result!JobPayment output)
{
    const payment = JobPayment(value.kind, value.destination, value.amount,
            value.balance - value.amount, value.destinationBalance + value.amount);
    ok(payment, output);
}

private void payment(PaymentKind kind)(ref const JobContext context, ref Result!JobPayment output)
{
    const floor = storageFloor(context);
    const amount = kind == PaymentKind.surplus ? context.observation.balance - floor : context.state
        .meta.price;
    const destination = kind == PaymentKind.earnedPrice ? context.state.meta.beneficiary : context
        .state.meta.refund;
    const input = PaymentInput(kind, destination, amount, context.observation.balance,
            floor, context.observation.destinationBalance);
    pipeline!(
            require!(positiveAmount, JobStatus.balance),
            require!(fundedAmount, JobStatus.balance),
            require!(recipientRoom, JobStatus.overflow),
            paymentValue
    )(input, output);
}

private void collectedPlan(ref const JobContext context, ref const JobPayment paid, ref Result!JobPlan output)
{
    const change = Collection(context.observation.slot, context.state.meta.price);
    JobMeta next;
    updated(context.state.meta, change, next);
    const plan = JobPlan(next, typeof(JobPlan.result).init, paid);
    ok(plan, output);
}

private void collect(ref const JobContext context, ref Result!JobPlan output)
{
    Result!JobPayment transfer;
    payment!(PaymentKind.earnedPrice)(context, transfer);
    transfer.match!((ref const SlonError error) { fail(error, output); },
            (ref const JobPayment paid) { collectedPlan(context, paid, output); });
}

private void payJob(ref const JobContext context, ref Result!JobPlan output)
{
    pipeline!(require!(phaseIs!(JobPhase.earned), JobStatus.phase), collect)(context, output);
}

private void reasonValue(RefundReason reason)(ref const JobContext _, ref Result!RefundReason output)
{
    const selected = reason;
    ok(selected, output);
}

private void expiry(ref const JobContext context, ref Result!RefundReason output)
{
    switch (context.state.meta.phase)
    {
    case JobPhase.offered:
        return pipeline!(require!(offerExpired, JobStatus.deadline),
                reasonValue!(RefundReason.unacceptedExpiry))(context, output);
    case JobPhase.accepted:
        return pipeline!(require!(deliveryExpired, JobStatus.deadline),
                reasonValue!(RefundReason.deliveryExpiry))(context, output);
    default:
        return fail(ErrKind.badInstruction, JobStatus.phase, output);
    }
}

private void refundReason(ref const JobContext context, ref Result!RefundReason output)
{
    switch (context.command.op)
    {
    case JobOp.expire:
        return expiry(context, output);
    case JobOp.cancel:
        return pipeline!(
                require!(phaseIs!(JobPhase.offered), JobStatus.phase),
                require!(actorIs!"customer", JobStatus.authority),
                reasonValue!(RefundReason.customerCancel)
        )(context, output);
    case JobOp.declareFailure:
        return pipeline!(
                require!(phaseIs!(JobPhase.accepted), JobStatus.phase),
                require!(actorIs!"worker", JobStatus.authority),
                reasonValue!(RefundReason.workerFailure)
        )(context, output);
    default:
        return fail(ErrKind.badInstruction, JobStatus.shape, output);
    }
}

private void refundedPlan(ref const JobContext context, RefundReason reason,
        ref const JobPayment returned, ref Result!JobPlan output)
{
    const change = Refund(context.observation.slot, context.state.meta.price, context.state.meta
            .revision + 1, reason);
    JobMeta next;
    updated(context.state.meta, change, next);
    const plan = JobPlan(next, typeof(JobPlan.result).init, returned);
    ok(plan, output);
}

private void refundPayment(ref const JobContext context, RefundReason reason, ref Result!JobPlan output)
{
    Result!JobPayment transfer;
    payment!(PaymentKind.refundPrice)(context, transfer);
    transfer.match!((ref const SlonError error) { fail(error, output); },
            (ref const JobPayment returned) { refundedPlan(context, reason, returned, output); });
}

private void refundJob(ref const JobContext context, ref Result!JobPlan output)
{
    Result!RefundReason reason;
    refundReason(context, reason);
    reason.match!((ref const SlonError error) { fail(error, output); },
            (ref const RefundReason selected) { refundPayment(context, selected, output); });
}

private void surplusPlan(ref const JobContext context, ref const JobPayment returned, ref Result!JobPlan output)
{
    const plan = JobPlan(context.state.meta, typeof(JobPlan.result).init, returned);
    ok(plan, output);
}

private void sweep(ref const JobContext context, ref Result!JobPlan output)
{
    Result!JobPayment transfer;
    payment!(PaymentKind.surplus)(context, transfer);
    transfer.match!((ref const SlonError error) { fail(error, output); },
            (ref const JobPayment returned) { surplusPlan(context, returned, output); });
}

private void sweepJob(ref const JobContext context, ref Result!JobPlan output)
{
    pipeline!(require!(terminal, JobStatus.phase), sweep)(context, output);
}

private void transition(ref const JobContext context, ref Result!JobPlan output)
{
    switch (context.command.op)
    {
    case JobOp.accept:
        return acceptJob(context, output);
    case JobOp.submit:
        return submitJob(context, output);
    case JobOp.pay:
        return payJob(context, output);
    case JobOp.expire:
    case JobOp.cancel:
    case JobOp.declareFailure:
        return refundJob(context, output);
    case JobOp.sweep:
        return sweepJob(context, output);
    default:
        return fail(ErrKind.badInstruction, JobStatus.shape, output);
    }
}

void planJob(ref const JobState state, ref const JobCommand command,
        ref const JobObservation observation, ref Result!JobPlan output)
{
    const context = JobContext(state, command, observation);
    pipeline!(
            validated!validState,
            require!(knownOperation, JobStatus.shape),
            require!(currentRevision, JobStatus.stale),
            require!(originalTerms, JobStatus.terms),
            require!(commandShape, JobStatus.shape),
            require!(currentSlot, JobStatus.deadline),
            require!(rentObserved, JobStatus.balance),
            require!(storageCovered, JobStatus.balance),
            require!(principalCovered, JobStatus.balance),
            transition
    )(context, output);
}
