/// Authenticated obligation transitions. Runtime observations enter the pure
/// planner; one staged record and exact lamport deltas publish only on success.
module aea.job_transition;

import aea.bytes;
import aea.creation_policy : creationRent;
import aea.job;
import aea.job_address;
import aea.job_hash;
import aea.job_record;
import aea.job_state;
import aea.loader;
import aea.slonad;

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc;
extern (C) ulong sol_get_rent_sysvar(ubyte* output) nothrow @nogc;

private struct TransitionContext
{
    const(ubyte)[] bytes;
    Frame frame;
    JobCommand command;
}

private struct ObservedJob
{
    JobObservation observation;
    ulong receiverFloor;
}

static assert(Result!TransitionContext.sizeof <= 1024);

@safe pure nothrow @nogc
{
    private ulong read64(const(ubyte)[] bytes, size_t at)
    {
        ulong value;
        static foreach (i; 0 .. 8)
            value |= cast(ulong) bytes[at + i] << (8 * i);
        return value;
    }

    private void put64(ubyte[] bytes, size_t at, ulong value)
    {
        static foreach (i; 0 .. 8)
            bytes[at + i] = cast(ubyte)(value >> (8 * i));
    }

    private size_t expectedAccounts(JobOp op)
    {
        switch (op)
        {
        case JobOp.accept:
        case JobOp.pay:
        case JobOp.expire:
        case JobOp.sweep:
            return 2;
        case JobOp.submit:
            return 1;
        case JobOp.cancel:
        case JobOp.declareFailure:
            return 3;
        default:
            return 0;
        }
    }

    private bool knownOperation(ref const TransitionContext context)
    {
        return context.command.op > JobOp.invalid && context.command.op <= JobOp.sweep;
    }

    private bool accountCountValid(ref const TransitionContext context)
    {
        return context.frame.count == expectedAccounts(context.command.op);
    }

    private bool writableJob(ref const TransitionContext context)
    {
        ref const AccountView job = context.frame.accounts[0];
        const program = context.bytes[context.frame.programOffset .. context.frame.programOffset + 32];
        return job.canonicalIndex == 0 && !job.signer && job.writable && !job.executable
            && job.dataLength == jobBytes
            && equalBytes(context.bytes[job.ownerOffset .. job.ownerOffset + 32], program);
    }

    private bool keyMatches(ref const TransitionContext context, size_t index,
            ref const ubyte[32] expected)
    {
        const at = context.frame.accounts[index].keyOffset;
        return equalBytes(context.bytes[at .. at + 32], expected[]);
    }

    private bool boundRecord(ref const TransitionContext context, ref const JobState state)
    {
        const at = context.frame.programOffset;
        return keyMatches(context, 0, state.meta.job)
            && equalBytes(context.bytes[at .. at + 32], state.meta.program[]);
    }

    private bool signerRole(ref const TransitionContext context, size_t index,
            ref const ubyte[32] expected)
    {
        ref const AccountView account = context.frame.accounts[index];
        return account.canonicalIndex != 0 && account.signer && !account.executable
            && keyMatches(context, index, expected);
    }

    private bool receiverRole(ref const TransitionContext context, ref const ubyte[32] expected)
    {
        ref const AccountView account = context.frame.accounts[1];
        // Crediting lamports does not authorize changing the recipient's data
        // or require System ownership. Executable destinations remain excluded;
        // clients must choose usable fixed recipients before accepting terms.
        return account.canonicalIndex != 0 && account.writable && !account.executable
            && account.dataLength <= maxAccountData
            && keyMatches(context, 1, expected);
    }

    /// Match the supported Rent threshold of exactly 2.0. The data length bound
    /// makes the size addition safe; limiting yearly rent to 2^53 preserves exact
    /// integer-to-double conversion and bounds the final product below 2^54.
    private bool receiverRent(size_t length, ulong rate, ref ulong output)
    {
        output = 0;
        if (length > maxAccountData || rate == 0)
            return false;
        const ulong chargeable = 128 + length;
        if (rate > (1UL << 53) / chargeable)
            return false;
        output = chargeable * rate * 2;
        return true;
    }

    private bool rolesValid(ref const TransitionContext context, ref const JobState state)
    {
        switch (context.command.op)
        {
        case JobOp.accept:
            return signerRole(context, 1, state.meta.worker);
        case JobOp.submit:
            return true;
        case JobOp.pay:
            return receiverRole(context, state.meta.beneficiary);
        case JobOp.expire:
        case JobOp.sweep:
            return receiverRole(context, state.meta.refund);
        case JobOp.cancel:
            return receiverRole(context, state.meta.refund)
                && signerRole(context, 2, state.meta.customer);
        case JobOp.declareFailure:
            return receiverRole(context, state.meta.refund)
                && signerRole(context, 2, state.meta.worker);
        default:
            return false;
        }
    }

    private bool pays(JobOp op)
    {
        return op >= JobOp.pay && op <= JobOp.sweep;
    }

    private void actualActor(ref const TransitionContext context, ref ubyte[32] output)
    {
        switch (context.command.op)
        {
        case JobOp.accept:
            copyBytes(context.bytes[context.frame.accounts[1].keyOffset .. context.frame.accounts[1]
                    .keyOffset + 32], output[]);
            return;
        case JobOp.cancel:
        case JobOp.declareFailure:
            copyBytes(context.bytes[context.frame.accounts[2].keyOffset .. context.frame.accounts[2]
                    .keyOffset + 32], output[]);
            return;
        default:
        case JobOp.submit:
        case JobOp.pay:
        case JobOp.expire:
        case JobOp.sweep:
            return;
        }
    }

    private bool paymentValid(ref const TransitionContext context, ref const ObservedJob observed,
            ref const JobPlan plan)
    {
        switch (plan.payment.kind)
        {
        case PaymentKind.none:
            return !pays(context.command.op);
        case PaymentKind.earnedPrice:
        case PaymentKind.refundPrice:
        case PaymentKind.surplus:
            return pays(context.command.op) && keyMatches(context, 1, plan.payment.destination)
                && plan.payment.amount != 0 && plan.payment.amount <= observed.observation.balance
                && plan.payment.remaining == observed.observation.balance - plan.payment.amount
                && plan.payment.amount <= ulong.max - observed.observation.destinationBalance
                && plan.payment.credited == observed.observation.destinationBalance + plan.payment
                    .amount
                    && plan.payment.credited >= observed.receiverFloor;
        default:
            return false;
        }
    }

    private void publish(ubyte[] bytes, ref const TransitionContext context,
            ref const JobPlan plan, ref const ubyte[jobBytes] staged)
    {
        ref const AccountView job = context.frame.accounts[0];
        // All reads, syscalls, encoding and validation have finished. These
        // bounded writes cannot reject; runtime transaction commit is atomic.
        copyBytes(staged[], bytes[job.dataOffset .. job.dataOffset + jobBytes]);
        switch (plan.payment.kind)
        {
        case PaymentKind.earnedPrice:
        case PaymentKind.refundPrice:
        case PaymentKind.surplus:
            put64(bytes, job.lamportsOffset, plan.payment.remaining);
            put64(bytes, context.frame.accounts[1].lamportsOffset, plan.payment.credited);
            return;
        default:
            return;
        }
    }

    private ulong stageAndPublish(ubyte[] bytes, ref const TransitionContext context,
            ref const JobState state, ref const JobPlan plan)
    {
        // encodeJob writes every byte. Avoid a redundant large stack memset.
        ubyte[jobBytes] staged = void;
        const payload = JobPayload(state.payload.input,
                plan.writeResult ? plan.result[0 .. plan.state.outputLength] : state.payload.result);
        const status = encodeJob(plan.state, payload, staged[]);
        switch (status)
        {
        case JobStatus.ok:
            publish(bytes, context, plan, staged);
            return 0;
        default:
            return status;
        }
    }

    private ulong planned(ubyte[] bytes, ref const TransitionContext context,
            ref const JobState state, ref const ObservedJob observed)
    {
        Result!JobPlan plan;
        planJob(state, context.command, observed.observation, plan);
        return plan.match!((ref const SlonError error) => error.detail,
                (ref const JobPlan value) => paymentValid(context, observed, value)
                ? stageAndPublish(bytes, context, state, value) : cast(ulong) JobStatus.balance);
    }
}

private bool canonicalJob(ref const JobState state) @system nothrow @nogc
{
    ubyte[32] address;
    ubyte bump;
    return deriveJobAddress(state.meta.program, state.meta.customer, state.meta.nonce, address, bump)
        && equalBytes(address[], state.meta.job[]);
}

private ulong observeAndPlan(ubyte[] bytes, ref const TransitionContext context,
        ref const JobState state) @system nothrow @nogc
{
    ubyte[40] clock;
    ubyte[24] rent;
    final switch (sol_get_clock_sysvar(clock.ptr) == 0 && sol_get_rent_sysvar(rent.ptr) == 0)
    {
    case false:
        return JobStatus.state;
    case true:
        break;
    }
    ObservedJob observed;
    const receiverLength = pays(context.command.op) ? context.frame.accounts[1].dataLength : 0;
    const supportedRent = read64(rent[], 8) == 0x4000000000000000UL
        && creationRent(jobBytes, read64(rent[], 0), observed.observation.currentFloor)
        && receiverRent(receiverLength, read64(rent[], 0), observed.receiverFloor);
    final switch (supportedRent)
    {
    case false:
        return JobStatus.balance;
    case true:
        break;
    }
    observed.observation.slot = read64(clock[], 0);
    observed.observation.balance = read64(bytes, context.frame.accounts[0].lamportsOffset);
    observed.observation.destinationBalance = pays(context.command.op)
        ? read64(bytes, context.frame.accounts[1].lamportsOffset) : 0;
    actualActor(context, observed.observation.actor);
    switch (context.command.op)
    {
    case JobOp.submit:
        return jobContentHash(true, context.command.result, observed.observation.resultHash)
            ? planned(bytes, context, state, observed) : cast(ulong) JobStatus.hash;
    default:
        return planned(bytes, context, state, observed);
    }
}

private ulong authenticated(ubyte[] bytes, ref const TransitionContext context,
        ref const JobState state) @system nothrow @nogc
{
    final switch (boundRecord(context, state) && rolesValid(context, state) && canonicalJob(state))
    {
    case false:
        return JobStatus.authority;
    case true:
        break;
    }
    const hashes = verifyJobHashes(state);
    return hashes == JobStatus.ok ? observeAndPlan(bytes, context, state) : cast(ulong) hashes;
}

private ulong loadRecord(ubyte[] bytes, ref const TransitionContext context) @system nothrow @nogc
{
    ref const AccountView account = context.frame.accounts[0];
    Result!JobState record;
    decodeJob(bytes[account.dataOffset .. account.dataOffset + account.dataLength], record);
    return record.match!((ref const SlonError error) => error.detail,
            (ref const JobState state) => authenticated(bytes, context, state));
}

/// The entrypoint validates public instruction framing before invoking this
/// boundary. command contains requests only; every observation comes from the
/// decoded runtime accounts/sysvars. No CPI, return-data publication or close.
ulong transitionJob(ubyte[] bytes, ref const JobCommand command) @system nothrow @nogc
{
    Frame frame;
    const status = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    switch (status)
    {
    case DecodeStatus.ok:
        break;
    default:
        return status;
    }
    const context = TransitionContext(bytes, frame, command);
    Result!TransitionContext checked;
    pipeline!(require!(knownOperation, JobStatus.shape), require!(accountCountValid, JobStatus.shape),
            require!(writableJob, JobStatus.authority))(context, checked);
    return checked.match!((ref const SlonError error) => error.detail,
            (ref const TransitionContext value) => loadRecord(bytes, value));
}
