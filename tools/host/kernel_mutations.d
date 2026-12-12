/// Deliberate defects in the kernel's money rules. Each must turn a native test red.
module host.kernel_mutations;

import host.worker_mutations : Mutation;

private enum job = "source/aea/job.d", transition = "source/aea/job_transition.d",
    offer = "source/aea/job_offer.d";
private enum string[] lifecycle = ["job_transition", "job"], offering = ["job_offer"];

/// Not listed: the payout bound is enforced three times (`principalCovered`, `fundedAmount`, `paymentValid`),
/// so removing any one of them changes nothing a test can see.
immutable Mutation[] kernelMutations = [
    Mutation("sweep works outside a terminal phase", job,
            "require!(terminal, JobStatus.phase), sweep", "sweep",
            lifecycle),
    Mutation("cancel works outside the offered phase", job,
            "require!(phaseIs!(JobPhase.offered), JobStatus.phase),\n                require!(actorIs!\"customer\"",
            "require!(actorIs!\"customer\"", lifecycle),
    Mutation("cancel needs no customer signature", job,
            "require!(actorIs!\"customer\", JobStatus.authority),", "",
            lifecycle),
    Mutation("failure works outside the accepted phase", job,
            "require!(phaseIs!(JobPhase.accepted), JobStatus.phase),\n                "
            ~ "require!(actorIs!\"worker\", JobStatus.authority),\n                "
            ~ "reasonValue!(RefundReason.workerFailure)",
            "require!(actorIs!\"worker\", JobStatus.authority),\n                "
            ~ "reasonValue!(RefundReason.workerFailure)", lifecycle),
    Mutation("acceptance ignores its deadline", job, "require!(beforeAcceptance, JobStatus.deadline),", "", lifecycle),
    Mutation("submission ignores its deadline", job, "require!(beforeDelivery, JobStatus.deadline),", "", lifecycle),
    Mutation("any result is accepted", job, "require!(exactResult, JobStatus.result),", "", lifecycle),
    Mutation("an offer expires early", job, "require!(offerExpired, JobStatus.deadline),", "", lifecycle),
    Mutation("a delivery expires early", job, "require!(deliveryExpired, JobStatus.deadline),", "", lifecycle),
    Mutation("a stale revision is accepted", job, "require!(currentRevision, JobStatus.stale),", "", lifecycle),
    Mutation("changed terms are accepted", job, "require!(originalTerms, JobStatus.terms),", "", lifecycle),
    Mutation("a clock that went backwards is accepted", job,
            "require!(currentSlot, JobStatus.deadline),", "",
            lifecycle),
    Mutation("a job below its rent floor is accepted", job,
            "require!(storageCovered, JobStatus.balance),", "",
            lifecycle),
    Mutation("a payout may overflow the receiver", job, "require!(recipientRoom, JobStatus.overflow),", "", lifecycle),
    Mutation("a zero payout is accepted", job, "require!(positiveAmount, JobStatus.balance),", "", lifecycle),
    Mutation("the record need not name this account", transition, "boundRecord(context, state) &&", "", lifecycle),
    Mutation("the job address is not re-derived", transition, "&& canonicalJob(state))", ")", lifecycle),
    Mutation("a signer role needs no signature", transition,
            "account.canonicalIndex != 0 && account.signer && !account.executable",
            "account.canonicalIndex != 0 && !account.executable", lifecycle),
    Mutation("the receiver may end below its rent floor", transition,
            "&& plan.payment.credited >= observed.receiverFloor;", ";", lifecycle),
    Mutation("an offer may reuse a funded data account", offer, "job.dataLength == 0 &&", "", offering),
    Mutation("an offer needs no customer signature", offer, "customerRole(frame.accounts[1])", "true", offering),
    Mutation("the refund address is not vetted", offer, "&& safeIdentity(offer.refund, layout)", "", offering),
    Mutation("an offer is accepted at or after the kernel's deploy slot", offer,
            "output.slot <= number(bytes, frame.accounts[4].dataOffset + 4)", "false", offering),
];
