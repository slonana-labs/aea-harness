/// Deliberate defects in the kernel and worker admission rules. Each must turn a native test red.
module host.kernel_mutations;

import host.worker_mutations : Mutation;

private enum job = "source/aea/job.d", transition = "source/aea/job_transition.d",
    offer = "source/aea/job_offer.d", state = "source/aea/job_state.d", workerJob = "source/aea/worker_job.d";
private enum string[] lifecycle = ["job_transition", "job"], offering = ["job_offer"], funding = [
    "job"
],
    workerAdmission = ["worker_job"];

/// Pairs, not singles: `principalCovered` and `fundedAmount` both stop a payout cutting into the storage floor,
/// `validPaidState` and `paidPhase` both refuse a bad paid state, so each pair is broken together. The two
/// `knownOperation` checks are also backed by the switch default, `commandShape` and `writableJob`.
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
    Mutation("a payer with no rent floor funds an offer", state, "require!(payerRentPresent, JobStatus.funding),", "",
            funding),
    Mutation("an offer may carry a zero price", state, "require!(pricePresent, JobStatus.funding),", "", funding),
    Mutation("an offer skips the rent admission rule", state, "require!(rentAdmitted, JobStatus.funding),", "",
            funding),
    Mutation("an offer may carry a zero rent floor", state, "input.observation.floor != 0 &&", "", funding),
    Mutation("an offer may exceed the rent bound", state, "&& input.observation.floor <= input.observation.maximumRent",
            "", funding),
    Mutation("the offer total may overflow", state, "require!(totalFits, JobStatus.overflow, ErrKind.overflow),", "",
            funding),
    Mutation("an offer may exceed the debit cap", state,
            "require!(debitAdmitted, JobStatus.funding, ErrKind.insufficient),", "", funding),
    Mutation("an offer may overdraw the payer", state,
            "require!(debitFunded, JobStatus.funding, ErrKind.insufficient),", "", funding),
    Mutation("an offer may strand the payer below its rent floor", state,
            "require!(payerRetained, JobStatus.funding, ErrKind.insufficient),", "", funding),
    Mutation("a pre-funded job address is charged in full", state,
            "return input.observation.opening < required ? required - input.observation.opening : 0;",
            "return required;", funding),
    Mutation("acceptance needs no worker signature", job,
            "require!(actorIs!\"worker\", JobStatus.authority),\n            require!(beforeAcceptance",
            "require!(beforeAcceptance", lifecycle),
    Mutation("a result without a digest is accepted", job, "require!(resultHasDigest, JobStatus.hash),", "", lifecycle),
    Mutation("pay works outside the earned phase", job,
            "pipeline!(require!(phaseIs!(JobPhase.earned), JobStatus.phase), collect)", "pipeline!(collect)",
            lifecycle),
    Mutation("failure needs no worker signature", job,
            "require!(actorIs!\"worker\", JobStatus.authority),\n                reasonValue",
            "reasonValue", lifecycle),
    Mutation("a malformed command passes the shape check", job, "require!(commandShape, JobStatus.shape),", "",
            lifecycle),
    Mutation("an unobserved rent rate is accepted", job, "require!(rentObserved, JobStatus.balance),", "", lifecycle),
    Mutation("a job record with a bad identity is valid", state, "require!(identitiesValid, JobStatus.terms),", "",
            lifecycle),
    Mutation("a job record with bad funding is valid", state, "require!(fundingValid, JobStatus.terms),", "",
            lifecycle),
    Mutation("a job record with bad deadlines is valid", state, "require!(deadlinesValid, JobStatus.terms),", "",
            lifecycle),
    Mutation("a job record of the wrong length is valid", state, "require!(inputLengthValid, JobStatus.shape),", "",
            lifecycle),
    Mutation("a job record in an unknown phase is valid", state,
            "require!(inputLengthValid, JobStatus.shape),\n            require!(phaseValid, JobStatus.state)",
            "require!(inputLengthValid, JobStatus.shape)", lifecycle),
    Mutation("a wrong account count is accepted", transition,
            "require!(accountCountValid, JobStatus.shape),\n            require!(writableJob",
            "require!(writableJob", lifecycle),
    Mutation("a read-only job account is accepted", transition,
            "\n            require!(writableJob, JobStatus.authority))(context, checked)", ")(context, checked)",
            lifecycle),
    Mutation("the worker skips validPolicy", workerJob,
            "require!(validPolicy, WorkerStatus.policy),", "", workerAdmission),
    Mutation("the worker skips isolatedAuthority", workerJob,
            "require!(isolatedAuthority, WorkerStatus.identity),", "", workerAdmission),
    Mutation("the worker skips boundOffer", workerJob,
            "require!(boundOffer, WorkerStatus.identity),", "", workerAdmission),
    Mutation("the worker skips offeredPhase", workerJob,
            "require!(offeredPhase, WorkerStatus.phase),", "", workerAdmission),
    Mutation("the worker skips futureWindow", workerJob,
            "require!(futureWindow, WorkerStatus.deadline),", "", workerAdmission),
    Mutation("the worker skips sufficientSlack", workerJob,
            "require!(sufficientSlack, WorkerStatus.deadline),", "", workerAdmission),
    Mutation("the worker skips beforeKernelDeadlines", workerJob,
            "require!(beforeKernelDeadlines, WorkerStatus.deadline),", "", workerAdmission),
    Mutation("the worker skips costCovered", workerJob,
            "require!(costCovered, WorkerStatus.margin),", "", workerAdmission),
    Mutation("the worker skips positiveMargin", workerJob,
            "require!(positiveMargin, WorkerStatus.margin),", "", workerAdmission),
    Mutation("the worker skips marginRateCovered", workerJob,
            "require!(marginRateCovered, WorkerStatus.margin),", "", workerAdmission),
    Mutation("the worker skips rentObserved", workerJob,
            "require!(rentObserved, WorkerStatus.funding),", "", workerAdmission),
    Mutation("the worker skips storageCovered", workerJob,
            "require!(storageCovered, WorkerStatus.funding),", "", workerAdmission),
    Mutation("the worker skips priceCovered", workerJob,
            "require!(priceCovered, WorkerStatus.funding),", "", workerAdmission),
    Mutation("the worker skips validAdmission", workerJob,
            "require!(validAdmission, WorkerStatus.state),", "", workerAdmission),
    Mutation("the worker skips immutableTerms", workerJob,
            "require!(immutableTerms, WorkerStatus.identity),", "", workerAdmission),
    Mutation("the worker skips exactResult", workerJob,
            "require!(exactResult, WorkerStatus.result),", "", workerAdmission),
    Mutation("the worker skips validWindow", workerJob,
            "require!(validWindow, WorkerStatus.deadline),", "", workerAdmission),
    Mutation("the worker skips currentExecution", workerJob,
            "require!(currentExecution, WorkerStatus.deadline),", "", workerAdmission),
    Mutation("the worker skips atomicPayment", workerJob,
            "require!(atomicPayment, WorkerStatus.settlement),", "", workerAdmission),
    Mutation("the worker skips jobDebit", workerJob,
            "require!(jobDebit, WorkerStatus.settlement),", "", workerAdmission),
    Mutation("the worker skips treasuryCredit", workerJob,
            "require!(treasuryCredit, WorkerStatus.settlement),", "", workerAdmission),
    Mutation("the worker skips provenPayment", workerJob,
            "require!(provenPayment, WorkerStatus.settlement),", "", workerAdmission),
    Mutation("the worker settles a paid state with no validity or phase rule", workerJob,
            "require!(validPaidState, WorkerStatus.state),\n            require!(paidPhase, WorkerStatus.phase),", "",
            workerAdmission),
    Mutation("the worker skips validOffer", workerJob,
            "require!(validOffer, WorkerStatus.state),", "", workerAdmission),
    Mutation("a payout may cut into the storage floor", job, "require!(fundedAmount, JobStatus.balance),", "",
            lifecycle, ["require!(principalCovered, JobStatus.balance),", ""]),
];

/// Rules left out on purpose, each backed by another layer (see the note above the table).
immutable string[] waivedRules = [
    "knownOperation"
];

/// Every `require!` rule name in the given sources that no mutation breaks and no waiver excuses.
string[] unbrokenRules(const(string)[] sources)
{
    import std.algorithm : any, canFind, sort, uniq;
    import std.array : array;
    import std.ascii : isAlphaNum;
    import std.string : indexOf;

    string[] names;
    foreach (string text; sources)
        for (string rest = text;;)
        {
            const at = rest.indexOf("require!(");
            if (at < 0)
                break;
            rest = rest[at + 9 .. $];
            size_t end;
            while (end < rest.length && rest[end].isAlphaNum)
                end++;
            names ~= rest[0 .. end].idup;
        }
    string[] missing;
    foreach (name; names.sort.uniq)
        if (!waivedRules.canFind(name) && !kernelMutations.any!(row => ([row.from] ~ row.more)
                .any!(text => text.canFind("require!(" ~ name))))
            missing ~= name;
    return missing;
}
