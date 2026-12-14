module aea.worker_job_test;

import aea.worker_job;
import aea.job_record;
import aea.job_state;
import aea.slonad;
import aea.state;
import aea.snapshot;
import aea.read_action : validateReadProfile, ReadActionStatus;
import host.elf : writeLE;
import host.job_fixtures : jobRecord, jobOutput, jobContentDigest;
import host.snapshot_fixtures : snapshotCases, snapshotFixture;
import std.bigint : BigInt;
import std.stdio : writeln;

private JobState offer(bool maximum = false)
{
    const bytes = jobRecord(1, maximum);
    Result!JobState decoded;
    decodeJob(bytes, decoded);
    return decoded.match!((ref const SlonError error) {
        assert(false, "invalid independent fixture");
        return JobState.init;
    }, (ref const JobState value) => value);
}

private WorkerPolicy policy(ref const JobState job)
{
    return WorkerPolicy(job.meta.program, job.meta.worker, job.meta.beneficiary, 10, 30, 119, 1, 1000);
}

private WorkerObservation observation()
{
    return WorkerObservation(110, 1050, 1000);
}

private bool admitted(ref const JobState job, ref const WorkerPolicy terms, ref const WorkerObservation seen)
{
    const previousJob = job;
    const previousPolicy = terms;
    const previousObservation = seen;
    Result!WorkerAdmission result;
    const stale = WorkerAdmission.init;
    ok(stale, result);
    planWorkerJob(job, terms, seen, result);
    assert(job == previousJob && terms == previousPolicy && seen == previousObservation);
    return result.match!((ref const SlonError error) => false, (ref const WorkerAdmission value) {
        assert(value.offered == job.meta);
        assert(value.preparedSlot == seen.slot && value.earliestSlot == seen.slot + 1);
        assert(value.deadlineSlot == terms.deadline);
        assert(value.resultLength == job.meta.inputLength + 24);
        assert(value.storageFloor >= seen.currentRentFloor && value.storageFloor >= job.meta
            .storageFloor);
        return true;
    });
}

private bool refusedOffer(ref const JobState job)
{
    const terms = policy(job);
    const seen = observation();
    return !admitted(job, terms, seen);
}

private WorkerAdmission admission(ref const JobState job)
{
    const terms = policy(job);
    const seen = observation();
    Result!WorkerAdmission result;
    planWorkerJob(job, terms, seen, result);
    return result.match!((ref const SlonError error) {
        assert(false, "expected admission");
        return WorkerAdmission.init;
    }, (ref const WorkerAdmission value) => value);
}

private size_t marginChecks()
{
    size_t checks;
    foreach (price; [1UL, 2, 50, 10_000, ulong.max - 1])
        foreach (cost; [0UL, 1, 10, 49, 50, ulong.max / 2, ulong.max - 1])
            foreach (profit; [0UL, 1, 10, ulong.max])
                foreach (ushort rate; [0, 1, 3333, 10_000, 10_001, ushort.max])
                {
                    auto job = offer();
                    job.meta.price = price;
                    job.meta.storageFloor = 1;
                    job.meta.openingBalance = 0;
                    job.meta.fundingDebit = price + 1;
                    auto terms = policy(job);
                    terms.minimumProfit = profit;
                    terms.maximumCost = cost;
                    terms.minimumMarginBps = rate;
                    const seen = WorkerObservation(110, price + 1, 1);
                    const net = BigInt(price) - BigInt(cost);
                    const required = (BigInt(cost) * BigInt(rate) + 9999) / 10_000;
                    const expected = profit != 0 && rate <= 10_000
                        && net >= BigInt(profit) && net >= required;
                    assert(admitted(job, terms, seen) == expected, "independent unbounded margin oracle");
                    ++checks;
                }
    return checks;
}

private size_t boundaryChecks()
{
    size_t checks;
    foreach (slot; [0UL, 99, 100, 110, 118, 119, 120, ulong.max])
        foreach (deadline; [0UL, 100, 110, 111, 119, 120, 149, ulong.max])
            foreach (slack; [0UL, 1, 2, ulong.max])
            {
                const job = offer();
                auto terms = policy(job);
                terms.deadline = deadline;
                terms.minimumSlack = slack;
                auto seen = observation();
                seen.slot = slot;
                const expected = slack > 0 && slot >= 100 && slot < deadline && deadline < 120
                    && BigInt(deadline) - BigInt(slot) >= BigInt(slack);
                assert(admitted(job, terms, seen) == expected);
                ++checks;
            }
    foreach (floor; [0UL, 1, 1000, 1001, ulong.max])
        foreach (balance; [0UL, 999, 1000, 1049, 1050, 1051, ulong.max])
        {
            const job = offer();
            const terms = policy(job);
            const seen = WorkerObservation(110, balance, floor);
            const expected = floor != 0 && BigInt(balance) >= BigInt(floor > 1000 ? floor : 1000) + 50;
            assert(admitted(job, terms, seen) == expected);
            ++checks;
        }
    foreach (field; ["kernel", "worker", "treasury"])
    {
        const job = offer();
        auto terms = policy(job);
        switch (field)
        {
        case "kernel":
            terms.kernel[0] ^= 1;
            break;
        case "worker":
            terms.worker[0] ^= 1;
            break;
        default:
            terms.treasury[0] ^= 1;
            break;
        }
        const seen = observation();
        assert(!admitted(job, terms, seen));
        ++checks;
    }
    auto reusedAuthority = offer();
    reusedAuthority.meta.worker = reusedAuthority.meta.beneficiary;
    const sharedPolicy = policy(reusedAuthority);
    const seen = observation();
    assert(!admitted(reusedAuthority, sharedPolicy, seen), "treasury may not be reused as worker authority");
    JobState shortLength = offer();
    --shortLength.meta.inputLength;
    assert(refusedOffer(shortLength), "an offer records the length of its payload");
    JobState accepted = offer();
    accepted.meta.phase = JobPhase.accepted;
    accepted.meta.revision = 2;
    accepted.meta.acceptedSlot = accepted.meta.createdSlot + 1;
    assert(refusedOffer(accepted), "only an offered job is admitted");
    foreach (maximum; [false, true])
    {
        const job = offer(maximum);
        const planned = admission(job);
        assert(planned.result[0 .. planned.resultLength] == jobOutput(maximum));
        auto source = job.payload.input.dup;
        const borrowed = JobState(job.meta, JobPayload(source, null));
        const owned = admission(borrowed);
        source[] = 255;
        assert(owned.result[0 .. owned.resultLength] == jobOutput(maximum));
        checks += 2;
    }
    return checks + 3;
}

private JobState paidState(ref const WorkerAdmission admitted, ref const JobState before, ulong slot)
{
    JobMeta meta = admitted.offered;
    meta.phase = JobPhase.paid;
    meta.revision = 4;
    meta.acceptedSlot = meta.completedSlot = meta.settledSlot = slot;
    meta.settledAmount = meta.price;
    meta.outputLength = admitted.resultLength;
    const result = admitted.result[0 .. admitted.resultLength].dup;
    meta.outputHash[] = jobContentDigest("AEA-K1-OUTPUT1", result);
    return JobState(meta, JobPayload(before.payload.input, result));
}

private WorkerPayment payment(ulong slot)
{
    WorkerPayment result;
    result.slot = slot;
    result.jobBefore = 1050;
    result.jobAfter = 1000;
    result.treasuryBefore = 200;
    result.treasuryAfter = 250;
    result.completionHash[] = 19;
    return result;
}

private bool settled(ref const WorkerAdmission admitted, ref const JobState paid, ref const WorkerPayment observed)
{
    const beforeAdmission = admitted;
    const beforePaid = paid;
    const beforeObservation = observed;
    Result!Settlement result;
    const stale = Settlement.init;
    ok(stale, result);
    settleWorkerJob(admitted, paid, observed, result);
    assert(admitted == beforeAdmission && paid == beforePaid && observed == beforeObservation);
    return result.match!((ref const SlonError error) => false, (ref const Settlement value) {
        assert(value.spent == 0 && value.received == admitted.offered.price && value
            .resourcesReleased);
        assert(value.commitment == observed.completionHash);
        return true;
    });
}

private size_t settlementChecks()
{
    size_t checks;
    const job = offer();
    const accepted = admission(job);
    foreach (slot; [0UL, 100, 110, 111, 119, 120, 149, ulong.max])
    {
        const paid = paidState(accepted, job, slot);
        const observed = payment(slot);
        assert(settled(accepted, paid, observed) == (slot == 111 || slot == 119));
        ++checks;
    }
    const paid = paidState(accepted, job, 111);
    const validPayment = payment(111);
    static foreach (field; [
        "job", "customer", "worker", "beneficiary", "refund", "program", "termsHash", "inputHash",
        "payer"
    ])
    {
        {
            JobState changed = paid;
            __traits(getMember, changed.meta, field)[0] ^= 1;
            assert(!settled(accepted, changed, validPayment), "immutable identity changed");
            ++checks;
        }
    }
    static foreach (field; [
        "nonce", "price", "createdSlot", "acceptBy", "deliverBy", "storageFloor", "openingBalance",
        "fundingDebit", "acceptedSlot", "completedSlot", "settledSlot", "settledAmount"
    ])
    {
        {
            JobState changed = paid;
            ++__traits(getMember, changed.meta, field);
            assert(!settled(accepted, changed, validPayment));
            ++checks;
        }
    }
    foreach (jobAfter; [0UL, 999, 1000, 1001, ulong.max])
        foreach (treasuryAfter; [0UL, 199, 249, 250, 251, ulong.max])
        {
            WorkerPayment observed = validPayment;
            observed.jobAfter = jobAfter;
            observed.treasuryAfter = treasuryAfter;
            assert(settled(accepted, paid, observed) == (jobAfter == 1000 && treasuryAfter == 250));
            ++checks;
        }
    foreach (ushort length; [0, 66, 67, 106, 107, 347, 348, ushort.max])
    {
        WorkerAdmission changed = accepted;
        changed.resultLength = length;
        assert(settled(changed, paid, validPayment) == (length == 107));
        ++checks;
    }
    WorkerPayment noEvidence = validPayment;
    noEvidence.completionHash[] = 0;
    assert(!settled(accepted, paid, noEvidence));
    WorkerAdmission alteredOutput = accepted;
    alteredOutput.result[4] ^= 1;
    assert(!settled(alteredOutput, paid, validPayment));
    JobState notPaid = paid;
    notPaid.meta.phase = JobPhase.earned;
    assert(!settled(accepted, notPaid, validPayment), "only a paid job settles");
    JobState wrongRevision = paid;
    wrongRevision.meta.revision = 5;
    assert(!settled(accepted, wrongRevision, validPayment), "a paid job has its final revision");
    JobState refundReason = paid;
    refundReason.meta.reason = RefundReason.workerFailure;
    assert(!settled(accepted, refundReason, validPayment), "a paid job carries no refund reason");
    static foreach (field; ["preparedSlot", "earliestSlot"])
    {
        {
            WorkerAdmission up = accepted, down = accepted;
            ++__traits(getMember, up, field);
            --__traits(getMember, down, field);
            assert(!settled(up, paid, validPayment) && !settled(down, paid, validPayment),
                    "the prepared window is exact");
        }
    }
    foreach (limit; [accepted.offered.acceptBy, accepted.offered.deliverBy])
    {
        WorkerAdmission late = accepted;
        late.deadlineSlot = limit;
        assert(!settled(late, paid, validPayment), "the deadline stays below the kernel's limits");
    }
    return checks + 8;
}

private ubyte[] workerSnapshot()
{
    auto bytes = snapshotFixture(false);
    bytes[10] = 3;
    bytes[11] = 3;
    writeLE(bytes, 12, 28, 2);
    writeLE(bytes, 14, 0, 2);
    bytes[240 .. 272] = 23; // Independent deployment commitment.
    bytes[432 .. 464] = 17;
    ubyte[32] verifier;
    workerJobVerifier(verifier);
    bytes[368 .. 400] = verifier[];
    writeLE(bytes, 520, 50, 8);
    writeLE(bytes, 528, 110, 8);
    bytes[536 .. 824] = 0;
    bytes[536 .. 568] = 13;
    bytes[568 .. 600] = 10;
    bytes[600] = 1;
    bytes[608 .. 640] = 9;
    bytes[672] = 2;
    bytes[680 .. 712] = 2;
    bytes[744] = 1;
    bytes[824 .. $] = 0;
    bytes[824] = 1;
    writeLE(bytes, 826, 1000, 2);
    writeLE(bytes, 828, 10, 8);
    writeLE(bytes, 836, 30, 8);
    writeLE(bytes, 844, 1, 8);
    return bytes;
}

private Core coreState()
{
    Core core;
    core.agent[] = 1;
    core.treasury[] = 2;
    core.admin[] = 3;
    core.journal[] = 4;
    core.receipts[] = 5;
    core.policyHash[] = 6;
    core.mode = Mode.active;
    core.reserveFloor = 100;
    core.actionCap = 80;
    core.windowCap = 120;
    core.windowStart = 100;
    core.windowSlots = 20;
    core.lastAdmission = 1000;
    core.mandateEnd = 1100;
    return core;
}

private size_t snapshotChecks()
{
    size_t checks;
    foreach (test; snapshotCases())
    {
        SnapshotView view;
        assert(inspectSnapshot(test.bytes, view) == test.status, test.name);
        ++checks;
    }
    const bytes = workerSnapshot();
    SnapshotView view;
    assert(inspectSnapshot(bytes, view) == SnapshotStatus.ok);
    assert(validateReadProfile(view) == ReadActionStatus.shape);
    auto core = coreState();
    ubyte[32] digest;
    digest[] = 19;
    Intent intent;
    assert(admissionIntent(view, core, digest, 105, intent) == SnapshotStatus.ok);
    Journal journal;
    journal.agent = core.agent;
    assert(prepare(core, journal, intent, 105, 1000) == StateStatus.ok);
    assert(executionReady(view, core, journal, digest, 106) == SnapshotStatus.ok);
    core.mode = Mode.paused;
    assert(executionReady(view, core, journal, digest, 106) == SnapshotStatus.phase);

    foreach (offset; [
        10UL, 11, 14, 112, 304, 368, 504, 512, 528,
        568, 600, 640, 672, 712, 744, 824, 825
    ])
    {
        auto invalid = bytes.dup;
        invalid[offset] ^= 1;
        SnapshotView rejected;
        assert(inspectSnapshot(invalid, rejected) != SnapshotStatus.ok);
        assert(!rejected.valid());
        ++checks;
    }
    foreach (offset; [240UL, 336, 432, 520])
    {
        auto invalid = bytes.dup;
        invalid[offset .. offset + (offset == 520 ? 8 : 32)] = 0;
        SnapshotView rejected;
        assert(inspectSnapshot(invalid, rejected) != SnapshotStatus.ok);
        assert(!rejected.valid());
        ++checks;
    }
    foreach (offset; [536UL, 608, 680])
        foreach (ubyte key; [2, 3, 5, 99])
        {
            auto changed = bytes.dup;
            changed[offset .. offset + 32] = key;
            SnapshotView candidate;
            const shape = inspectSnapshot(changed, candidate);
            const initialCore = coreState();
            const admitted = shape == SnapshotStatus.ok
                && admissionIntent(candidate, initialCore, digest, 105, intent) == SnapshotStatus.ok;
            assert(admitted == ((offset == 680 && key == 2) || (offset == 608 && key == 99)));
            ++checks;
        }
    return checks + 6;
}

int main()
{
    const checks = marginChecks() + boundaryChecks() + settlementChecks() + snapshotChecks();
    writeln("PASS ", checks, " worker admission, settlement and isolated snapshot permission checks");
    return 0;
}
