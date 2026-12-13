module job_test;

import aea.aggregate : maxInputBytes;
import aea.bytes;
import aea.hashing;
import aea.job;
import aea.job_hash;
import aea.job_record;
import aea.job_state;
import aea.slonad;
import host.job_fixtures;
import probes.job_entry : JobProbeInput, jobQuery;
import std.conv : to;
import std.bigint : BigInt;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private __gshared size_t hashCalls, failHash;

extern (C) ulong sol_sha256(const(HashSlice)* parts, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (++hashCalls == failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 digest;
    digest.start();
    foreach (i; 0 .. count)
        digest.put(parts[i].data[0 .. cast(size_t) parts[i].length]);
    const value = digest.finish();
    output[0 .. 32] = value[];
    return 0;
}

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "native contract tests do not publish return data");
}

private size_t fixtureChecks()
{
    size_t checks;
    foreach (test; jobCases())
    {
        hashCalls = 0;
        failHash = test.failHash;
        const record = test.record.dup;
        const wire = test.wire.dup;
        const input = JobProbeInput(test.record, test.wire);
        ubyte[1346] output;
        output[] = 165;
        const status = jobQuery(input, output[1 .. $ - 1]);
        assert(status == test.status, test.name ~ ": " ~ to!string(status) ~ " expected " ~ to!string(
                test.status));
        assert(output[0] == 165 && output[$ - 1] == 165, "guard bytes");
        if (status == 0)
            assert(output[1 .. $ - 1] == test.expected ~ test.payment, test.name ~ ": complete independent poststate");
        else
            foreach (ch; output)
                assert(ch == 165, test.name ~ ": rejection changed output");
        assert(test.record == record && test.wire == wire, test.name ~ ": immutable inputs");
        checks++;
    }
    failHash = 0;
    return checks;
}

private bool fundingExpected(ulong price, ref const FundingObservation o)
{
    // Independent unbounded integer ledger: no production checked-arithmetic helper.
    const obligation = BigInt(price) + BigInt(o.floor);
    const funded = obligation > BigInt(o.opening) ? obligation : BigInt(o.opening);
    const debit = funded - BigInt(o.opening);
    const remainder = BigInt(o.payerBalance) - debit;
    const validTerms = price != 0 && o.floor != 0 && o.payerFloor != 0;
    const limits = o.floor <= o.maximumRent && debit <= BigInt(o.maximumDebit);
    const representable = obligation <= BigInt(ulong.max) && funded <= BigInt(ulong.max);
    const rentRetained = remainder == 0 || remainder >= BigInt(o.payerFloor);
    return validTerms && limits && representable && rentRetained;
}

private size_t fundingChecks()
{
    size_t checks;
    foreach (price; [0UL, 1UL, 50UL, ulong.max])
        foreach (floor; [0UL, 1UL, 1000UL, ulong.max])
            foreach (opening; [0UL, 100UL, 1050UL, ulong.max])
                foreach (payer; [0UL, 1UL, 950UL, 1000UL, 2000UL, ulong.max])
                    foreach (cap; [0UL, 950UL, ulong.max])
                        foreach (rentCap; [0UL, 1000UL, ulong.max])
                        {
                            const observation = FundingObservation(floor, opening, payer, 100, rentCap, cap);
                            const before = observation;
                            Result!FundingPlan result;
                            const old = FundingPlan(999, 999, 999);
                            ok(old, result);
                            planFunding(price, observation, result);
                            const accepted = result.match!((ref const SlonError error) {
                                assert(error.detail == JobStatus.funding || error.detail == JobStatus
                                    .overflow);
                                return false;
                            }, (ref const FundingPlan plan) {
                                assert(plan.debit <= cap && plan.debit <= payer);
                                assert(plan.jobBalance >= opening && plan.jobBalance - opening == plan
                                    .debit);
                                assert(payer - plan.payerBalance == plan.debit);
                                assert(plan.jobBalance >= floor && plan.jobBalance - floor >= price);
                                assert(plan.payerBalance == 0 || plan.payerBalance >= 100);
                                return true;
                            });
                            assert(accepted == fundingExpected(price, observation));
                            assert(observation == before);
                            checks++;
                        }
    const absentRent = FundingObservation(1000, 100, 2000, 0, 1000, 950);
    Result!FundingPlan rejected;
    planFunding(50, absentRent, rejected);
    assert(rejected.match!((ref const SlonError error) => error.detail == JobStatus.funding,
            (ref const FundingPlan _) => false), "missing payer rent observation fails closed");
    return checks + 1;
}

private size_t codecChecks()
{
    size_t checks;
    foreach (ubyte phase; [cast(ubyte) 1, 2, 3, 4])
    {
        auto bytes = jobRecord(phase);
        Result!JobState parsed;
        decodeJob(bytes, parsed);
        parsed.match!((ref const SlonError _) { assert(false); }, (ref const JobState state) {
            ubyte[1280] buffer;
            foreach (length; 0 .. buffer.length)
            {
                buffer[] = 165;
                assert(encodeJob(state.meta, state.payload, buffer[0 .. length]) == JobStatus.shape);
                foreach (ch; buffer)
                    assert(ch == 165);
                checks++;
            }
            const before = bytes.dup;
            assert(encodeJob(state.meta, state.payload, bytes) == JobStatus.shape);
            assert(before == bytes, "overlapping encoding must reject before writes");
            assert(encodeJob(state.meta, state.payload, buffer[]) == JobStatus.ok);
            assert(buffer[] == before, "canonical round trip");
            JobMeta invalid = state.meta;
            invalid.revision = ulong.max;
            buffer[] = 165;
            assert(encodeJob(invalid, state.payload, buffer[]) != JobStatus.ok);
            foreach (ch; buffer)
                assert(ch == 165);
            checks += 3;
        });
        foreach (length; 0 .. bytes.length)
        {
            decodeJob(bytes[0 .. length], parsed);
            assert(parsed.match!((ref const SlonError error) => error.detail == JobStatus.shape,
                    (ref const JobState _) => false), "decode failure clears old success");
            checks++;
        }
    }
    return checks;
}

private size_t ownedPlanChecks()
{
    auto bytes = jobRecord(2, true);
    auto candidate = jobOutput(true);
    Result!JobState decoded;
    decodeJob(bytes, decoded);
    decoded.match!((ref const SlonError _) { assert(false); }, (ref const JobState state) {
        const metaBefore = state.meta;
        JobCommand command;
        command.op = JobOp.submit;
        command.revision = 2;
        command.termsHash = state.meta.termsHash;
        command.result = candidate;
        JobObservation observation;
        observation.slot = 140;
        observation.balance = 1050;
        observation.currentFloor = 1000;
        assert(jobContentHash(true, candidate, observation.resultHash));
        Result!JobPlan result;
        planJob(state, command, observation, result);
        candidate[] = 255;
        result.match!((ref const SlonError _) { assert(false); }, (ref const JobPlan plan) {
            assert(plan.result[] == jobOutput(true), "result owns all verified bytes");
            assert(plan.payment.kind == PaymentKind.none && plan.writeResult);
            assert(plan.state.phase == JobPhase.earned && plan.state.settledAmount == 0);
        });
        assert(state.meta == metaBefore && bytes == jobRecord(2, true));
        auto restored = command;
        restored.result = jobOutput(true);
        auto blank = observation;
        blank.resultHash[] = 0;
        planJob(state, restored, blank, result);
        assert(result.match!((ref const SlonError error) => error.detail == JobStatus.hash,
            (ref const JobPlan _) => false), "a zero result digest is refused");
        JobMeta sized = state.meta;
        foreach (length; [cast(ushort) 0, 42, cast(ushort)(maxInputBytes + 1)])
        {
            sized.inputLength = cast(ushort) length;
            assert(validateJob(sized) == JobStatus.shape, "an out of range input length is refused");
        }
        planJob(state, command, observation, result);
        assert(result.match!((ref const SlonError error) => error.detail == JobStatus.result,
            (ref const JobPlan _) => false), "failed submission replaces previous successful plan");
    });
    ubyte[32] digest;
    digest[] = 165;
    hashCalls = 0;
    failHash = 1;
    assert(!jobContentHash(true, candidate, digest));
    foreach (ch; digest)
        assert(ch == 165, "failed hash cannot expose partial digest");
    failHash = 0;
    return 10;
}

void main()
{
    const checks = fixtureChecks() + fundingChecks() + codecChecks() + ownedPlanChecks();
    writeln("PASS ", checks,
            " obligation checks: fixed entitlements, deterministic output, refunds, conservation and owned plans");
}
