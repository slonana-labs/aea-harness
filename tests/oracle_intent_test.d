module aea.oracle_intent_test;

import aea.oracle_intent;
import aea.oracle_intent_record;
import aea.oracle_intent_hash;
import aea.oracle_response;
import aea.oracle_action;
import aea.snapshot;
import aea.snapshot_hash;
import aea.handler;
import aea.state;
import aea.hashing;
import aea.slonad;
import aea.cpi_abi;
import host.oracle_intent_fixtures;
import host.elf : writeLE;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private size_t hashes, failure;

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    ++hashes;
    if (hashes == failure)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 digest;
    digest.start();
    foreach (i; 0 .. count)
        if (slices[i].length)
            digest.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    output[0 .. 32] = digest.finish()[];
    return 0;
}

extern (C) ulong sol_create_program_address(const(SolSeed)*, ulong, const(ubyte)*, ubyte*) nothrow @nogc
{
    assert(false, "pure intent tests cannot derive signer authority");
}

extern (C) ulong sol_invoke_signed_c(const(SolInstruction)*, SolAccountInfo*, ulong,
        const(SolSigner)*, ulong) nothrow @nogc
{
    assert(false, "pure intent tests cannot invoke another program");
}

private OracleIntentView load(const(ubyte)[] bytes)
{
    ubyte[32] program;
    program[] = 42;
    Result!OracleIntentView result;
    hashes = failure = 0;
    authenticateOracleIntent(bytes, program, result);
    OracleIntentView view;
    result.match!((SlonError _) { assert(false, "auth failed"); }, (ref const OracleIntentView value) {
        view = value;
    });
    assert(hashes == 3);
    return view;
}

private void pair(bool expired, ref Core core, ref Journal journal)
{
    const bytes = oracleIntentPair(expired);
    assert(decodeCore(bytes[0 .. 352], core) == StateStatus.ok);
    assert(decodeJournal(bytes[352 .. $], journal) == StateStatus.ok);
    assert(validatePair(core, journal) == StateStatus.ok);
}

private OracleIntentView planned(ref const Result!(Plan!OracleIntent) result,
        ref const OracleIntentView before, const(ubyte)[] expected, ulong previous)
{
    OracleIntentView next;
    result.match!((SlonError _) { assert(false, "plan failed"); }, (ref const Plan!OracleIntent plan) {
        assert(plan.effectCount == 1);
        assert(plan.effects[0] == Fx(FxTag.persistOracleIntent, plan.state.revision, previous));
        auto encoded = new ubyte[6144];
        assert(encodeOracleIntent(plan.state, before.wire, encoded) == OracleIntentStatus.ok);
        assert(encoded == expected);
        next = load(encoded);
    });
    return next;
}

private size_t codecChecks()
{
    size_t checks;
    foreach (ubyte phase; 1 .. 5)
        foreach (maximum; [false, true])
        {
            auto bytes = oracleIntentFixture(phase, maximum);
            auto view = load(bytes);
            auto encoded = new ubyte[6144];
            encoded[] = 0xa5;
            assert(encodeOracleIntent(view.state, view.wire, encoded) == OracleIntentStatus.ok);
            assert(encoded == bytes);
            ubyte[32] program, id;
            program[] = 42;
            assert(oracleQuestionId(view.state, view.wire, program, id));
            assert(id[] == questionIdentity(bytes));
            if (phase >= 3)
            {
                assert(oracleTerminalHash(view, program, id));
                assert(id[] == questionTerminalHash(bytes));
            }
            else
                assert(!oracleTerminalHash(view, program, id) && allZero(id[]));
            const unchanged = bytes.dup;
            assert(encodeOracleIntent(view.state, view.wire, bytes) == OracleIntentStatus.overlap);
            assert(bytes == unchanged);
            foreach (length; 0 .. bytes.length)
            {
                OracleIntentView rejected = view;
                assert(decodeOracleIntent(bytes[0 .. length], rejected) != OracleIntentStatus.ok);
                assert(rejected == OracleIntentView.init);
                ++checks;
            }
            foreach (size_t failAt; 1 .. 4)
            {
                hashes = 0;
                failure = failAt;
                Result!OracleIntentView failed;
                ok(view, failed);
                authenticateOracleIntent(bytes, program, failed);
                assert(failed.match!((SlonError error) => error.detail == OracleIntentStatus.hash,
                        (ref const OracleIntentView _) => false));
                assert(hashes == failAt);
                failure = 0;
                ++checks;
            }
            checks += 5;
        }
    return checks;
}

private OracleIssue issue(ref const OracleIntentView view)
{
    OracleIssue observed;
    observed.openingBalance = 144_000;
    observed.funded = 134_000;
    observed.receipt.response = view.state.response;
    observed.receipt.nonce = 7;
    observed.receipt.createdSlot = 105;
    observed.receipt.expirySlot = 405;
    observed.receipt.fee = 100_000;
    observed.receipt.responseRent = 20_000;
    observed.receipt.registryTopup = 5_000;
    observed.receipt.debit = 125_000;
    observed.receipt.payerRemaining = 19_000;
    return observed;
}

private size_t lifecycleChecks()
{
    Core core;
    Journal journal;
    pair(false, core, journal);
    const prepared = load(oracleIntentFixture());
    Result!(Plan!OracleIntent) result;
    prepareOracleIntent(core, journal, prepared, result);
    auto stage = planned(result, prepared, oracleIntentFixture(), 0);
    const observed = issue(stage);
    issueOracleIntent(core, journal, stage, observed, result);
    auto pending = planned(result, stage, oracleIntentFixture(2), 1);
    Result!OracleExpectation expected;
    oracleIntentExpectation(pending, 150, expected);
    expected.match!((SlonError _) { assert(false); }, (ref const OracleExpectation value) {
        assert(value.createdSlot == 105 && value.observedSlot == 150 && value.deadline == 450);
        assert(value.payer == prepared.state.purse && value.request.nonce == 7 && value.request.fee == 100_000);
    });
    const finalRecord = oracleIntentFixture(3);
    const finalView = load(finalRecord);
    OracleCloseObservation closure;
    closure.slot = 150;
    closure.receipt.refunded = 20_000;
    closure.receipt.payerBalance = 39_000;
    closure.receipt.evidence.disposition = OracleDisposition.ready;
    closure.receipt.evidence.httpStatus = 200;
    closure.receipt.evidence.fulfilledSlot = 120;
    closure.receipt.evidence.received = closure.receipt.evidence.total = 2;
    closure.receipt.evidence.digest = finalView.state.bodyHash;
    closure.receipt.evidence.fulfiller = finalView.state.fulfiller;
    closeOracleIntent(core, journal, pending, closure, result);
    auto closed = planned(result, pending, finalRecord, 2);
    assert(prepared == stage);
    ubyte[32] program, commitment;
    program[] = 42;
    assert(oracleTerminalHash(closed, program, commitment));
    Result!Instruction candidate;
    oracleIntentSettlement(core, journal, closed, commitment, candidate);
    Instruction settlement;
    candidate.match!((SlonError _) { assert(false); }, (ref const Instruction value) {
        settlement = value;
    });
    assert(settlement.settlement.spent == 115_000 && settlement.settlement.received == 0);
    assert(!settlement.settlementVerified && !settlement.recoveryVerified && !settlement.settlement
            .resourcesReleased);
    const active = AgentState(core, journal);
    Result!(Plan!AgentState) finished;
    agentHandler(active, settlement, finished);
    assert(finished.match!((SlonError e) => e.kind == ErrKind.unauthorized, (ref const Plan!AgentState _) => false));
    settlement.settlementVerified = true;
    settlement.settlement.resourcesReleased = true;
    agentHandler(active, settlement, finished);
    assert(finished.match!((SlonError e) => e.kind == ErrKind.unauthorized,
            (ref const Plan!AgentState _) => false));
    settlement.recoveryVerified = true;
    agentHandler(active, settlement, finished);
    finished.match!((SlonError _) { assert(false); }, (ref const Plan!AgentState value) {
        assert(value.state.core.totalSpent == 115_000 && value.state.core.totalEarned == 0);
        assert(value.state.core.reserved == 0);
    });
    issueOracleIntent(core, journal, pending, observed, result);
    assert(phaseError(result));
    closeOracleIntent(core, journal, closed, closure, result);
    assert(phaseError(result));
    oracleIntentExpectation(closed, 150, expected);
    assert(phaseError(expected));
    pair(true, core, journal);
    abandonOracleIntent(core, journal, prepared, 451, result);
    auto abandoned = planned(result, prepared, oracleIntentFixture(4), 1);
    assert(oracleTerminalHash(abandoned, program, commitment));
    oracleIntentSettlement(core, journal, abandoned, commitment, candidate);
    candidate.match!((SlonError _) { assert(false); }, (ref const Instruction value) {
        assert(value.op == Op.reconcileExpired && value.settlement.spent == 10_000 && value
            .settlement.received == 0);
    });
    return 14;
}

private size_t rejectionChecks()
{
    size_t checks;
    Core core;
    Journal journal;
    pair(false, core, journal);
    auto prepared = load(oracleIntentFixture());
    static foreach (field; ["agent", "journal", "policy", "profile", "intentHash"])
    {
        {
            auto changed = prepared;
            __traits(getMember, changed.state, field)[] = 99;
            assert(bindOracleIntent(core, journal, changed) != OracleIntentStatus.ok);
            ++checks;
        }
    }
    foreach (tag; 0 .. 256)
    {
        auto bytes = oracleIntentFixture();
        bytes[544] = cast(ubyte) tag;
        OracleIntentView view;
        assert((decodeOracleIntent(bytes, view) == OracleIntentStatus.ok) == (tag == 1));
        ++checks;
    }
    foreach (size_t at; [0, 9, 11, 14, 60, 568, 575, 6143])
    {
        auto bytes = oracleIntentFixture();
        bytes[at] ^= 1;
        OracleIntentView view;
        assert(decodeOracleIntent(bytes, view) != OracleIntentStatus.ok);
        ++checks;
    }
    foreach (size_t at; [
        28, 64, 96, 128, 160, 192, 224, 256, 288, 320, 416, 424, 432, 440, 448, 480, 547, 560, 600
    ])
    {
        auto bytes = oracleIntentFixture();
        bytes[at] ^= 1;
        ubyte[32] program;
        program[] = 42;
        Result!OracleIntentView result;
        authenticateOracleIntent(bytes, program, result);
        assert(result.match!((SlonError _) => true, (ref const OracleIntentView _) => false));
        ++checks;
    }
    return checks;
}

void main()
{
    const count = codecChecks() + lifecycleChecks() + rejectionChecks()
        + rewriteChecks() + budgetChecks() + boundQuestionChecks() + oracleProfileChecks();
    writeln("PASS ", count,
            " retained oracle intent checks: codecs, commitments, restart, pure plans and expense classification");
}

private size_t rewriteChecks()
{
    size_t checks;
    foreach (maximum; [false, true])
        foreach (phases; [[1, 2], [2, 3], [1, 4]])
        {
            auto record = oracleIntentFixture(cast(ubyte) phases[0], maximum);
            const expected = oracleIntentFixture(cast(ubyte) phases[1], maximum);
            const before = load(record);
            const next = load(expected).state;
            assert(rewriteOracleIntent(before, next, record) == OracleIntentStatus.ok);
            assert(record == expected);
            assert(load(record).state == next);
            const terminal = load(record);
            assert(rewriteOracleIntent(terminal, next, record) == OracleIntentStatus.phase);
            assert(record == expected);
            checks += 2;
        }
    foreach (size_t at; [28, 64, 96, 128, 160, 192, 224, 256, 288, 320, 480])
    {
        auto record = oracleIntentFixture();
        const before = load(record);
        auto altered = oracleIntentFixture(2);
        altered[at] ^= 1;
        OracleIntentView next;
        assert(decodeOracleIntent(altered, next) == OracleIntentStatus.ok);
        const unchanged = record.dup;
        assert(rewriteOracleIntent(before, next.state, record) == OracleIntentStatus.commitment);
        assert(record == unchanged);
        ++checks;
    }
    foreach (size_t at; [20, 544, 576, 6143])
    {
        auto record = oracleIntentFixture();
        // Snapshot the wire separately so a changed account payload is detectable.
        const before = load(record.dup);
        const next = load(oracleIntentFixture(2));
        record[at] ^= 1;
        const unchanged = record.dup;
        assert(rewriteOracleIntent(before, next.state, record) != OracleIntentStatus.ok);
        assert(record == unchanged);
        ++checks;
    }
    ubyte[32] digest, program;
    foreach (size_t at; [456, 536])
    {
        auto record = oracleIntentFixture(2);
        const before = load(record);
        auto changed = oracleIntentFixture(3);
        changed[at] ^= 1;
        OracleIntentView after;
        assert(decodeOracleIntent(changed, after) == OracleIntentStatus.ok);
        const unchanged = record.dup;
        assert(rewriteOracleIntent(before, after.state, record) == OracleIntentStatus.commitment);
        assert(record == unchanged);
        ++checks;
    }
    const closed = load(oracleIntentFixture(3));
    digest[] = 255;
    assert(!oracleTerminalHash(closed, program, digest) && allZero(digest[]));
    ++checks;
    const oversized = new ubyte[oracleWireLimit + 1];
    digest[] = 255;
    assert(!oracleWireHash(oversized, digest) && allZero(digest[]));
    const view = load(oracleIntentFixture());
    digest[] = 255;
    assert(!oracleQuestionId(view.state, view.wire, program, digest) && allZero(digest[]));
    program[] = 42;
    digest[] = 255;
    assert(!oracleQuestionId(view.state, oversized, program, digest) && allZero(digest[]));
    return checks + 3;
}

private size_t budgetChecks()
{
    Core core;
    Journal journal;
    pair(false, core, journal);
    const prepared = load(oracleIntentFixture());
    Result!(Plan!OracleIntent) result;
    OracleIntentView costly = prepared;
    costly.state.storageDebit = 100_001;
    assert(bindOracleIntent(core, journal, costly) == OracleIntentStatus.budget);
    auto observed = issue(prepared);
    observed.receipt.responseRent = 100_001;
    observed.receipt.debit = 205_001;
    observed.openingBalance = 220_000;
    observed.receipt.payerRemaining = 14_999;
    issueOracleIntent(core, journal, prepared, observed, result);
    assert(result.match!((SlonError e) => e.detail == OracleIntentStatus.budget,
            (ref const Plan!OracleIntent _) => false));
    observed = issue(prepared);
    observed.receipt.registryTopup = 90_001;
    observed.receipt.debit = 210_001;
    observed.openingBalance = 220_000;
    observed.receipt.payerRemaining = 9_999;
    issueOracleIntent(core, journal, prepared, observed, result);
    assert(result.match!((SlonError e) => e.detail == OracleIntentStatus.budget,
            (ref const Plan!OracleIntent _) => false));
    observed = issue(prepared);
    observed.openingBalance = observed.funded = 290_001;
    observed.receipt.payerRemaining = 165_001;
    issueOracleIntent(core, journal, prepared, observed, result);
    assert(result.match!((SlonError e) => e.detail == OracleIntentStatus.budget,
            (ref const Plan!OracleIntent _) => false));
    auto closed = load(oracleIntentFixture(3));
    closed.state.closeRefund = 19_999;
    assert(validateOracleIntent(closed.state, closed.wire) == OracleIntentStatus.budget);
    closed = load(oracleIntentFixture(3));
    closed.state.disposition = OracleDisposition.expired;
    closed.state.closedSlot = 406;
    closed.state.fulfilledSlot = 0;
    closed.state.httpStatus = 0;
    closed.state.received = closed.state.total = 0;
    closed.state.bodyHash[] = closed.state.fulfiller[] = 0;
    assert(validateOracleIntent(closed.state, closed.wire) == OracleIntentStatus.budget);
    closed.state.purseClosingBalance = 139_000;
    assert(validateOracleIntent(closed.state, closed.wire) == OracleIntentStatus.ok);
    return 7;
}

private bool phaseError(T)(ref const Result!T result)
{
    return result.match!((SlonError error) => error.detail == OracleIntentStatus.phase,
            (ref const T _) => false);
}

private size_t boundQuestionChecks()
{
    size_t checks;
    foreach (maximum; [false, true])
    {
        Core core;
        Journal journal;
        pair(false, core, journal);
        const prepared = load(oracleBoundQuestion(1, maximum));
        journal.intentHash = prepared.state.intentHash;
        const snapshot = oracleActionFixture(maximum);
        ubyte[32] program, question;
        program[] = 42;
        question[] = 17;
        const context = OracleActionContext(core, journal, program, question, snapshot);
        Result!OracleIntentView loaded;
        foreach (ubyte phase; 1 .. 5)
        {
            const record = oracleBoundQuestion(phase, maximum);
            authenticateOracleQuestion(context, record, loaded);
            loaded.match!((SlonError _) { assert(false, "bound reload failed"); },
                    (ref const OracleIntentView value) { assert(value.state == load(record).state); });
            ++checks;
        }
        Result!(Plan!OracleIntent) result;
        prepareCommittedOracleQuestion(context, prepared.wire, result);
        const retained = planned(result, prepared, oracleBoundQuestion(1, maximum), 0);
        assert(retained.state == prepared.state);
        ++checks;
        Core idle = core;
        idle.phase = Phase.idle;
        idle.activeSequence = idle.reserved = 0;
        idle.nextSequence = 7;
        assert(validateCore(idle) == StateStatus.ok);
        OracleProposal proposal;
        proposal.program = program;
        proposal.question = question;
        static foreach (field; [
            "purse", "response", "profile", "candidates", "requestHash", "storageDebit",
            "decisionFormat", "maximumDecisionDebit"
        ])
            __traits(getMember, proposal, field) = __traits(getMember, prepared.state, field);
        proposal.slot = 100;
        proposal.deadline = 450;
        proposal.maximumDebit = 200_000;
        proposal.maximumLocked = 100_000;
        proposal.wire = prepared.wire;
        ubyte[1088] compiled;
        assert(compileOracleSnapshot(idle, proposal, compiled[]) == OracleActionStatus.ok);
        assert(compiled[] == snapshot);
        SnapshotView view;
        assert(inspectSnapshot(compiled[], view) == SnapshotStatus.ok);
        assert(validateOracleProfile(view) == OracleActionStatus.ok);
        ubyte[32] digest, id;
        assert(commitSnapshot(compiled[], program, digest, id) == SnapshotStatus.ok);
        Intent intent;
        assert(admissionIntent(view, idle, digest, 100, intent) == SnapshotStatus.ok);
        Journal empty;
        empty.revision = 1;
        empty.agent = idle.agent;
        const active = AgentState(idle, empty);
        Instruction admit;
        admit.op = Op.prepare;
        admit.slot = 100;
        admit.cash = 1_000_000;
        admit.intent = intent;
        Result!(Plan!AgentState) accepted;
        agentHandler(active, admit, accepted);
        accepted.match!((SlonError _) { assert(false, "native action admission failed"); },
                (ref const Plan!AgentState value) {
            assert(value.state.core.reserved == 300_000);
            assert(value.state.journal.intentHash == prepared.state.intentHash);
        });
        checks += 3;
        // Rehashing the question cannot change an already admitted candidate set.
        auto replacement = oracleBoundQuestion(1, maximum);
        replacement[224] ^= 1;
        replacement[320 .. 352] = questionIdentity(replacement);
        ok(prepared, loaded);
        authenticateOracleQuestion(context, replacement, loaded);
        assert(loaded.match!((SlonError _) => true, (ref const OracleIntentView _) => false));
        ++checks;
        foreach (size_t at; [208, 304, 368, 432, 600, 640, 672, 744, 824, 832])
        {
            auto changed = snapshot.dup;
            changed[at] ^= 1;
            OracleActionContext altered = context;
            altered.snapshot = changed;
            prepareCommittedOracleQuestion(altered, prepared.wire, result);
            assert(result.match!((SlonError _) => true, (ref const Plan!OracleIntent _) => false));
            ++checks;
        }
        // Exact deadline fitting and fee/storage admission; no side effects on refusal.
        proposal.deadline = 400;
        assert(compileOracleSnapshot(idle, proposal, compiled[]) == OracleActionStatus.request);
        proposal.deadline = 450;
        proposal.storageDebit = 100_001;
        assert(compileOracleSnapshot(idle, proposal, compiled[]) == OracleActionStatus.budget);
        checks += 2;
    }
    return checks;
}

private size_t oracleProfileChecks()
{
    size_t checks;
    foreach (size_t offset; [16, 48, 80, 144, 536, 608, 680])
    {
        auto bytes = oracleActionFixture();
        bytes[304 .. 336] = bytes[offset .. offset + 32];
        SnapshotView snapshot;
        assert(inspectSnapshot(bytes, snapshot) == SnapshotStatus.ok);
        assert(validateOracleProfile(snapshot) == OracleActionStatus.binding);
        ++checks;
    }
    foreach (size_t offset; [208, 368, 520])
    {
        auto bytes = oracleActionFixture();
        bytes[offset] ^= 1;
        SnapshotView snapshot;
        assert(inspectSnapshot(bytes, snapshot) == SnapshotStatus.ok);
        assert(validateOracleProfile(snapshot) == OracleActionStatus.profile);
        ++checks;
    }
    return checks;
}
