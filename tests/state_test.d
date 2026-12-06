module aea.state_test;
import aea.state;
import host.elf : little, writeLE;
import std.stdio : writeln;

Core initial()
{
    Core c;
    c.agent[] = 1;
    c.admin[] = 2;
    c.treasury[] = 3;
    c.journal[] = 4;
    c.receipts[] = 5;
    c.policyHash[] = 6;
    c.reserveFloor = 100;
    c.actionCap = 80;
    c.windowCap = 120;
    c.windowStart = 100;
    c.windowSlots = 20;
    c.lastAdmission = 1000;
    c.mandateEnd = 1100;
    return c;
}

Journal empty(ref const Core c)
{
    Journal j;
    j.agent = c.agent;
    return j;
}

Intent intention(ref const Core c)
{
    Intent i;
    i.commitment[] = 7;
    i.capability[] = 8;
    i.policyEpoch = c.policyEpoch;
    i.sequence = c.nextSequence;
    i.earliestSlot = 105;
    i.deadlineSlot = 110;
    i.maximumDebit = 30;
    i.maximumLocked = 20;
    return i;
}

void restart(ref Core c, ref Journal j)
{
    ubyte[coreBytes] cb;
    ubyte[journalBytes] jb;
    assert(encodeCore(c, cb[]) == 0 && encodeJournal(j, jb[]) == 0);
    Core readCore;
    Journal readJournal;
    assert(decodeCore(cb[], readCore) == 0 && decodeJournal(jb[], readJournal) == 0);
    assert(readCore == c && readJournal == j && validatePair(readCore, readJournal) == 0);
    c = readCore;
    j = readJournal;
}

void unchanged(StateStatus result, StateStatus wanted, ref const Core before, ref const Journal old,
        ref const Core after, ref const Journal current)
{
    assert(result == wanted);
    assert(before == after && old == current);
}

private size_t codecChecks()
{
    size_t cases;
    auto c = initial();
    auto j = empty(c);
    // Wire tags are arbitrary bytes. Reject unknown values before final switch;
    // never turn malformed account data into a language-level switch failure.
    foreach (tag; 0 .. 256)
    {
        auto malformed = c;
        malformed.mode = cast(Mode) tag;
        assert((validateCore(malformed) == StateStatus.ok) == (tag <= Mode.closed));
        malformed = c;
        malformed.resumeMode = cast(Mode) tag;
        assert((validateCore(malformed) == StateStatus.ok)
                == (tag > Mode.paused && tag < Mode.closed));
        malformed = c;
        malformed.phase = cast(Phase) tag;
        assert((validateCore(malformed) == StateStatus.ok) == (tag == Phase.idle));
        auto journal = j;
        journal.phase = cast(Phase) tag;
        assert((validateJournal(journal) == StateStatus.ok) == (tag == Phase.idle));
        journal = j;
        journal.outcome = cast(Outcome) tag;
        assert((validateJournal(journal) == StateStatus.ok) == (tag == Outcome.none));
        cases += 5;
    }
    // Independently assembled golden wire: field offsets follow the documented
    // layout. No production encoder is used to generate these expected bytes.
    auto golden = new ubyte[352];
    golden[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    golden[8] = 1;
    golden[10] = 1;
    golden[12] = 64;
    writeLE(golden, 16, 288, 4);
    writeLE(golden, 20, 1, 8);
    golden[28 .. 60] = 1;
    golden[64 .. 96] = 2;
    golden[96 .. 128] = 3;
    golden[128 .. 160] = 4;
    golden[160 .. 192] = 5;
    writeLE(golden, 192, 1, 8);
    writeLE(golden, 200, 1, 8);
    golden[209] = 1;
    golden[211] = 16;
    foreach (pair; [
            [216UL, 100UL], [224UL, 80UL], [232UL, 120UL], [248UL, 100UL], [256UL, 20UL],
            [264UL, 1000UL], [272UL, 1100UL]
        ])
        writeLE(golden, cast(size_t) pair[0], pair[1], 8);
    golden[304 .. 336] = 6;
    ubyte[352] encoded;
    assert(encodeCore(c, encoded[]) == 0 && encoded[] == golden);
    Core decoded;
    assert(decodeCore(golden, decoded) == 0 && decoded == c);
    cases++;
    auto jgold = new ubyte[288];
    jgold[0 .. 64] = golden[0 .. 64];
    jgold[10] = 2;
    writeLE(jgold, 16, 224, 4);
    ubyte[288] journalBytesOut;
    assert(encodeJournal(j, journalBytesOut[]) == 0 && journalBytesOut[] == jgold);
    Journal jd;
    assert(decodeJournal(jgold, jd) == 0 && jd == j);
    cases++;
    foreach (at; [0, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 60, 63, 212, 215])
    {
        auto broken = golden.dup;
        broken[at] ^= 128;
        decoded = c;
        assert(decodeCore(broken, decoded) != 0 && decoded == Core.init);
        cases++;
    }
    foreach (at; [0, 8, 10, 11, 14, 60, 65, 71, 273, 279])
    {
        auto broken = jgold.dup;
        broken[at] ^= 128;
        jd = j;
        assert(decodeJournal(broken, jd) != 0 && jd == Journal.init);
        cases++;
    }
    foreach (n; 0 .. 352)
    {
        decoded = c;
        assert(decodeCore(golden[0 .. n], decoded) == StateStatus.length && decoded == Core.init);
        auto shortBuffer = new ubyte[n];
        shortBuffer[] = 165;
        assert(encodeCore(c, shortBuffer) == StateStatus.length);
        foreach (b; shortBuffer)
            assert(b == 165);
        cases++;
    }
    foreach (n; 0 .. 288)
    {
        jd = j;
        assert(decodeJournal(jgold[0 .. n], jd) == StateStatus.length && jd == Journal.init);
        auto shortBuffer = new ubyte[n];
        shortBuffer[] = 165;
        assert(encodeJournal(j, shortBuffer) == StateStatus.length);
        foreach (b; shortBuffer)
            assert(b == 165);
        cases++;
    }
    auto extra = golden ~ cast(ubyte) 0;
    assert(decodeCore(extra, decoded) == StateStatus.length);
    cases++;
    return cases;
}

int main()
{
    size_t cases = codecChecks() + recoveryChecks() + controlTransitionChecks();
    auto c = initial();
    auto j = empty(c);
    auto intent = intention(c);
    auto oldc = c;
    auto oldj = j;
    unchanged(prepare(c, j, intent, 105, 200), StateStatus.paused, oldc, oldj, c, j);
    cases++;
    assert(setPaused(c, false) == 0);
    restart(c, j);
    cases += preparationRejections(c, j, intent);
    assert(prepare(c, j, intent, 105, 200) == 0);
    restart(c, j);
    assert(c.reserved == 50 && c.nextSequence == 2 && c.receiptSlots == 15 && freeCash(c, 200) == 50);
    oldc = c;
    oldj = j;
    unchanged(prepare(c, j, intent, 105, 200), StateStatus.phase, oldc, oldj, c, j);
    cases++;
    Settlement success;
    success.commitment[] = 9;
    success.spent = 25;
    success.received = 40;
    success.resourcesReleased = true;
    unchanged(complete(c, j, success, 104), StateStatus.deadline, oldc, oldj, c, j);
    cases++;
    unchanged(expire(c, j, 110), StateStatus.deadline, oldc, oldj, c, j);
    cases++;
    assert(complete(c, j, success, 110) == 0);
    restart(c, j);
    assert(c.reserved == 0 && c.totalSpent == 25 && c.totalEarned == 40 && c.windowSpent == 25);
    oldc = c;
    oldj = j;
    unchanged(complete(c, j, success, 110), StateStatus.phase, oldc, oldj, c, j);
    cases++;
    assert(archive(c, j) == 0);
    restart(c, j);
    assert(c.archivedSequence == 1 && c.receiptSlots == 15);
    intent = intention(c);
    intent.earliestSlot = 115;
    intent.deadlineSlot = 119;
    assert(prepare(c, j, intent, 115, 200) == 0);
    assert(setPaused(c, true) == 0);
    restart(c, j);
    oldc = c;
    oldj = j;
    unchanged(complete(c, j, success, 119), StateStatus.paused, oldc, oldj, c, j);
    cases++;
    assert(expire(c, j, 120) == 0);
    restart(c, j);
    assert(c.reserved == 50 && j.outcome == Outcome.deadlineExceeded);
    oldc = c;
    oldj = j;
    unchanged(archive(c, j), StateStatus.phase, oldc, oldj, c, j);
    cases++;
    assert(recoverExpired(c, j) == 0);
    restart(c, j);
    assert(archive(c, j) == 0);
    restart(c, j);
    assert(c.totalSpent == 25 && c.totalEarned == 40 && c.archivedSequence == 2 && c.receiptSlots == 14);
    assert(coordinate(c, 120, 90) == 0 && c.mode == Mode.paused && c.resumeMode == Mode.hibernate && c
            .windowSpent == 0);
    assert(coordinate(c, 120, 100) == 0 && c.mode == Mode.paused && c.resumeMode == Mode.conserve);
    assert(coordinate(c, 120, 200) == 0 && c.mode == Mode.paused && c.resumeMode == Mode.active);
    assert(coordinate(c, 1001, 200) == 0 && c.mode == Mode.paused && c.resumeMode == Mode.windDown);
    assert(setPaused(c, false) == 0 && c.mode == Mode.windDown);
    assert(coordinate(c, 1001, ulong.max) == 0 && c.mode == Mode.windDown);
    cases += 6;
    // Repeated prepare/complete/archive across slot windows, with durable reload
    // after every step. Receipt exhaustion is a hard bound despite ample money.
    c = initial();
    j = empty(c);
    assert(setPaused(c, false) == 0);
    foreach (n; 0 .. 16)
    {
        const ulong slot = 105 + 20 * n;
        intent = intention(c);
        intent.earliestSlot = slot;
        intent.deadlineSlot = slot + 2;
        assert(prepare(c, j, intent, slot, 1000) == 0);
        restart(c, j);
        assert(complete(c, j, success, slot + 1) == 0);
        restart(c, j);
        assert(archive(c, j) == 0);
        restart(c, j);
        assert(c.totalSpent == 25 * (n + 1) && c.totalEarned == 40 * (n + 1));
        cases++;
    }
    oldc = c;
    oldj = j;
    intent = intention(c);
    intent.earliestSlot = 500;
    intent.deadlineSlot = 501;
    unchanged(prepare(c, j, intent, 500, 1000), StateStatus.capacity, oldc, oldj, c, j);
    cases++;
    cases += configurationChecks(c);
    cases += boundaryChecks(success);
    writeln("PASS ", cases,
            " state cases; golden layouts, restart, reservations, deadlines, " ~
            "archive capacity and budget boundaries");
    return 0;
}

private size_t boundaryChecks(ref const Settlement success)
{
    size_t cases;
    // Every balance boundary, including maximum u64, uses subtraction before
    // comparison. Locked funds count toward per-action exposure as well as cash.
    foreach (ulong cash; 0 .. 251)
        foreach (ulong locked; 0 .. 101)
        {
            auto a = initial();
            a.mode = Mode.active;
            auto b = empty(a);
            auto i = intention(a);
            i.maximumLocked = locked;
            const bool allowed = locked <= 50 && cash >= 130 + locked;
            const result = prepare(a, b, i, 105, cash);
            assert((result == StateStatus.ok) == allowed);
            if (allowed)
            {
                assert(a.reserved == 30 + locked && freeCash(a, cash) == cash - 130 - locked);
                restart(a, b);
            }
            cases++;
        }
    // Economic conservation and wind-down stop new admissions, but may not
    // strand an already reserved action whose verified effect is still due.
    foreach (mode; [Mode.conserve, Mode.hibernate, Mode.windDown])
    {
        auto a = initial();
        a.mode = Mode.active;
        auto b = empty(a);
        auto i = intention(a);
        assert(prepare(a, b, i, 105, 200) == 0);
        a.mode = mode;
        assert(complete(a, b, success, 106) == 0);
        restart(a, b);
        cases++;
    }
    foreach (variant; 0 .. 4)
    {
        auto a = initial();
        a.mode = Mode.active;
        auto b = empty(a);
        auto i = intention(a);
        assert(prepare(a, b, i, 105, 200) == 0);
        if (variant == 0)
            a.totalSpent = ulong.max;
        if (variant == 1)
            a.totalEarned = ulong.max;
        if (variant == 2)
            a.revision = ulong.max;
        if (variant == 3)
            b.revision = ulong.max;
        auto before = a;
        auto previous = b;
        unchanged(complete(a, b, success, 106), StateStatus.overflow, before, previous, a, b);
        cases++;
    }
    {
        auto a = initial();
        a.mode = Mode.active;
        a.nextSequence = ulong.max;
        a.archivedSequence = ulong.max - 1;
        auto b = empty(a);
        auto i = intention(a);
        auto before = a;
        auto previous = b;
        unchanged(prepare(a, b, i, 105, 200), StateStatus.overflow, before, previous, a, b);
        cases++;
        a = initial();
        a.mode = Mode.active;
        b = empty(a);
        i = intention(a);
        i.maximumDebit = 0;
        i.maximumLocked = 0;
        before = a;
        previous = b;
        unchanged(prepare(a, b, i, 105, 99), StateStatus.budget, before, previous, a, b);
        cases++;
        assert(coordinate(a, ulong.max, ulong.max) == 0 && a.mode == Mode.windDown);
        assert(a.windowStart <= ulong.max && ulong.max - a.windowStart < 20);
        cases++;
    }
    return cases;
}

private size_t preparationRejections(ref const Core c, ref const Journal j, ref const Intent intent)
{
    size_t cases;
    // Rejections must preserve both records byte-for-byte, including counters.
    foreach (variant; 0 .. 11)
    {
        Core a = c;
        Journal b = j;
        Intent i = intent;
        ulong slot = 105, cash = 200;
        StateStatus wanted;
        switch (variant)
        {
        case 0:
            i.sequence = 2;
            wanted = StateStatus.stale;
            break;
        case 1:
            i.policyEpoch = 2;
            wanted = StateStatus.stale;
            break;
        case 2:
            i.maximumDebit = 81;
            wanted = StateStatus.budget;
            break;
        case 3:
            cash = 149;
            wanted = StateStatus.budget;
            break;
        case 4:
            i.maximumLocked = ulong.max;
            wanted = StateStatus.overflow;
            break;
        case 5:
            i.earliestSlot = 104;
            wanted = StateStatus.deadline;
            break;
        case 6:
            i.deadlineSlot = 1101;
            wanted = StateStatus.deadline;
            break;
        case 7:
            i.commitment[] = 0;
            wanted = StateStatus.invalid;
            break;
        case 8:
            a.receiptSlots = 0;
            wanted = StateStatus.capacity;
            break;
        case 9:
            a.revision = ulong.max;
            wanted = StateStatus.overflow;
            break;
        case 10:
            slot = 99;
            wanted = StateStatus.stale;
            break;
        default:
            assert(0);
        }
        auto before = a;
        auto previous = b;
        unchanged(prepare(a, b, i, slot, cash), wanted, before, previous, a, b);
        cases++;
    }
    return cases;
}

private size_t configurationChecks(ref Core c)
{
    size_t cases;
    // Configuration cannot erase cumulative spend, change window geometry,
    // extend the mandate or bypass the currently consumed window budget.
    assert(setPaused(c, true) == 0);
    Policy p;
    p.hash[] = 10;
    p.reserveFloor = 100;
    p.actionCap = 80;
    p.windowCap = 120;
    p.windowSlots = 20;
    p.lastAdmission = 900;
    p.mandateEnd = 1000;
    assert(configure(c, p, 500) == 0 && c.totalSpent == 400 && c.totalEarned == 640 && c.policyEpoch == 2);
    foreach (v; 0 .. 4)
    {
        auto bad = p;
        switch (v)
        {
        case 0:
            bad.mandateEnd = 1100;
            break;
        case 1:
            bad.lastAdmission = 950;
            break;
        case 2:
            bad.windowSlots = 1;
            break;
        case 3:
            bad.windowCap = 1;
            bad.actionCap = 1;
            break;
        default:
            assert(0);
        }
        const oldc = c;
        assert(configure(c, bad, 500) != 0 && c == oldc);
        cases++;
    }
    return cases;
}

private size_t pauseTransitionChecks()
{
    size_t cases;
    foreach (mode; 0 .. 6)
        foreach (requested; [false, true])
        {
            auto current = initial();
            current.mode = cast(Mode) mode;
            const before = current;
            Core expected = before;
            StateStatus status = StateStatus.ok;
            if (mode == Mode.closed)
                status = StateStatus.phase;
            else if (requested == (mode == Mode.paused))
                status = StateStatus.stale;
            else
            {
                expected.revision = 2;
                expected.mode = requested ? Mode.paused : before.resumeMode;
                expected.resumeMode = requested ? before.mode : before.resumeMode;
            }
            assert(setPaused(current, requested) == status && current == expected,
                    "pause/resume preserves the complete successor or the complete rejected input");
            ++cases;
        }
    return cases;
}

private Mode expectedCoordinationMode(ref const Core state, ulong slot, ulong cash)
{
    const effective = state.mode == Mode.paused ? state.resumeMode : state.mode;
    if (effective == Mode.windDown || slot > state.lastAdmission)
        return Mode.windDown;
    // Fixtures use small floor/reservation values, so this independent sum is exact.
    const required = state.reserveFloor + state.reserved;
    if (cash < required)
        return Mode.hibernate;
    return cash == required ? Mode.conserve : Mode.active;
}

private size_t coordinationMatrix(ref const Core original)
{
    size_t cases;
    foreach (slot; [99UL, 100UL, 119UL, 120UL, 139UL, 140UL, 1000UL, 1001UL, ulong.max])
        foreach (cash; [0UL, 99UL, 100UL, 149UL, 150UL, 151UL, ulong.max])
        {
            Core current = original;
            Core expected = original;
            const status = slot < original.windowStart ? StateStatus.stale : StateStatus.ok;
            if (status == StateStatus.ok)
            {
                const periods = (slot - original.windowStart) / original.windowSlots;
                expected.windowStart = original.windowStart + periods * original.windowSlots;
                expected.windowSpent = periods == 0 ? original.windowSpent : 0;
                expected.revision = original.revision + 1;
                const economic = expectedCoordinationMode(original, slot, cash);
                if (original.mode == Mode.paused)
                    expected.resumeMode = economic;
                else
                    expected.mode = economic;
            }
            assert(coordinate(current, slot, cash) == status && current == expected,
                    "coordination matches the independent mode/window ledger and preserves all other fields");
            ++cases;
        }
    return cases;
}

private size_t coordinationChecks()
{
    size_t cases;
    foreach (reserved; [false, true])
        foreach (paused; [false, true])
            foreach (mode; 1 .. 5)
            {
                auto original = initial();
                original.mode = paused ? Mode.paused : cast(Mode) mode;
                original.resumeMode = cast(Mode) mode;
                original.windowSpent = 20;
                original.totalSpent = 20;
                if (reserved)
                {
                    original.phase = Phase.prepared;
                    original.activeSequence = 1;
                    original.nextSequence = 2;
                    original.receiptSlots = 15;
                    original.reserved = 50;
                }
                assert(validateCore(original) == StateStatus.ok);
                cases += coordinationMatrix(original);
            }
    return cases;
}

private Policy controlPolicy()
{
    Policy policy;
    policy.hash[] = 12;
    policy.reserveFloor = 110;
    policy.actionCap = 60;
    policy.windowCap = 100;
    policy.windowSlots = 20;
    policy.lastAdmission = 900;
    policy.mandateEnd = 1000;
    return policy;
}

private size_t controlFailureOrderChecks()
{
    size_t cases;
    auto original = initial();
    original.revision = ulong.max;
    foreach (paused; [false, true])
    {
        auto current = original;
        const expected = paused ? StateStatus.stale : StateStatus.overflow;
        assert(setPaused(current, paused) == expected && current == original,
                "pause staleness precedes revision exhaustion");
        ++cases;
    }
    foreach (slot; [99UL, 100UL])
    {
        auto current = original;
        const expected = slot == 99 ? StateStatus.stale : StateStatus.overflow;
        assert(coordinate(current, slot, 0) == expected && current == original,
                "coordination rejects a stale slot before revision exhaustion");
        ++cases;
    }
    original.mode = Mode.closed;
    auto current = original;
    assert(setPaused(current, false) == StateStatus.phase && current == original);
    assert(coordinate(current, 99, 0) == StateStatus.phase && current == original);
    cases += 2;
    original.mode = Mode.paused;
    original.windowSlots = 0;
    current = original;
    assert(coordinate(current, 99, 0) == StateStatus.invalid && current == original,
            "invalid window geometry rejects before arithmetic or revision checks");
    ++cases;
    original = initial();
    original.policyEpoch = ulong.max;
    original.revision = ulong.max;
    auto policy = controlPolicy();
    current = original;
    assert(configure(current, policy, 500) == StateStatus.overflow && current == original);
    ++cases;
    policy.windowCap = 1;
    current = original;
    assert(configure(current, policy, 500) == StateStatus.invalid && current == original,
            "invalid policy precedes exhausted counters");
    ++cases;
    policy = controlPolicy();
    original.mode = Mode.active;
    current = original;
    assert(configure(current, policy, 500) == StateStatus.phase && current == original,
            "configuration phase precedes exhausted counters");
    ++cases;
    original = initial();
    original.totalEarned = 77;
    original.totalSpent = 20;
    original.windowSpent = 20;
    Core expected = original;
    expected.policyHash = policy.hash;
    expected.reserveFloor = 110;
    expected.actionCap = 60;
    expected.windowCap = 100;
    expected.lastAdmission = 900;
    expected.mandateEnd = 1000;
    expected.policyEpoch = 2;
    expected.revision = 2;
    current = original;
    assert(configure(current, policy, 500) == StateStatus.ok && current == expected,
            "configuration patches only original authorized policy fields and counters");
    return cases + 1;
}

private size_t controlTransitionChecks()
{
    return pauseTransitionChecks() + coordinationChecks() + controlFailureOrderChecks();
}

private void expiredPair(ref Core core, ref Journal journal)
{
    core = initial();
    core.mode = Mode.active;
    journal = empty(core);
    const intent = intention(core);
    assert(prepare(core, journal, intent, 105, 200) == StateStatus.ok);
    assert(expire(core, journal, 111) == StateStatus.ok);
    restart(core, journal);
}

private size_t recoveryChecks()
{
    size_t cases;
    Settlement settled;
    settled.commitment[] = 11;
    settled.resourcesReleased = true;
    foreach (mode; 0 .. 256)
        foreach (ulong spent; [0UL, 1UL, 30UL, 31UL])
            foreach (ulong slot; [110UL, 111UL, 119UL, 120UL, 1101UL])
            {
                Core core;
                Journal journal;
                expiredPair(core, journal);
                core.mode = cast(Mode) mode;
                settled.spent = spent;
                const before = core;
                const previous = journal;
                const allowed = mode < Mode.closed && spent <= 30 && slot >= 111;
                const result = reconcileExpired(core, journal, settled, slot);
                assert((result == StateStatus.ok) == allowed);
                if (!allowed)
                {
                    assert(core == before && journal == previous);
                    ++cases;
                    continue;
                }
                assert(core.mode == mode && core.reserved == 0);
                assert(core.totalSpent == spent && core.windowSpent == spent);
                assert(core.totalEarned == 0 && journal.received == 0);
                assert(core.windowStart == slot - (slot - 100) % 20);
                assert(journal.outcome == Outcome.deadlineReconciled);
                assert(journal.spent == spent && journal.completedSlot == slot);
                assert(journal.completionHash == settled.commitment);
                restart(core, journal);
                const reconciled = core;
                const terminal = journal;
                unchanged(reconcileExpired(core, journal, settled, slot), StateStatus.phase,
                        reconciled, terminal, core, journal);
                unchanged(recoverExpired(core, journal), StateStatus.phase,
                        reconciled, terminal, core, journal);
                assert(archive(core, journal) == StateStatus.ok);
                restart(core, journal);
                assert(core.totalSpent == spent && core.totalEarned == 0 && core.archivedSequence == 1);
                ++cases;
            }
    return cases + recoveryRejections();
}

private size_t recoveryRejections()
{
    foreach (variant; 0 .. 11)
    {
        Core core;
        Journal journal;
        expiredPair(core, journal);
        Settlement settled;
        settled.commitment[] = 11;
        settled.spent = 25;
        settled.resourcesReleased = true;
        ulong slot = 111;
        StateStatus wanted = StateStatus.invalid;
        switch (variant)
        {
        case 0:
            settled.resourcesReleased = false;
            break;
        case 1:
            settled.commitment[] = 0;
            break;
        case 2:
            settled.received = 1;
            break;
        case 3:
            core.reserved = 0;
            wanted = StateStatus.stale;
            break;
        case 4:
            core.totalSpent = ulong.max;
            wanted = StateStatus.overflow;
            break;
        case 5:
            core.revision = ulong.max;
            wanted = StateStatus.overflow;
            break;
        case 6:
            journal.revision = ulong.max;
            wanted = StateStatus.overflow;
            break;
        case 7:
            core.windowSpent = core.totalSpent = 100;
            wanted = StateStatus.budget;
            break;
        case 8:
            core.windowStart = 120;
            wanted = StateStatus.stale;
            break;
        case 9:
            journal.completedSlot = 112;
            wanted = StateStatus.deadline;
            break;
        case 10:
            core.reserved = 1;
            break;
        default:
            assert(false);
        }
        const before = core;
        const previous = journal;
        unchanged(reconcileExpired(core, journal, settled, slot), wanted, before, previous, core, journal);
    }
    Core core;
    Journal journal;
    expiredPair(core, journal);
    Settlement settled;
    settled.commitment[] = 11;
    settled.spent = 30;
    settled.resourcesReleased = true;
    core.windowSpent = core.totalSpent = 100;
    core.totalEarned = 500;
    assert(reconcileExpired(core, journal, settled, 120) == StateStatus.ok);
    assert(core.windowSpent == 30 && core.totalSpent == 130 && core.totalEarned == 500);
    restart(core, journal);
    const valid = journal;
    foreach (field; [0, 1, 2, 3])
    {
        Journal bad = valid;
        if (field == 0)
            bad.received = 1;
        if (field == 1)
            bad.completionHash[] = 0;
        if (field == 2)
            bad.completedSlot = bad.deadlineSlot;
        if (field == 3)
            bad.spent = bad.maximumDebit + 1;
        assert(validateJournal(bad) == StateStatus.invalid);
    }
    core.reserved = 50;
    assert(validatePair(core, journal) == StateStatus.invalid);
    return 17;
}
