/// Persistent core and action metadata. Authentication, custody and receipt
/// persistence belong to the enclosing program, not to these pure transitions.
module aea.state;
import aea.bytes;
import aea.slonad : allOf, Result, SlonError, ErrKind, match, ok, fail, pipeline, require, updated;

@safe pure nothrow @nogc:

enum size_t headerBytes = 64, coreBytes = 352, journalBytes = 288;
enum StateStatus : ulong
{
    ok = 0,
    length = 500,
    schema = 501,
    invalid = 502,
    overflow = 503,
    stale = 504,
    phase = 505,
    paused = 506,
    deadline = 507,
    budget = 508,
    capacity = 509,
}

enum Mode : ubyte
{
    paused,
    active,
    conserve,
    hibernate,
    windDown,
    closed
}

enum Phase : ubyte
{
    idle,
    prepared,
    terminal
}

enum Outcome : ubyte
{
    none,
    successVerified,
    deadlineExceeded,
    deadlineReconciled,
}

struct Core
{
    ulong revision = 1;
    ubyte[32] agent, admin, treasury, journal, receipts, policyHash;
    ulong policyEpoch = 1, nextSequence = 1;
    Mode mode = Mode.paused, resumeMode = Mode.active;
    Phase phase;
    ubyte receiptSlots = 16;
    ulong reserveFloor, actionCap, windowCap, windowSpent, windowStart, windowSlots;
    ulong lastAdmission, mandateEnd, reserved, activeSequence, archivedSequence;
    ulong totalSpent, totalEarned;
}

struct Journal
{
    ulong revision = 1;
    ubyte[32] agent, intentHash, policyHash, capabilityHash, completionHash;
    Phase phase;
    Outcome outcome;
    ulong sequence, policyEpoch, preparedSlot, earliestSlot, deadlineSlot;
    ulong maximumDebit, maximumLocked, spent, received, completedSlot;
}

struct Policy
{
    ubyte[32] hash;
    ulong reserveFloor, actionCap, windowCap, windowSlots, lastAdmission, mandateEnd;
}

struct Intent
{
    ubyte[32] commitment, capability;
    ulong policyEpoch, sequence, earliestSlot, deadlineSlot, maximumDebit, maximumLocked;
}
/// A caller may supply this only after checking actual settlement accounts,
/// provenance and service postconditions. Text from a provider is not evidence.
struct Settlement
{
    ubyte[32] commitment;
    ulong spent, received;
    bool resourcesReleased;
}

private ulong read64(const(ubyte)[] b, size_t at)
{
    ulong v;
    static foreach (i; 0 .. 8)
        v |= cast(ulong) b[at + i] << (8 * i);
    return v;
}

private void put64(ubyte[] b, size_t at, ulong v)
{
    static foreach (i; 0 .. 8)
        b[at + i] = cast(ubyte)(v >> (8 * i));
}

bool allZero(const(ubyte)[] b)
{
    uint v;
    size_t i;
    // Fixed-width groups amortize loop control over large account zero tails.
    // Byte loads keep this safe for unaligned slices on every target.
    while (b.length - i >= 32)
    {
        static foreach (j; 0 .. 32)
            v |= b[i + j];
        i += 32;
    }
    foreach (x; b[i .. $])
        v |= x;
    return v == 0;
}

private bool add(ulong a, ulong b, ref ulong outValue)
{
    if (b > ulong.max - a)
        return false;
    outValue = a + b;
    return true;
}

private bool policyValid(ref const Policy p)
{
    return allOf!(policyIdentified, policyWindowPresent, policyCapsOrdered, policyMandateOrdered)(p);
}

private bool policyIdentified(ref const Policy policy)
{
    return !allZero(policy.hash[]);
}

private bool policyWindowPresent(ref const Policy policy)
{
    return policy.windowSlots != 0;
}

private bool policyCapsOrdered(ref const Policy policy)
{
    return policy.actionCap <= policy.windowCap;
}

private bool policyMandateOrdered(ref const Policy policy)
{
    return policy.lastAdmission <= policy.mandateEnd && policy.mandateEnd != 0;
}

private void policyOf(ref const Core c, ref Policy p)
{
    p = Policy(c.policyHash, c.reserveFloor, c.actionCap, c.windowCap, c.windowSlots, c.lastAdmission,
            c.mandateEnd);
}

private bool coreIdentity(string name)(ref const Core core)
{
    return !allZero(__traits(getMember, core, name)[]);
}

private bool validCoreIdentities(ref const Core core)
{
    return allOf!(coreIdentity!"agent", coreIdentity!"admin", coreIdentity!"treasury",
            coreIdentity!"journal", coreIdentity!"receipts")(core);
}

private bool coreRevisionsPresent(ref const Core core)
{
    return core.revision != 0 && core.policyEpoch != 0;
}

private bool coreSequencesOrdered(ref const Core core)
{
    return core.nextSequence != 0 && core.archivedSequence < core.nextSequence;
}

private bool coreReceiptsBounded(ref const Core core)
{
    return core.receiptSlots <= 16;
}

private bool validCoreCounters(ref const Core core)
{
    return allOf!(coreRevisionsPresent, coreSequencesOrdered, coreReceiptsBounded)(core);
}

private bool corePolicyValid(ref const Core core)
{
    const policy = Policy(core.policyHash, core.reserveFloor, core.actionCap,
            core.windowCap, core.windowSlots, core.lastAdmission, core.mandateEnd);
    return policyValid(policy);
}

private bool coreWindowCovered(ref const Core core)
{
    return core.windowSpent <= core.windowCap;
}

private bool coreSpendingReconciled(ref const Core core)
{
    return core.windowSpent <= core.totalSpent;
}

private bool validCoreBudget(ref const Core core)
{
    return allOf!(corePolicyValid, coreWindowCovered, coreSpendingReconciled)(core);
}

private bool coreTagsKnown(ref const Core core)
{
    return core.mode <= Mode.closed && core.phase <= Phase.terminal;
}

private bool coreResumeAllowed(ref const Core core)
{
    return core.resumeMode > Mode.paused && core.resumeMode < Mode.closed;
}

private bool coreModeShape(ref const Core core)
{
    switch (core.mode)
    {
    case Mode.closed:
        return core.phase == Phase.idle;
    case Mode.paused:
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
    case Mode.windDown:
        return true;
    default:
        return false;
    }
}

private bool validCoreMode(ref const Core core)
{
    return allOf!(coreTagsKnown, coreResumeAllowed, coreModeShape)(core);
}

private bool coreUnreserved(ref const Core core)
{
    return core.reserved == 0 && core.activeSequence == 0;
}

private bool coreNextAfterArchive(ref const Core core)
{
    return core.nextSequence == core.archivedSequence + 1;
}

private bool coreActiveSlot(ref const Core core)
{
    return core.activeSequence != 0 && core.receiptSlots < 16;
}

private bool coreActiveIsLatest(ref const Core core)
{
    return core.activeSequence == core.nextSequence - 1;
}

private bool coreActiveAfterArchive(ref const Core core)
{
    return core.activeSequence == core.archivedSequence + 1;
}

private bool validCorePhase(ref const Core core)
{
    // Earlier counter predicates establish both arithmetic bounds.
    switch (core.phase)
    {
    case Phase.idle:
        return allOf!(coreUnreserved, coreNextAfterArchive)(core);
    case Phase.prepared:
    case Phase.terminal:
        return allOf!(coreActiveSlot, coreActiveIsLatest, coreActiveAfterArchive)(core);
    default:
        return false;
    }
}

/// Named predicates compose lazily; phase matching only sees validated counters.
StateStatus validateCore(ref const Core core)
{
    return allOf!(validCoreIdentities, validCoreCounters, validCoreBudget,
            validCoreMode, validCorePhase)(core) ? StateStatus.ok : StateStatus.invalid;
}

private bool journalNumberEmpty(string name)(ref const Journal journal)
{
    return __traits(getMember, journal, name) == 0;
}

private bool journalHashEmpty(string name)(ref const Journal journal)
{
    return allZero(__traits(getMember, journal, name)[]);
}

private bool journalHashPresent(string name)(ref const Journal journal)
{
    return !journalHashEmpty!name(journal);
}

private bool noJournalOutcome(ref const Journal journal)
{
    return journal.outcome == Outcome.none;
}

private bool emptyJournal(ref const Journal journal)
{
    return allOf!(
            journalNumberEmpty!"sequence", journalNumberEmpty!"policyEpoch",
            journalNumberEmpty!"preparedSlot", journalNumberEmpty!"earliestSlot",
            journalNumberEmpty!"deadlineSlot", journalNumberEmpty!"maximumDebit",
            journalNumberEmpty!"maximumLocked", journalNumberEmpty!"spent",
            journalNumberEmpty!"received", journalNumberEmpty!"completedSlot",
            journalHashEmpty!"intentHash", journalHashEmpty!"policyHash",
            journalHashEmpty!"capabilityHash", journalHashEmpty!"completionHash",
            noJournalOutcome
    )(journal);
}

private bool journalCountersPresent(ref const Journal journal)
{
    return journal.sequence != 0 && journal.policyEpoch != 0;
}

private bool journalWindowOrdered(ref const Journal journal)
{
    return journal.earliestSlot >= journal.preparedSlot && journal.deadlineSlot >= journal
        .earliestSlot;
}

private bool journalExposureFits(ref const Journal journal)
{
    return journal.maximumLocked <= ulong.max - journal.maximumDebit;
}

private bool journalSpendingCovered(ref const Journal journal)
{
    return journal.spent <= journal.maximumDebit;
}

private bool validActionMetadata(ref const Journal journal)
{
    return allOf!(
            journalCountersPresent, journalHashPresent!"intentHash",
            journalHashPresent!"policyHash", journalHashPresent!"capabilityHash",
            journalWindowOrdered, journalExposureFits, journalSpendingCovered
    )(journal);
}

private bool emptyResult(ref const Journal journal)
{
    return allOf!(journalNumberEmpty!"spent", journalNumberEmpty!"received",
            journalHashEmpty!"completionHash")(journal);
}

private bool completionAfterPreparation(ref const Journal journal)
{
    return journal.completedSlot >= journal.preparedSlot;
}

private bool completedWithinWindow(ref const Journal journal)
{
    return journal.completedSlot >= journal.earliestSlot && journal.completedSlot <= journal
        .deadlineSlot;
}

private bool completedAfterDeadline(ref const Journal journal)
{
    return journal.completedSlot > journal.deadlineSlot;
}

private bool validTerminalOutcome(ref const Journal journal)
{
    switch (journal.outcome)
    {
    case Outcome.successVerified:
        return allOf!(journalHashPresent!"completionHash", completedWithinWindow)(journal);
    case Outcome.deadlineExceeded:
        return allOf!(emptyResult, completedAfterDeadline)(journal);
    case Outcome.deadlineReconciled:
        return allOf!(journalHashPresent!"completionHash", journalNumberEmpty!"received",
                completedAfterDeadline)(journal);
    default:
        return false;
    }
}

private bool journalIdentityPresent(ref const Journal journal)
{
    return journal.revision != 0 && journalHashPresent!"agent"(journal);
}

private bool journalTagsKnown(ref const Journal journal)
{
    return journal.phase <= Phase.terminal && journal.outcome <= Outcome.deadlineReconciled;
}

private bool journalPhaseShape(ref const Journal journal)
{
    switch (journal.phase)
    {
    case Phase.idle:
        return emptyJournal(journal);
    case Phase.prepared:
        return allOf!(validActionMetadata, emptyResult, noJournalOutcome,
                journalNumberEmpty!"completedSlot")(journal);
    case Phase.terminal:
        return allOf!(validActionMetadata, completionAfterPreparation, validTerminalOutcome)(journal);
    default:
        return false;
    }
}

/// Identity, variants and phase predicates compose without evaluating later
/// arithmetic or outcome rules after an earlier invariant fails.
StateStatus validateJournal(ref const Journal journal)
{
    return allOf!(journalIdentityPresent, journalTagsKnown, journalPhaseShape)(journal)
        ? StateStatus.ok : StateStatus.invalid;
}

/// A two-input conjunction avoids boxing or copying the complete account pair.
private template paired(predicates...)
{
    bool paired(ref const Core core, ref const Journal journal)
    {
        static if (predicates.length == 0)
            return true;
        else
            return predicates[0](core, journal)
                && aea.state.paired!(predicates[1 .. $])(core, journal);
    }
}

private bool actionNumbersBound(ref const Core core, ref const Journal journal)
{
    return core.activeSequence == journal.sequence && core.policyEpoch == journal.policyEpoch;
}

private bool actionPolicyBound(ref const Core core, ref const Journal journal)
{
    return equalBytes(core.policyHash[], journal.policyHash[]);
}

private bool actionWithinMandate(ref const Core core, ref const Journal journal)
{
    return journal.preparedSlot <= core.lastAdmission && journal.deadlineSlot <= core.mandateEnd;
}

private bool boundAction(ref const Core core, ref const Journal journal)
{
    return paired!(actionNumbersBound, actionPolicyBound, actionWithinMandate)(core, journal);
}

private bool pairExposureFits(ref const Core _, ref const Journal journal)
{
    return journalExposureFits(journal);
}

private bool pairCapCoversExposure(ref const Core core, ref const Journal journal)
{
    return journal.maximumDebit + journal.maximumLocked <= core.actionCap;
}

private bool terminalReservation(ref const Core core, ref const Journal journal)
{
    switch (journal.outcome)
    {
    case Outcome.successVerified:
    case Outcome.deadlineReconciled:
        return core.reserved == 0;
    case Outcome.deadlineExceeded:
        return core.reserved == 0 || core.reserved == journal.maximumDebit + journal.maximumLocked;
    default:
        return false;
    }
}

private bool reservationMatches(ref const Core core, ref const Journal journal)
{
    switch (core.phase)
    {
    case Phase.idle:
        return true;
    case Phase.prepared:
        return journal.maximumDebit <= core.windowCap - core.windowSpent
            && core.reserved == journal.maximumDebit + journal.maximumLocked;
    case Phase.terminal:
        return terminalReservation(core, journal);
    default:
        return false;
    }
}

private bool pairCoreValid(ref const Core core, ref const Journal _)
{
    return validateCore(core) == StateStatus.ok;
}

private bool pairJournalValid(ref const Core _, ref const Journal journal)
{
    return validateJournal(journal) == StateStatus.ok;
}

private bool pairIdentityBound(ref const Core core, ref const Journal journal)
{
    return equalBytes(core.agent[], journal.agent[]);
}

private bool pairPhaseBound(ref const Core core, ref const Journal journal)
{
    return core.phase == journal.phase;
}

private bool pairPhaseShape(ref const Core core, ref const Journal journal)
{
    switch (core.phase)
    {
    case Phase.idle:
        return true;
    case Phase.prepared:
    case Phase.terminal:
        return paired!(boundAction, pairExposureFits, pairCapCoversExposure, reservationMatches)(core, journal);
    default:
        return false;
    }
}

/// Lazy composition establishes budget and arithmetic bounds before reservation
/// matching; an idle pair never enters action-specific checks.
StateStatus validatePair(ref const Core core, ref const Journal journal)
{
    return paired!(pairCoreValid, pairJournalValid, pairIdentityBound,
            pairPhaseBound, pairPhaseShape)(core, journal) ? StateStatus.ok : StateStatus.invalid;
}

private StateStatus readHeader(const(ubyte)[] b, ubyte kind, ref ulong revision, ref ubyte[32] agent)
{
    const size_t size = kind == 1 ? coreBytes : journalBytes;
    if (b.length != size)
        return StateStatus.length;
    enum ubyte[8] magic = [65, 69, 65, 72, 65, 82, 78, 50];
    static foreach (i; 0 .. 8)
        if (b[i] != magic[i])
            return StateStatus.schema;
    if (b[8] != 1 || b[9] != 0)
        return StateStatus.schema;
    if (b[10] != kind || b[11] != 0)
        return StateStatus.schema;
    if (b[12] != 64 || b[13] != 0)
        return StateStatus.schema;
    if (!allZero(b[14 .. 16]) || !allZero(b[60 .. 64]))
        return StateStatus.schema;
    uint payload;
    foreach (size_t i; 0 .. 4)
        payload |= cast(uint) b[16 + i] << (8 * i);
    if (payload != size - headerBytes)
        return StateStatus.length;
    revision = read64(b, 20);
    copyBytes(b[28 .. 60], agent[]);
    return StateStatus.ok;
}

private void writeHeader(ubyte[] b, ubyte kind, ulong revision, ref const ubyte[32] agent)
{
    enum ubyte[8] magic = [65, 69, 65, 72, 65, 82, 78, 50];
    static foreach (i; 0 .. 8)
        b[i] = magic[i];
    b[8] = 1;
    b[10] = kind;
    b[12] = 64;
    foreach (size_t i; 0 .. 4)
        b[16 + i] = cast(ubyte)((b.length - headerBytes) >> (8 * i));
    put64(b, 20, revision);
    copyBytes(agent[], b[28 .. 60]);
}

StateStatus decodeCore(const(ubyte)[] b, ref Core output)
{
    output = Core.init;
    Core c;
    auto status = readHeader(b, 1, c.revision, c.agent);
    if (status != StateStatus.ok)
        return status;
    if (!allZero(b[212 .. 216]))
        return StateStatus.schema;
    copyBytes(b[64 .. 96], c.admin[]);
    copyBytes(b[96 .. 128], c.treasury[]);
    copyBytes(b[128 .. 160], c.journal[]);
    copyBytes(b[160 .. 192], c.receipts[]);
    c.policyEpoch = read64(b, 192);
    c.nextSequence = read64(b, 200);
    c.mode = cast(Mode) b[208];
    c.resumeMode = cast(Mode) b[209];
    c.phase = cast(Phase) b[210];
    c.receiptSlots = b[211];
    c.reserveFloor = read64(b, 216);
    c.actionCap = read64(b, 224);
    c.windowCap = read64(b, 232);
    c.windowSpent = read64(b, 240);
    c.windowStart = read64(b, 248);
    c.windowSlots = read64(b, 256);
    c.lastAdmission = read64(b, 264);
    c.mandateEnd = read64(b, 272);
    c.reserved = read64(b, 280);
    c.activeSequence = read64(b, 288);
    c.archivedSequence = read64(b, 296);
    copyBytes(b[304 .. 336], c.policyHash[]);
    c.totalSpent = read64(b, 336);
    c.totalEarned = read64(b, 344);
    status = validateCore(c);
    if (status == StateStatus.ok)
        output = c;
    return status;
}

StateStatus encodeCore(ref const Core c, ubyte[] output)
{
    if (output.length != coreBytes)
        return StateStatus.length;
    auto status = validateCore(c);
    if (status != StateStatus.ok)
        return status;
    // Stage all bytes before writing; output can alias caller storage.
    ubyte[coreBytes] b;
    writeHeader(b[], 1, c.revision, c.agent);
    copyBytes(c.admin[], b[64 .. 96]);
    copyBytes(c.treasury[], b[96 .. 128]);
    copyBytes(c.journal[], b[128 .. 160]);
    copyBytes(c.receipts[], b[160 .. 192]);
    put64(b[], 192, c.policyEpoch);
    put64(b[], 200, c.nextSequence);
    b[208] = cast(ubyte) c.mode;
    b[209] = cast(ubyte) c.resumeMode;
    b[210] = cast(ubyte) c.phase;
    b[211] = c.receiptSlots;
    put64(b[], 216, c.reserveFloor);
    put64(b[], 224, c.actionCap);
    put64(b[], 232, c.windowCap);
    put64(b[], 240, c.windowSpent);
    put64(b[], 248, c.windowStart);
    put64(b[], 256, c.windowSlots);
    put64(b[], 264, c.lastAdmission);
    put64(b[], 272, c.mandateEnd);
    put64(b[], 280, c.reserved);
    put64(b[], 288, c.activeSequence);
    put64(b[], 296, c.archivedSequence);
    copyBytes(c.policyHash[], b[304 .. 336]);
    put64(b[], 336, c.totalSpent);
    put64(b[], 344, c.totalEarned);
    copyBytes(b[], output);
    return StateStatus.ok;
}

StateStatus decodeJournal(const(ubyte)[] b, ref Journal output)
{
    output = Journal.init;
    Journal j;
    auto status = readHeader(b, 2, j.revision, j.agent);
    if (status != StateStatus.ok)
        return status;
    if (!allZero(b[65 .. 72]) || !allZero(b[273 .. 280]))
        return StateStatus.schema;
    j.phase = cast(Phase) b[64];
    j.sequence = read64(b, 72);
    j.policyEpoch = read64(b, 80);
    j.preparedSlot = read64(b, 88);
    j.earliestSlot = read64(b, 96);
    j.deadlineSlot = read64(b, 104);
    j.maximumDebit = read64(b, 112);
    j.maximumLocked = read64(b, 120);
    j.spent = read64(b, 128);
    j.received = read64(b, 136);
    copyBytes(b[144 .. 176], j.intentHash[]);
    copyBytes(b[176 .. 208], j.policyHash[]);
    copyBytes(b[208 .. 240], j.capabilityHash[]);
    copyBytes(b[240 .. 272], j.completionHash[]);
    j.outcome = cast(Outcome) b[272];
    j.completedSlot = read64(b, 280);
    status = validateJournal(j);
    if (status == StateStatus.ok)
        output = j;
    return status;
}

StateStatus encodeJournal(ref const Journal j, ubyte[] output)
{
    if (output.length != journalBytes)
        return StateStatus.length;
    auto status = validateJournal(j);
    if (status != StateStatus.ok)
        return status;
    ubyte[journalBytes] b;
    writeHeader(b[], 2, j.revision, j.agent);
    b[64] = cast(ubyte) j.phase;
    put64(b[], 72, j.sequence);
    put64(b[], 80, j.policyEpoch);
    put64(b[], 88, j.preparedSlot);
    put64(b[], 96, j.earliestSlot);
    put64(b[], 104, j.deadlineSlot);
    put64(b[], 112, j.maximumDebit);
    put64(b[], 120, j.maximumLocked);
    put64(b[], 128, j.spent);
    put64(b[], 136, j.received);
    copyBytes(j.intentHash[], b[144 .. 176]);
    copyBytes(j.policyHash[], b[176 .. 208]);
    copyBytes(j.capabilityHash[], b[208 .. 240]);
    copyBytes(j.completionHash[], b[240 .. 272]);
    b[272] = cast(ubyte) j.outcome;
    put64(b[], 280, j.completedSlot);
    copyBytes(b[], output);
    return StateStatus.ok;
}

private bool advance(ref Core c, ref Journal j)
{
    if (c.revision == ulong.max || j.revision == ulong.max)
        return false;
    ++c.revision;
    ++j.revision;
    return true;
}

private StateStatus rollWindow(ref Core c, ulong slot)
{
    if (slot < c.windowStart)
        return StateStatus.stale;
    const ulong elapsed = slot - c.windowStart;
    if (elapsed >= c.windowSlots)
    {
        c.windowStart = slot - (elapsed % c.windowSlots);
        c.windowSpent = 0;
    }
    return StateStatus.ok;
}

ulong freeCash(ref const Core c, ulong observedCash)
{
    if (observedCash < c.reserveFloor)
        return 0;
    if (observedCash - c.reserveFloor < c.reserved)
        return 0;
    return observedCash - c.reserveFloor - c.reserved;
}

private bool withinMandate(ref const Core core, ref const Intent intent, ulong slot)
{
    if (slot > core.lastAdmission)
        return false;
    if (intent.earliestSlot < slot)
        return false;
    if (intent.deadlineSlot < intent.earliestSlot)
        return false;
    return intent.deadlineSlot <= core.mandateEnd;
}

private bool affordable(ref const Core core, ref const Intent intent, ulong exposure, ulong cash)
{
    if (cash < core.reserveFloor)
        return false;
    if (exposure > core.actionCap)
        return false;
    if (intent.maximumDebit > core.windowCap - core.windowSpent)
        return false;
    return exposure <= freeCash(core, cash);
}

/// Completion remains possible while conserving, hibernating or winding down.
/// Those modes stop new work, but must not strand already admitted resources.
private bool permitsCompletion(Mode mode)
{
    if (mode > Mode.closed)
        return false;
    final switch (mode)
    {
    case Mode.paused:
    case Mode.closed:
        return false;
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
    case Mode.windDown:
        return true;
    }
}
/// All transitions leave both inputs unchanged on error. Observations must be
/// bound to authenticated accounts/clock by the program. No transition moves funds.
package(aea) StateStatus prepare(ref Core core, ref Journal journal, ref const Intent intent,
        ulong slot, ulong observedCash)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (core.phase != Phase.idle)
        return StateStatus.phase;
    if (core.mode != Mode.active)
        return StateStatus.paused;
    if (intent.sequence != core.nextSequence || intent.policyEpoch != core.policyEpoch)
        return StateStatus.stale;
    if (!withinMandate(core, intent, slot))
        return StateStatus.deadline;
    if (allZero(intent.commitment[]) || allZero(intent.capability[]))
        return StateStatus.invalid;
    if (!core.receiptSlots)
        return StateStatus.capacity;
    if (core.nextSequence == ulong.max)
        return StateStatus.overflow;
    Core c = core;
    Journal j = journal;
    auto status = rollWindow(c, slot);
    if (status != StateStatus.ok)
        return status;
    ulong exposure;
    if (!add(intent.maximumDebit, intent.maximumLocked, exposure))
        return StateStatus.overflow;
    if (!affordable(c, intent, exposure, observedCash))
        return StateStatus.budget;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.phase = Phase.prepared;
    c.activeSequence = intent.sequence;
    ++c.nextSequence;
    --c.receiptSlots;
    c.reserved = exposure;
    j.phase = Phase.prepared;
    j.sequence = intent.sequence;
    j.policyEpoch = intent.policyEpoch;
    j.preparedSlot = slot;
    j.earliestSlot = intent.earliestSlot;
    j.deadlineSlot = intent.deadlineSlot;
    j.maximumDebit = intent.maximumDebit;
    j.maximumLocked = intent.maximumLocked;
    j.intentHash = intent.commitment;
    j.capabilityHash = intent.capability;
    j.policyHash = c.policyHash;
    core = c;
    journal = j;
    return StateStatus.ok;
}
/// Run inside the SAME transaction as the verified effect; never use this to
/// bless a provider's claimed success in a later unauthenticated transaction.
package(aea) StateStatus complete(ref Core core, ref Journal journal, ref const Settlement settled, ulong slot)
{
    return settleCompleted!false(core, journal, settled, slot);
}

/// Kernel-only terminal expense settlement. A paused agent may return capital
/// and release an existing obligation, but this path cannot credit any revenue.
package(aea) StateStatus settleExpense(ref Core core, ref Journal journal,
        ref const Settlement settled, ulong slot)
{
    if (settled.received != 0)
        return StateStatus.invalid;
    return settleCompleted!true(core, journal, settled, slot);
}

private StateStatus settleCompleted(bool cleanup)(ref Core core, ref Journal journal,
        ref const Settlement settled, ulong slot)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (core.phase != Phase.prepared)
        return StateStatus.phase;
    const pausedCleanup = cleanup && core.mode == Mode.paused;
    if (!pausedCleanup && !permitsCompletion(core.mode))
        return StateStatus.paused;
    if (slot < journal.earliestSlot || slot > journal.deadlineSlot)
        return StateStatus.deadline;
    if (!settled.resourcesReleased)
        return StateStatus.invalid;
    if (allZero(settled.commitment[]))
        return StateStatus.invalid;
    if (settled.spent > journal.maximumDebit)
        return StateStatus.invalid;
    Core c = core;
    Journal j = journal;
    auto status = rollWindow(c, slot);
    if (status != StateStatus.ok)
        return status;
    if (settled.spent > c.windowCap - c.windowSpent)
        return StateStatus.budget;
    if (!add(c.totalSpent, settled.spent, c.totalSpent))
        return StateStatus.overflow;
    if (!add(c.totalEarned, settled.received, c.totalEarned))
        return StateStatus.overflow;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.windowSpent += settled.spent;
    c.reserved = 0;
    c.phase = Phase.terminal;
    j.phase = Phase.terminal;
    j.outcome = Outcome.successVerified;
    j.completedSlot = slot;
    j.spent = settled.spent;
    j.received = settled.received;
    j.completionHash = settled.commitment;
    core = c;
    journal = j;
    return StateStatus.ok;
}
/// Absence of completion proves a missed deadline, never fraud or a callee error.
/// Keep the whole reservation until the caller verifies actual resource recovery.
package(aea) StateStatus expire(ref Core core, ref Journal journal, ulong slot)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (core.phase != Phase.prepared)
        return StateStatus.phase;
    if (slot <= journal.deadlineSlot)
        return StateStatus.deadline;
    Core c = core;
    Journal j = journal;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.phase = Phase.terminal;
    j.phase = Phase.terminal;
    j.outcome = Outcome.deadlineExceeded;
    j.completedSlot = slot;
    core = c;
    journal = j;
    return StateStatus.ok;
}
/// Called only after account-bound cleanup proves all reserved resources free.
/// A failed synchronous CPI cannot supply a fabricated paid-expense receipt.
package(aea) StateStatus recoverExpired(ref Core core, ref Journal journal)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (journal.outcome != Outcome.deadlineExceeded || core.phase != Phase.terminal)
        return StateStatus.phase;
    if (core.reserved == 0)
        return StateStatus.stale;
    Core c = core;
    Journal j = journal;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.reserved = 0;
    core = c;
    journal = j;
    return StateStatus.ok;
}

/// Reconcile authenticated irreversible expenses after deadline cleanup. The
/// caller must prove closed resources and net costs in the SAME transaction.
/// Returned principal, escrow refunds and donations are never earned revenue.
/// This is separate from the existing zero-expense maintenance recovery.
package(aea) StateStatus reconcileExpired(ref Core core, ref Journal journal,
        ref const Settlement settled, ulong slot)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (core.phase != Phase.terminal || journal.outcome != Outcome.deadlineExceeded)
        return StateStatus.phase;
    if (core.reserved == 0)
        return StateStatus.stale;
    if (slot < journal.completedSlot)
        return StateStatus.deadline;
    if (!settled.resourcesReleased || allZero(settled.commitment[]))
        return StateStatus.invalid;
    if (settled.received != 0 || settled.spent > journal.maximumDebit)
        return StateStatus.invalid;
    Core c = core;
    Journal j = journal;
    const status = rollWindow(c, slot);
    if (status != StateStatus.ok)
        return status;
    if (settled.spent > c.windowCap - c.windowSpent)
        return StateStatus.budget;
    if (!add(c.totalSpent, settled.spent, c.totalSpent))
        return StateStatus.overflow;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.windowSpent += settled.spent;
    c.reserved = 0;
    j.outcome = Outcome.deadlineReconciled;
    j.spent = settled.spent;
    j.completionHash = settled.commitment;
    j.completedSlot = slot;
    core = c;
    journal = j;
    return StateStatus.ok;
}
/// The enclosing transaction MUST append the exact terminal journal to durable
/// receipt storage before committing this result. Slots are not reclaimed here.
package(aea) StateStatus archive(ref Core core, ref Journal journal)
{
    if (validatePair(core, journal) != StateStatus.ok)
        return StateStatus.invalid;
    if (core.phase != Phase.terminal || core.reserved)
        return StateStatus.phase;
    Core c = core;
    Journal j = journal;
    if (!advance(c, j))
        return StateStatus.overflow;
    c.archivedSequence = j.sequence;
    c.activeSequence = 0;
    c.phase = Phase.idle;
    const ulong revision = j.revision;
    j = Journal.init;
    j.revision = revision;
    j.agent = c.agent;
    core = c;
    journal = j;
    return StateStatus.ok;
}

private struct PauseInput
{
    Core state;
    bool requested;
}

private struct ConfigurationInput
{
    Core state;
    Policy policy;
    ulong slot;
}

private struct CoordinationInput
{
    Core state;
    ulong slot, cash;
}

private struct ModePatch
{
    ulong revision;
    Mode mode, resumeMode;
}

private struct ConfigurationPatch
{
    ubyte[32] policyHash;
    ulong reserveFloor, actionCap, windowCap, lastAdmission, mandateEnd, policyEpoch, revision;
}

private struct WindowValue
{
    ulong start, spent;
}

private struct CoordinationPatch
{
    ulong revision, windowStart, windowSpent;
    Mode mode, resumeMode;
}

private enum WindowPosition : ubyte
{
    current,
    elapsed,
}

private enum CashCoverage : ubyte
{
    deficient,
    covered,
}

private struct CashObservation
{
    ulong cash, floor, reserved;
}

private bool controlStateValid(T)(ref const T input)
{
    return validateCore(input.state) == StateStatus.ok;
}

private bool controlOpen(T)(ref const T input)
{
    return input.state.mode != Mode.closed;
}

private bool controlRevisionAvailable(T)(ref const T input)
{
    return input.state.revision != ulong.max;
}

private void patchedCore(Patch)(ref const Core state, ref const Patch change, ref Result!Core output)
{
    Core next;
    updated(state, change, next);
    ok(next, output);
}

/// Compatibility publication is the only write to the caller's Core. All
/// admission and successor construction happen first over const owned inputs.
private StateStatus publishCore(ref const Result!Core result, ref Core output)
{
    return result.match!((ref const SlonError error) => cast(StateStatus) error.detail,
            (ref const Core next) { output = next; return StateStatus.ok; });
}

private bool pauseChangesMode(ref const PauseInput input)
{
    return input.requested != (input.state.mode == Mode.paused);
}

private void modeValue(ref const Core state, Mode mode, Mode resume, ref Result!Core output)
{
    const change = ModePatch(state.revision + 1, mode, resume);
    patchedCore(state, change, output);
}

private void pauseValue(ref const PauseInput input, ref Result!Core output)
{
    switch (input.state.mode)
    {
    case Mode.paused:
        return modeValue(input.state, input.state.resumeMode, input.state.resumeMode, output);
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
    case Mode.windDown:
        return modeValue(input.state, Mode.paused, input.state.mode, output);
    default:
        return fail(ErrKind.badState, StateStatus.invalid, output);
    }
}

/// Administrative authentication is deliberately outside this pure API.
package(aea) StateStatus setPaused(ref Core core, bool paused)
{
    const input = PauseInput(core, paused);
    Result!Core result;
    pipeline!(
            require!(controlStateValid, StateStatus.invalid),
            require!(controlOpen, StateStatus.phase),
            require!(pauseChangesMode, StateStatus.stale),
            require!(controlRevisionAvailable, StateStatus.overflow),
            pauseValue
    )(input, result);
    return publishCore(result, core);
}

private bool configurationPolicyValid(ref const ConfigurationInput input)
{
    return policyValid(input.policy);
}

private bool configurationPhase(ref const ConfigurationInput input)
{
    return input.state.mode == Mode.paused && input.state.phase == Phase.idle;
}

private bool configurationMandate(ref const ConfigurationInput input)
{
    return input.policy.mandateEnd <= input.state.mandateEnd
        && input.policy.lastAdmission <= input.state.lastAdmission;
}

private bool configurationWindow(ref const ConfigurationInput input)
{
    return input.policy.windowSlots == input.state.windowSlots
        && input.policy.windowCap >= input.state.windowSpent;
}

private bool configurationSlot(ref const ConfigurationInput input)
{
    return input.slot <= input.policy.lastAdmission && input.slot >= input.state.windowStart;
}

private bool configurationEpochAvailable(ref const ConfigurationInput input)
{
    return input.state.policyEpoch != ulong.max;
}

private void configurationValue(ref const ConfigurationInput input, ref Result!Core output)
{
    const change = ConfigurationPatch(input.policy.hash, input.policy.reserveFloor,
            input.policy.actionCap, input.policy.windowCap, input.policy.lastAdmission,
            input.policy.mandateEnd, input.state.policyEpoch + 1, input.state.revision + 1);
    patchedCore(input.state, change, output);
}

/// Configuring a fresh goal cannot extend the mandate or erase spend history.
/// Active/terminal journal records must be resolved and archived first.
package(aea) StateStatus configure(ref Core core, ref const Policy policy, ulong slot)
{
    const input = ConfigurationInput(core, policy, slot);
    Result!Core result;
    pipeline!(
            require!(controlStateValid, StateStatus.invalid),
            require!(configurationPolicyValid, StateStatus.invalid),
            require!(configurationPhase, StateStatus.phase),
            require!(configurationMandate, StateStatus.invalid),
            require!(configurationWindow, StateStatus.invalid),
            require!(configurationSlot, StateStatus.invalid),
            require!(configurationEpochAvailable, StateStatus.overflow),
            require!(controlRevisionAvailable, StateStatus.overflow),
            configurationValue
    )(input, result);
    return publishCore(result, core);
}

private bool cashCoversFloor(ref const CashObservation observation)
{
    return observation.cash >= observation.floor;
}

private bool cashCoversReservation(ref const CashObservation observation)
{
    return observation.cash - observation.floor >= observation.reserved;
}

private CashCoverage cashCoverage(ref const CashObservation observation)
{
    return allOf!(cashCoversFloor, cashCoversReservation)(observation)
        ? CashCoverage.covered : CashCoverage.deficient;
}

private Mode fundedMode(ref const Core core, ulong cash)
{
    const observation = CashObservation(cash, core.reserveFloor, core.reserved);
    final switch (cashCoverage(observation))
    {
    case CashCoverage.deficient:
        return Mode.hibernate;
    case CashCoverage.covered:
        return freeCash(core, cash) == 0 ? Mode.conserve : Mode.active;
    }
}

private Mode economicMode(ref const Core core, ulong slot, ulong cash)
{
    const mode = core.mode == Mode.paused ? core.resumeMode : core.mode;
    switch (mode)
    {
    case Mode.windDown:
        return Mode.windDown;
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
        return slot > core.lastAdmission ? Mode.windDown : fundedMode(core, cash);
    default:
        return Mode.closed;
    }
}

private bool coordinationSlot(ref const CoordinationInput input)
{
    return input.slot >= input.state.windowStart;
}

private WindowPosition windowPosition(ref const CoordinationInput input)
{
    const elapsed = input.slot - input.state.windowStart;
    return elapsed >= input.state.windowSlots ? WindowPosition.elapsed : WindowPosition.current;
}

private void windowValue(ref const CoordinationInput input, ref WindowValue output)
{
    final switch (windowPosition(input))
    {
    case WindowPosition.current:
        output = WindowValue(input.state.windowStart, input.state.windowSpent);
        return;
    case WindowPosition.elapsed:
        const elapsed = input.slot - input.state.windowStart;
        output = WindowValue(input.slot - elapsed % input.state.windowSlots, 0);
        return;
    }
}

private void coordinatedModes(ref const CoordinationInput input, ref const WindowValue window,
        Mode mode, Mode resume, ref Result!Core output)
{
    const change = CoordinationPatch(input.state.revision + 1, window.start, window.spent, mode, resume);
    patchedCore(input.state, change, output);
}

private void coordinationValue(ref const CoordinationInput input, ref Result!Core output)
{
    WindowValue window;
    windowValue(input, window);
    const economic = economicMode(input.state, input.slot, input.cash);
    switch (input.state.mode)
    {
    case Mode.paused:
        return coordinatedModes(input, window, Mode.paused, economic, output);
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
    case Mode.windDown:
        return coordinatedModes(input, window, economic, input.state.resumeMode, output);
    default:
        return fail(ErrKind.badState, StateStatus.invalid, output);
    }
}

/// Public maintenance may update economic mode, but cannot lift an owner pause.
/// Crossing last admission is irreversible wind-down; deposits cannot extend it.
package(aea) StateStatus coordinate(ref Core core, ulong slot, ulong observedCash)
{
    const input = CoordinationInput(core, slot, observedCash);
    Result!Core result;
    pipeline!(
            require!(controlStateValid, StateStatus.invalid),
            require!(controlOpen, StateStatus.phase),
            require!(coordinationSlot, StateStatus.stale),
            require!(controlRevisionAvailable, StateStatus.overflow),
            coordinationValue
    )(input, result);
    return publishCore(result, core);
}
