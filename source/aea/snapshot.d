/// Canonical executable intent snapshots. Parsing is pure and grants no authority.
module aea.snapshot;

import aea.bytes;
import aea.state;
import aea.oracle_keys;
import aea.slonad : allOf;

@safe pure nothrow @nogc:

enum size_t snapshotBytes = 1088;
enum size_t snapshotAccounts = 4;
enum size_t snapshotArguments = 256;
enum size_t snapshotReturnLimit = 1024;

enum SnapshotStatus : ulong
{
    ok,
    shape = 660,
    identity,
    permissions,
    policy,
    temporal,
    commitment,
    phase,
    hash,
}

enum CallProfile : ubyte
{
    readOnly,
    boundedPurse,
    nativeOracle,
    workerJob,
}

// Keep raw-wire dispatch total without betterC final-switch assertion imports.
// Adding a profile requires updating both explicit permission matches below.
static assert(__traits(allMembers, CallProfile).length == 4);

void workerJobVerifier(ref ubyte[32] output)
{
    output[] = 0;
    static foreach (i, ch; "AEA-H2-WORKER1")
        output[i] = ch;
}

enum SnapshotKey : ubyte
{
    program,
    agent,
    journal,
    purse,
    target,
    targetOwner,
    executable,
    capability,
    policy,
    job,
    quote,
    verifier,
    output,
    dependencies,
}

enum SnapshotNumber : ubyte
{
    sequence,
    policyEpoch,
    preparedSlot,
    earliestSlot,
    deadlineSlot,
    maximumDebit,
    maximumLocked,
    minimumOutput,
    quoteExpiry,
}

/// Borrowed view over validated canonical bytes. Keep its backing account or
/// instruction immutable until consumption; refresh and revalidate after IO.
/// The default view is invalid. No caller can manufacture a nonempty view.
struct SnapshotView
{
private:
    const(ubyte)[] wire;

public:
@safe pure nothrow @nogc:
    bool valid() const
    {
        return wire.length == snapshotBytes;
    }

    void bytes(ref const(ubyte)[] output) const
    {
        output = wire;
    }

    CallProfile profile() const
    {
        return valid() ? cast(CallProfile) wire[10] : CallProfile.readOnly;
    }

    size_t count() const
    {
        return valid() ? wire[11] : 0;
    }

    size_t outputLength() const
    {
        return valid() ? read16(wire, 14) : 0;
    }

    void arguments(ref const(ubyte)[] output) const
    {
        output = null;
        if (!valid())
            return;
        const size_t length = read16(wire, 12);
        if (length <= snapshotArguments)
            output = wire[824 .. 824 + length];
    }

    void key(SnapshotKey field, ref const(ubyte)[] output) const
    {
        output = null;
        if (!valid() || field > SnapshotKey.dependencies)
            return;
        const size_t at = 16 + cast(size_t) field * 32;
        output = wire[at .. at + 32];
    }

    ulong number(SnapshotNumber field) const
    {
        if (!valid() || field > SnapshotNumber.quoteExpiry)
            return 0;
        return read64(wire, 464 + cast(size_t) field * 8);
    }

    private bool containsAccount(size_t index) const
    {
        if (!valid())
            return false;
        return index < snapshotAccounts && index < count();
    }

    void accountKey(size_t index, ref const(ubyte)[] output) const
    {
        output = null;
        if (!containsAccount(index))
            return;
        const size_t at = 536 + index * 72;
        output = wire[at .. at + 32];
    }

    void accountOwner(size_t index, ref const(ubyte)[] output) const
    {
        output = null;
        if (!containsAccount(index))
            return;
        const size_t at = 568 + index * 72;
        output = wire[at .. at + 32];
    }

    ubyte accountFlags(size_t index) const
    {
        if (!containsAccount(index))
            return 0;
        return wire[600 + index * 72];
    }
}

private size_t read16(const(ubyte)[] bytes, size_t at)
{
    return bytes[at] | (cast(size_t) bytes[at + 1] << 8);
}

private ulong read64(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (i * 8);
    return value;
}

private bool same(ref const SnapshotView view, SnapshotKey left, SnapshotKey right)
{
    const(ubyte)[] a, b;
    view.key(left, a);
    view.key(right, b);
    return equalBytes(a, b);
}

bool keyEquals(ref const SnapshotView view, SnapshotKey field, const(ubyte)[] other)
{
    const(ubyte)[] key;
    view.key(field, key);
    return key.length == 32 && equalBytes(key, other);
}

private bool zeroKey(ref const SnapshotView view, SnapshotKey field)
{
    const(ubyte)[] key;
    view.key(field, key);
    return allZero(key);
}

void copyKey(ref const SnapshotView view, SnapshotKey field, ref ubyte[32] output)
{
    ubyte[32] staged;
    const(ubyte)[] key;
    view.key(field, key);
    copyBytes(key, staged[]);
    output = staged;
}

private SnapshotStatus identities(ref const SnapshotView view)
{
    static foreach (field; [
        SnapshotKey.program, SnapshotKey.agent, SnapshotKey.journal,
        SnapshotKey.target, SnapshotKey.targetOwner, SnapshotKey.executable,
        SnapshotKey.capability, SnapshotKey.policy, SnapshotKey.verifier, SnapshotKey.output
    ])
        if (zeroKey(view, field) && !(field == SnapshotKey.targetOwner
                && view.profile() == CallProfile.nativeOracle))
            return SnapshotStatus.identity;
    static foreach (left; [
        SnapshotKey.program, SnapshotKey.agent, SnapshotKey.journal, SnapshotKey.target
    ])
        static foreach (right; [
            SnapshotKey.program, SnapshotKey.agent, SnapshotKey.journal, SnapshotKey.target
    ])
            static if (left < right)
                if (same(view, left, right))
                    return SnapshotStatus.identity;
    return SnapshotStatus.ok;
}

private SnapshotStatus temporal(ref const SnapshotView view)
{
    alias N = SnapshotNumber;
    if (view.number(N.sequence) == 0 || view.number(N.policyEpoch) == 0)
        return SnapshotStatus.policy;
    if (view.number(N.preparedSlot) > view.number(N.earliestSlot))
        return SnapshotStatus.temporal;
    if (view.number(N.earliestSlot) > view.number(N.deadlineSlot))
        return SnapshotStatus.temporal;
    if (view.number(N.maximumDebit) > ulong.max - view.number(N.maximumLocked))
        return SnapshotStatus.policy;
    if (zeroKey(view, SnapshotKey.quote))
        return view.number(N.quoteExpiry) == 0 ? SnapshotStatus.ok : SnapshotStatus.temporal;
    return view.number(N.quoteExpiry) >= view.number(N.deadlineSlot)
        ? SnapshotStatus.ok : SnapshotStatus.temporal;
}

private SnapshotStatus accountPermissions(ref const SnapshotView view, size_t i,
        ref size_t purseCount)
{
    const profile = view.profile();
    if (profile > CallProfile.workerJob)
        return SnapshotStatus.permissions;
    const(ubyte)[] key, owner;
    view.accountKey(i, key);
    view.accountOwner(i, owner);
    if (allZero(key))
        return SnapshotStatus.identity;
    static foreach (protectedKey; [
        SnapshotKey.program, SnapshotKey.agent,
        SnapshotKey.journal, SnapshotKey.target
    ])
        if (keyEquals(view, protectedKey, key))
            return SnapshotStatus.permissions;
    if (keyEquals(view, SnapshotKey.program, owner))
        return SnapshotStatus.permissions;
    foreach (size_t j; 0 .. i)
    {
        const(ubyte)[] other;
        view.accountKey(j, other);
        if (equalBytes(key, other))
            return SnapshotStatus.identity;
    }
    const flags = view.accountFlags(i);
    if (flags > 3)
        return SnapshotStatus.permissions;
    return accountProfile(view, i, purseCount);
}

private SnapshotStatus accountProfile(ref const SnapshotView view, size_t i, ref size_t purseCount)
{
    const(ubyte)[] key, owner;
    view.accountKey(i, key);
    view.accountOwner(i, owner);
    const flags = view.accountFlags(i);
    switch (view.profile())
    {
    case CallProfile.readOnly:
        if (flags != 0)
            return SnapshotStatus.permissions;
        break;
    case CallProfile.boundedPurse:
        if (keyEquals(view, SnapshotKey.purse, key))
        {
            if (flags != 3 || !allZero(owner))
                return SnapshotStatus.permissions;
            ++purseCount;
        }
        else if ((flags & 2) != 0)
            return SnapshotStatus.permissions;
        break;
    case CallProfile.nativeOracle:
        return nativeOracleAccount(view, i);
    case CallProfile.workerJob:
        return workerJobAccount(view, i);
    default:
        return SnapshotStatus.permissions;
    }
    return SnapshotStatus.ok;
}

private SnapshotStatus permissions(ref const SnapshotView view)
{
    const profile = view.profile();
    if (profile > CallProfile.workerJob)
        return SnapshotStatus.permissions;
    size_t purseCount;
    foreach (size_t i; 0 .. view.count())
    {
        const status = accountPermissions(view, i, purseCount);
        if (status != SnapshotStatus.ok)
            return status;
    }
    switch (profile)
    {
    case CallProfile.readOnly:
        if (!zeroKey(view, SnapshotKey.purse))
            return SnapshotStatus.permissions;
        if (view.number(SnapshotNumber.maximumDebit) != 0 || view.number(SnapshotNumber.maximumLocked) != 0)
            return SnapshotStatus.permissions;
        return SnapshotStatus.ok;
    case CallProfile.boundedPurse:
        return purseCount == 1 ? SnapshotStatus.ok : SnapshotStatus.permissions;
    case CallProfile.nativeOracle:
        ubyte[32] target;
        oracleProgramKey(target);
        if (view.count() != 3 || !keyEquals(view, SnapshotKey.target, target[]))
            return SnapshotStatus.permissions;
        return zeroKey(view, SnapshotKey.targetOwner) ? SnapshotStatus.ok : SnapshotStatus
            .permissions;
    case CallProfile.workerJob:
        return allOf!(workerJobShape, workerJobTerms, workerJobArguments)(view)
            ? SnapshotStatus.ok : SnapshotStatus.permissions;
    default:
        return SnapshotStatus.permissions;
    }
}

private SnapshotStatus workerJobAccount(ref const SnapshotView view, size_t index)
{
    const(ubyte)[] key, owner;
    view.accountKey(index, key);
    view.accountOwner(index, owner);
    switch (index)
    {
    case 0:
        return keyEquals(view, SnapshotKey.job, key) && keyEquals(view, SnapshotKey.target, owner)
            && view.accountFlags(index) == 1 ? SnapshotStatus.ok : SnapshotStatus.permissions;
    case 1:
        return allZero(owner) && view.accountFlags(index) == 2
            ? SnapshotStatus.ok : SnapshotStatus.permissions;
    case 2:
        return allZero(owner) && view.accountFlags(index) == 1
            ? SnapshotStatus.ok : SnapshotStatus.permissions;
    default:
        return SnapshotStatus.permissions;
    }
}

private bool workerJobShape(ref const SnapshotView view)
{
    const(ubyte)[] arguments;
    view.arguments(arguments);
    return view.count() == 3 && view.outputLength() == 0 && arguments.length == 28
        && zeroKey(view, SnapshotKey.purse)
        && view.number(SnapshotNumber.maximumDebit) == 0
        && view.number(SnapshotNumber.maximumLocked) == 0;
}

private bool workerJobTerms(ref const SnapshotView view)
{
    ubyte[32] verifier;
    workerJobVerifier(verifier);
    return keyEquals(view, SnapshotKey.verifier, verifier[])
        && !zeroKey(view, SnapshotKey.job) && !zeroKey(view, SnapshotKey.quote)
        && !zeroKey(view, SnapshotKey.dependencies)
        && view.number(SnapshotNumber.minimumOutput) != 0
        && view.number(SnapshotNumber.quoteExpiry) == view.number(SnapshotNumber.deadlineSlot);
}

private bool workerJobArguments(ref const SnapshotView view)
{
    const(ubyte)[] arguments;
    view.arguments(arguments);
    return arguments[0] == 1 && arguments[1] == 0 && read16(arguments, 2) <= 10_000
        && read64(arguments, 4) != 0 && read64(arguments, 20) != 0;
}

private SnapshotStatus nativeOracleAccount(ref const SnapshotView view, size_t index)
{
    const(ubyte)[] key, owner;
    view.accountKey(index, key);
    view.accountOwner(index, owner);
    ubyte[32] expected;
    switch (index)
    {
    case 0:
        if (!keyEquals(view, SnapshotKey.purse, key) || !allZero(owner))
            return SnapshotStatus.permissions;
        return view.accountFlags(index) == 3 ? SnapshotStatus.ok : SnapshotStatus.permissions;
    case 1:
        oracleRegistryKey(expected);
        if (!equalBytes(key, expected[]))
            return SnapshotStatus.permissions;
        oracleProgramKey(expected);
        if (!equalBytes(owner, expected[]))
            return SnapshotStatus.permissions;
        break;
    case 2:
        const(ubyte)[] arguments;
        view.arguments(arguments);
        if (arguments.length != 50 || !equalBytes(key, arguments[8 .. 40]) || !allZero(owner))
            return SnapshotStatus.permissions;
        if (arguments[40] > 1 || arguments[49] > 1)
            return SnapshotStatus.permissions;
        break;
    default:
        return SnapshotStatus.permissions;
    }
    return view.accountFlags(index) == 1 ? SnapshotStatus.ok : SnapshotStatus.permissions;
}

SnapshotStatus inspectSnapshot(const(ubyte)[] bytes, ref SnapshotView output)
{
    output = SnapshotView.init;
    if (bytes.length != snapshotBytes)
        return SnapshotStatus.shape;
    static foreach (i, ch; "AEASNAP1")
        if (bytes[i] != ch)
            return SnapshotStatus.shape;
    if (read16(bytes, 8) != 1 || bytes[11] > snapshotAccounts)
        return SnapshotStatus.shape;
    const size_t length = read16(bytes, 12);
    if (length > snapshotArguments || read16(bytes, 14) > snapshotReturnLimit)
        return SnapshotStatus.shape;
    if (!allZero(bytes[824 + length .. $]))
        return SnapshotStatus.shape;
    const size_t count = bytes[11];
    if (!allZero(bytes[536 + count * 72 .. 824]))
        return SnapshotStatus.shape;
    foreach (size_t i; 0 .. count)
        if (!allZero(bytes[601 + i * 72 .. 608 + i * 72]))
            return SnapshotStatus.shape;
    SnapshotView view;
    view.wire = bytes;
    auto status = identities(view);
    if (status != SnapshotStatus.ok)
        return status;
    status = temporal(view);
    if (status != SnapshotStatus.ok)
        return status;
    status = permissions(view);
    if (status != SnapshotStatus.ok)
        return status;
    output = view;
    return SnapshotStatus.ok;
}

/// Map a validated snapshot to the core's compact admission instruction. The
/// commitment must be computed from these exact bytes at an authenticated boundary.
SnapshotStatus snapshotIntent(ref const SnapshotView view, ref const ubyte[32] commitment,
        ref Intent output)
{
    output = Intent.init;
    SnapshotView checked;
    if (inspectSnapshot(view.wire, checked) != SnapshotStatus.ok || allZero(commitment[]))
        return SnapshotStatus.commitment;
    output.commitment = commitment;
    copyKey(view, SnapshotKey.capability, output.capability);
    output.policyEpoch = view.number(SnapshotNumber.policyEpoch);
    output.sequence = view.number(SnapshotNumber.sequence);
    output.earliestSlot = view.number(SnapshotNumber.earliestSlot);
    output.deadlineSlot = view.number(SnapshotNumber.deadlineSlot);
    output.maximumDebit = view.number(SnapshotNumber.maximumDebit);
    output.maximumLocked = view.number(SnapshotNumber.maximumLocked);
    return SnapshotStatus.ok;
}

/// Bind the canonical snapshot to its prepared or terminal metadata.
SnapshotStatus snapshotMatchesJournal(ref const SnapshotView view, ref const Journal journal,
        ref const ubyte[32] digest)
{
    SnapshotView checked;
    if (inspectSnapshot(view.wire, checked) != SnapshotStatus.ok)
        return SnapshotStatus.shape;
    if (validateJournal(journal) != StateStatus.ok)
        return SnapshotStatus.shape;
    return matchObservedSnapshot(view, journal, digest);
}

/// Internal fast path for a validated snapshot and metadata, whose backing
/// bytes have not changed since inspection. Callers may not cross external CPI.
package(aea) SnapshotStatus matchObservedSnapshot(ref const SnapshotView view,
        ref const Journal journal, ref const ubyte[32] digest)
{
    if (!view.valid())
        return SnapshotStatus.shape;
    if (journal.phase == Phase.idle)
        return SnapshotStatus.phase;
    if (!keyEquals(view, SnapshotKey.agent, journal.agent[]))
        return SnapshotStatus.identity;
    if (!keyEquals(view, SnapshotKey.policy, journal.policyHash[]))
        return SnapshotStatus.policy;
    if (!keyEquals(view, SnapshotKey.capability, journal.capabilityHash[]))
        return SnapshotStatus.policy;
    if (!equalBytes(digest[], journal.intentHash[]))
        return SnapshotStatus.commitment;
    static foreach (i, name; [
        "sequence", "policyEpoch", "preparedSlot", "earliestSlot",
        "deadlineSlot", "maximumDebit", "maximumLocked"
    ])
    {
        if (view.number(cast(SnapshotNumber) i) != __traits(getMember, journal, name))
            return SnapshotStatus.policy;
    }
    return SnapshotStatus.ok;
}

private bool permittedCoreAccount(ref const SnapshotView view, ref const Core core, size_t index)
{
    const(ubyte)[] key;
    view.accountKey(index, key);
    const isolated = !equalBytes(key, core.admin[]) && !equalBytes(key, core.receipts[]);
    const workerReceiver = view.profile() == CallProfile.workerJob && index == 2
        && view.accountFlags(index) == 1;
    return isolated && (!equalBytes(key, core.treasury[]) || workerReceiver);
}

private SnapshotStatus protectedAccounts(ref const SnapshotView view, ref const Core core)
{
    if (view.profile() == CallProfile.workerJob)
    {
        const(ubyte)[] treasury;
        view.accountKey(2, treasury);
        if (!equalBytes(treasury, core.treasury[]))
            return SnapshotStatus.permissions;
    }
    static foreach (name; ["treasury", "receipts", "admin"])
        if (keyEquals(view, SnapshotKey.target, __traits(getMember, core, name)[]))
            return SnapshotStatus.permissions;
    foreach (i; 0 .. view.count())
        if (!permittedCoreAccount(view, core, i))
            return SnapshotStatus.permissions;
    return SnapshotStatus.ok;
}

/// Necessary execution checks, not proof of registry admission, executable code,
/// PDA signing, escrow or verifier authenticity. The caller must establish those.
SnapshotStatus executionReady(ref const SnapshotView view, ref const Core core,
        ref const Journal journal, ref const ubyte[32] digest, ulong slot)
{
    const status = snapshotMatchesJournal(view, journal, digest);
    if (status != SnapshotStatus.ok)
        return status;
    if (validatePair(core, journal) != StateStatus.ok)
        return SnapshotStatus.shape;
    if (core.phase != Phase.prepared || core.mode > Mode.closed)
        return SnapshotStatus.phase;
    final switch (core.mode)
    {
    case Mode.paused:
    case Mode.closed:
        return SnapshotStatus.phase;
    case Mode.active:
    case Mode.conserve:
    case Mode.hibernate:
    case Mode.windDown:
        break;
    }
    if (!keyEquals(view, SnapshotKey.journal, core.journal[]))
        return SnapshotStatus.identity;
    const accounts = protectedAccounts(view, core);
    if (accounts != SnapshotStatus.ok)
        return accounts;
    if (slot < journal.earliestSlot || slot > journal.deadlineSlot)
        return SnapshotStatus.temporal;
    return SnapshotStatus.ok;
}

/// Snapshot-specific admission binding. The capability, executable and quote
/// still need independent authenticated admission before the core handler runs.
SnapshotStatus admissionIntent(ref const SnapshotView view, ref const Core core,
        ref const ubyte[32] digest, ulong slot, ref Intent output)
{
    output = Intent.init;
    SnapshotView checked;
    if (inspectSnapshot(view.wire, checked) != SnapshotStatus.ok || validateCore(core) != StateStatus
            .ok)
        return SnapshotStatus.shape;
    if (core.phase != Phase.idle || core.mode != Mode.active)
        return SnapshotStatus.phase;
    if (!keyEquals(view, SnapshotKey.agent, core.agent[]))
        return SnapshotStatus.identity;
    if (!keyEquals(view, SnapshotKey.journal, core.journal[]))
        return SnapshotStatus.identity;
    if (!keyEquals(view, SnapshotKey.policy, core.policyHash[]))
        return SnapshotStatus.policy;
    if (view.number(SnapshotNumber.sequence) != core.nextSequence)
        return SnapshotStatus.policy;
    if (view.number(SnapshotNumber.policyEpoch) != core.policyEpoch)
        return SnapshotStatus.policy;
    if (view.number(SnapshotNumber.preparedSlot) != slot)
        return SnapshotStatus.temporal;
    const accounts = protectedAccounts(view, core);
    if (accounts != SnapshotStatus.ok)
        return accounts;
    return snapshotIntent(view, digest, output);
}
