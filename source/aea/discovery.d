/// Durable, bounded discovery decisions. Listings never confer call authority.
module aea.discovery;

import aea.bytes;
import aea.registry;
import aea.slonad;
import aea.state;

@safe pure nothrow @nogc:

enum size_t discoveryBytes = 512;

enum DiscoveryStatus : ulong
{
    ok,
    shape = 700,
    binding,
    stale,
    paused,
    busy,
    due,
    deadline,
    overflow,
    authority,
    observation,
}

enum DiscoveryOp : ubyte
{
    scan,
    configure,
}

struct Candidate
{
    ubyte[32] program;
    uint position;
}

struct DiscoveryState
{
    ulong revision = 1;
    ubyte[32] agent, page;
    ulong interval, nextScanSlot, generation = 1;
    ulong examined, skipped;
    uint offset, observedCount;
    ubyte queued;
    bool passComplete;
    ulong lastScanSlot, configuredAt;
    Candidate[registryScanWidth] candidates;
    ulong probeSequence, activeProbe;
}

struct DiscoveryObservation
{
    RegistryAccount page;
    DiscoveryOp op;
    ulong slot, interval;
    bool adminAuthorized;
}

private ulong readNumber(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void putNumber(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private bool validQueue(ref const DiscoveryState state)
{
    if (state.queued > registryScanWidth || state.queued > state.offset)
        return false;
    if (state.queued > state.examined - state.skipped)
        return false;
    const first = state.offset > registryScanWidth ? state.offset - registryScanWidth : 0;
    foreach (size_t i; 0 .. registryScanWidth)
    {
        ref const Candidate candidate = state.candidates[i];
        if (i >= state.queued)
        {
            if (!allZero(candidate.program[]) || candidate.position != 0)
                return false;
            continue;
        }
        if (allZero(candidate.program[]))
            return false;
        if (candidate.position < first || candidate.position >= state.offset)
            return false;
        if (i != 0 && candidate.position <= state.candidates[i - 1].position)
            return false;
        foreach (size_t j; 0 .. i)
            if (equalBytes(candidate.program[], state.candidates[j].program[]))
                return false;
    }
    return true;
}

DiscoveryStatus validateDiscovery(ref const DiscoveryState state)
{
    if (state.revision == 0 || state.generation == 0)
        return DiscoveryStatus.shape;
    if (allZero(state.agent[]) || allZero(state.page[]))
        return DiscoveryStatus.shape;
    if (state.interval == 0)
        return DiscoveryStatus.shape;
    if (state.interval > ulong.max - state.configuredAt)
        return DiscoveryStatus.shape;
    if (state.configuredAt > state.nextScanSlot || state.lastScanSlot > state.nextScanSlot)
        return DiscoveryStatus.shape;
    if (state.lastScanSlot != 0 && state.lastScanSlot < state.configuredAt)
        return DiscoveryStatus.shape;
    if (state.offset > state.observedCount || state.observedCount > 32_767)
        return DiscoveryStatus.shape;
    if (state.passComplete && state.offset != state.observedCount)
        return DiscoveryStatus.shape;
    if (state.examined < state.offset || state.skipped > state.examined)
        return DiscoveryStatus.shape;
    if (!validProbeCounters(state))
        return DiscoveryStatus.shape;
    return validQueue(state) ? DiscoveryStatus.ok : DiscoveryStatus.shape;
}

private bool validProbeCounters(ref const DiscoveryState state)
{
    if (state.probeSequence >= state.revision)
        return false;
    return state.activeProbe == 0 || (state.activeProbe == state.probeSequence && state.queued != 0);
}

DiscoveryStatus encodeDiscovery(ref const DiscoveryState state, ubyte[] output)
{
    if (output.length != discoveryBytes)
        return DiscoveryStatus.shape;
    const status = validateDiscovery(state);
    if (status != DiscoveryStatus.ok)
        return status;
    ubyte[discoveryBytes] bytes;
    static foreach (i, ch; "AEAHARN2")
        bytes[i] = ch;
    bytes[8] = 1;
    bytes[10] = 6;
    bytes[12] = 64;
    putNumber!4(bytes[], 16, discoveryBytes - headerBytes);
    putNumber!8(bytes[], 20, state.revision);
    copyBytes(state.agent[], bytes[28 .. 60]);
    copyBytes(state.page[], bytes[64 .. 96]);
    static foreach (i, name; ["interval", "nextScanSlot", "generation", "examined", "skipped"])
        putNumber!8(bytes[], 96 + i * 8, __traits(getMember, state, name));
    putNumber!4(bytes[], 136, state.offset);
    putNumber!4(bytes[], 140, state.observedCount);
    bytes[144] = state.queued;
    bytes[145] = state.passComplete;
    putNumber!8(bytes[], 152, state.lastScanSlot);
    putNumber!8(bytes[], 160, state.configuredAt);
    foreach (size_t i; 0 .. registryScanWidth)
    {
        const at = 176 + i * 40;
        copyBytes(state.candidates[i].program[], bytes[at .. at + 32]);
        putNumber!4(bytes[], at + 32, state.candidates[i].position);
    }
    putNumber!8(bytes[], 496, state.probeSequence);
    putNumber!8(bytes[], 504, state.activeProbe);
    copyBytes(bytes[], output);
    return DiscoveryStatus.ok;
}

/// Re-encoding verifies all reserved/header bytes; no partial state escapes.
DiscoveryStatus decodeDiscovery(const(ubyte)[] bytes, ref DiscoveryState output)
{
    output = DiscoveryState.init;
    if (bytes.length != discoveryBytes || bytes[145] > 1)
        return DiscoveryStatus.shape;
    DiscoveryState state;
    state.revision = readNumber!8(bytes, 20);
    copyBytes(bytes[28 .. 60], state.agent[]);
    copyBytes(bytes[64 .. 96], state.page[]);
    static foreach (i, name; ["interval", "nextScanSlot", "generation", "examined", "skipped"])
        __traits(getMember, state, name) = readNumber!8(bytes, 96 + i * 8);
    state.offset = cast(uint) readNumber!4(bytes, 136);
    state.observedCount = cast(uint) readNumber!4(bytes, 140);
    state.queued = bytes[144];
    state.passComplete = bytes[145] != 0;
    state.lastScanSlot = readNumber!8(bytes, 152);
    state.configuredAt = readNumber!8(bytes, 160);
    foreach (size_t i; 0 .. registryScanWidth)
    {
        const at = 176 + i * 40;
        copyBytes(bytes[at .. at + 32], state.candidates[i].program[]);
        state.candidates[i].position = cast(uint) readNumber!4(bytes, at + 32);
    }
    state.probeSequence = readNumber!8(bytes, 496);
    state.activeProbe = readNumber!8(bytes, 504);
    ubyte[discoveryBytes] canonical;
    const status = encodeDiscovery(state, canonical[]);
    if (status != DiscoveryStatus.ok)
        return status;
    if (!equalBytes(bytes, canonical[]))
        return DiscoveryStatus.shape;
    output = state;
    return DiscoveryStatus.ok;
}

private DiscoveryStatus scanPermission(ref const Core core, ref const DiscoveryState state, ulong slot)
{
    if (core.mode > Mode.closed)
        return DiscoveryStatus.shape;
    final switch (core.mode)
    {
    case Mode.active:
    case Mode.conserve:
        break;
    case Mode.paused:
    case Mode.hibernate:
    case Mode.windDown:
    case Mode.closed:
        return DiscoveryStatus.paused;
    }
    if (core.phase != Phase.idle || state.queued != 0)
        return DiscoveryStatus.busy;
    if (slot > core.lastAdmission)
        return DiscoveryStatus.deadline;
    if (slot < state.nextScanSlot || slot < core.windowStart)
        return DiscoveryStatus.due;
    return DiscoveryStatus.ok;
}

private void reject(ulong status, ref Result!(Plan!DiscoveryState) output)
{
    fail(ErrKind.badState, status, output);
}

private void persist(ref const DiscoveryState before, ref const DiscoveryState next,
        ref Result!(Plan!DiscoveryState) output)
{
    const status = validateDiscovery(next);
    if (status != DiscoveryStatus.ok)
    {
        reject(status, output);
        return;
    }
    Plan!DiscoveryState plan;
    pure_(next, plan);
    const effect = Fx(FxTag.persistDiscovery, next.revision, before.revision);
    emit(plan, effect, output);
}

private void configureDiscovery(ref const Core core, ref const DiscoveryState state,
        ref const DiscoveryObservation observed, ref Result!(Plan!DiscoveryState) output)
{
    if (!observed.adminAuthorized)
    {
        reject(DiscoveryStatus.authority, output);
        return;
    }
    if (core.mode != Mode.paused || core.phase != Phase.idle)
    {
        reject(DiscoveryStatus.paused, output);
        return;
    }
    if (state.queued != 0)
    {
        reject(DiscoveryStatus.busy, output);
        return;
    }
    if (observed.interval == 0 || observed.slot > core.lastAdmission)
    {
        reject(DiscoveryStatus.deadline, output);
        return;
    }
    if (observed.slot < state.configuredAt || observed.slot < state.lastScanSlot)
    {
        reject(DiscoveryStatus.stale, output);
        return;
    }
    if (observed.slot < core.windowStart)
    {
        reject(DiscoveryStatus.stale, output);
        return;
    }
    if (state.generation == ulong.max)
    {
        reject(DiscoveryStatus.overflow, output);
        return;
    }
    uint count;
    const status = registryCount(observed.page, count);
    if (status != RegistryStatus.ok)
    {
        reject(status, output);
        return;
    }
    DiscoveryState next = state;
    ++next.revision;
    ++next.generation;
    next.page = observed.page.key;
    next.interval = observed.interval;
    next.configuredAt = observed.slot;
    next.nextScanSlot = observed.slot;
    next.lastScanSlot = 0;
    next.offset = 0;
    next.observedCount = 0;
    next.passComplete = false;
    persist(state, next, output);
}

private bool acceptBatch(ref const RegistryBatch batch, ulong slot, ref DiscoveryState next)
{
    next.offset = batch.next.offset;
    next.observedCount = batch.next.observedCount;
    next.passComplete = batch.atObservedEnd;
    next.examined += batch.examined;
    next.lastScanSlot = slot;
    next.nextScanSlot = slot + next.interval;
    ++next.revision;
    foreach (size_t i; 0 .. batch.examined)
    {
        ref const DiscoveredProgram entry = batch.programs[i];
        if (entry.kind > DiscoveryKind.zeroKey)
            return false;
        final switch (entry.kind)
        {
        case DiscoveryKind.candidate:
            next.candidates[next.queued++] = Candidate(entry.program, entry.position);
            break;
        case DiscoveryKind.duplicateInBatch:
        case DiscoveryKind.zeroKey:
            ++next.skipped;
            break;
        }
    }
    return true;
}

private void discover(ref const Core core, ref const DiscoveryState state,
        ref const DiscoveryObservation observed, ref Result!(Plan!DiscoveryState) output)
{
    const permission = scanPermission(core, state, observed.slot);
    if (permission != DiscoveryStatus.ok)
    {
        reject(permission, output);
        return;
    }
    if (!equalBytes(state.page[], observed.page.key[]))
    {
        reject(DiscoveryStatus.binding, output);
        return;
    }
    if (observed.slot > ulong.max - state.interval || state.examined > ulong.max - registryScanWidth)
    {
        reject(DiscoveryStatus.overflow, output);
        return;
    }
    DiscoveryState next = state;
    if (state.passComplete)
    {
        if (state.generation == ulong.max)
        {
            reject(DiscoveryStatus.overflow, output);
            return;
        }
        ++next.generation;
        next.offset = 0;
        next.observedCount = 0;
    }
    const cursor = RegistryCursor(next.page, next.offset, next.observedCount);
    Result!RegistryBatch scanned;
    scanRegistry(cursor, observed.page, scanned);
    scanned.match!((SlonError error) { fail(error, output); }, (ref const RegistryBatch batch) {
        if (!acceptBatch(batch, observed.slot, next))
        {
            reject(DiscoveryStatus.shape, output);
            return;
        }
        persist(state, next, output);
    });
}

void discoveryHandler(scope ref const Core core, scope ref const DiscoveryState state,
        scope ref const DiscoveryObservation observed, ref Result!(Plan!DiscoveryState) output)
{
    if (validateCore(core) != StateStatus.ok || validateDiscovery(state) != DiscoveryStatus.ok)
    {
        reject(DiscoveryStatus.shape, output);
        return;
    }
    if (!equalBytes(core.agent[], state.agent[]))
    {
        reject(DiscoveryStatus.binding, output);
        return;
    }
    if (state.revision == ulong.max)
    {
        reject(DiscoveryStatus.overflow, output);
        return;
    }
    if (observed.op > DiscoveryOp.configure)
    {
        reject(DiscoveryStatus.shape, output);
        return;
    }
    final switch (observed.op)
    {
    case DiscoveryOp.scan:
        discover(core, state, observed, output);
        return;
    case DiscoveryOp.configure:
        configureDiscovery(core, state, observed, output);
        return;
    }
}
