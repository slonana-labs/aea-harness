/// Bounded AEA discovery. Listings are provenance, never execution authority.
module aea.registry;

import aea.bytes;
import aea.loader : maxAccountData;
import aea.slonad;
import aea.state : allZero;

@safe pure nothrow @nogc:

enum size_t registryEntryBytes = 256;
enum size_t registryScanWidth = 8;

enum RegistryStatus : ulong
{
    ok,
    shape = 680,
    owner,
    binding,
    inactive,
    stale,
}

enum ListingControl : ubyte
{
    unclaimed,
    registrant,
}

enum DiscoveryKind : ubyte
{
    candidate,
    duplicateInBatch,
    zeroKey,
}

/// Runtime account observations; a caller must authenticate their provenance.
struct RegistryAccount
{
    ubyte[32] key;
    ubyte[32] owner;
    const(ubyte)[] data;
    bool executable;
}

bool registryOwner(const(ubyte)[] owner)
{
    if (owner.length != 32)
        return false;
    // AEAiB9bRrKYU5PtqEHbMHHVNC21tmbVJ5DfoS2pu8jZX. Literal comparisons
    // avoid immutable-array relocations in the SBF backend.
    static foreach (i, value; [
        137, 24, 182, 62, 92, 125, 243, 61, 115, 3, 80, 61, 133, 237, 129, 197,
        204, 216, 91, 35, 98, 59, 71, 118, 208, 225, 150, 166, 42, 150, 60, 190
    ])
        if (owner[i] != value)
            return false;
    return true;
}

private RegistryStatus accountShape(ref const RegistryAccount account)
{
    if (!registryOwner(account.owner[]) || account.executable)
        return RegistryStatus.owner;
    return allZero(account.key[]) ? RegistryStatus.binding : RegistryStatus.ok;
}

private uint read16(const(ubyte)[] data, size_t at)
{
    return data[at] | (cast(uint) data[at + 1] << 8);
}

private long readTimestamp(const(ubyte)[] data, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) data[at + i] << (i * 8);
    return cast(long) value;
}

/// Owned listing bytes. Name/URI are untrusted opaque bytes, not a privileged
/// endpoint or instruction. Timestamps are registrant claims, not runtime time.
struct RegistryEntry
{
    ubyte[32] key, program, authority, name;
    ubyte[128] uri;
    uint uriLength;
    long registeredAt, updatedAt;
    ubyte kind;
    bool active;
    ListingControl control;
}

RegistryStatus decodeRegistryEntry(ref const RegistryAccount account, ref RegistryEntry output)
{
    output = RegistryEntry.init;
    const status = accountShape(account);
    if (status != RegistryStatus.ok)
        return status;
    auto data = account.data;
    if (data.length != registryEntryBytes)
        return RegistryStatus.shape;
    if (data[0] > 1 || data[2] > 23)
        return RegistryStatus.shape;
    const length = read16(data, 88);
    if (length > 128 || allZero(data[3 .. 35]))
        return RegistryStatus.shape;
    RegistryEntry entry;
    entry.key = account.key;
    copyBytes(data[3 .. 35], entry.program[]);
    copyBytes(data[35 .. 67], entry.name[]);
    copyBytes(data[90 .. 90 + length], entry.uri[]);
    copyBytes(data[218 .. 250], entry.authority[]);
    entry.uriLength = length;
    entry.registeredAt = readTimestamp(data, 72);
    entry.updatedAt = readTimestamp(data, 80);
    entry.kind = data[2];
    entry.active = data[0] == 1;
    entry.control = allZero(entry.authority[]) ? ListingControl.unclaimed : ListingControl.registrant;
    // Registry updates do not clear URI tails or native-struct padding. Those
    // bytes, including the historical bump field, are not evidence of a PDA.
    output = entry;
    return RegistryStatus.ok;
}

struct RegistryCursor
{
    ubyte[32] page;
    uint offset;
    uint observedCount;
}

struct DiscoveredProgram
{
    ubyte[32] program;
    uint position;
    DiscoveryKind kind;
}

struct RegistryBatch
{
    RegistryCursor next;
    DiscoveredProgram[registryScanWidth] programs;
    ubyte examined;
    bool atObservedEnd;
}

/// Authenticate index layout/owner; the enclosing policy admits its exact key.
RegistryStatus registryCount(ref const RegistryAccount account, ref uint output)
{
    output = 0;
    const status = accountShape(account);
    if (status != RegistryStatus.ok)
        return status;
    const data = account.data;
    if (data.length < 4 || data.length > maxAccountData)
        return RegistryStatus.shape;
    if (data[0] > 1)
        return RegistryStatus.shape;
    const count = read16(data, 2);
    const size_t extent = data.length;
    const size_t available = extent - 4;
    if (count > available / 32)
        return RegistryStatus.shape;
    if (data[0] == 0 && count != 0)
        return RegistryStatus.shape;
    // Unused bytes are not specified as canonical by the upstream writer.
    output = count;
    return RegistryStatus.ok;
}

private RegistryStatus cursorBinding(ref const RegistryCursor cursor,
        ref const RegistryAccount account, uint count)
{
    if (allZero(cursor.page[]))
        return cursor.offset == 0 && cursor.observedCount == 0
            ? RegistryStatus.ok : RegistryStatus.binding;
    if (!equalBytes(cursor.page[], account.key[]))
        return RegistryStatus.binding;
    if (cursor.offset > cursor.observedCount || cursor.observedCount > count)
        return RegistryStatus.stale;
    return RegistryStatus.ok;
}

/// Const observations -> typed result. Eight positions at most, including holes
/// and duplicates, so a bad candidate cannot pin the cursor. No persistence/IO.
void scanRegistry(scope ref const RegistryCursor cursor, scope ref const RegistryAccount account,
        ref Result!RegistryBatch output)
{
    uint count;
    auto status = registryCount(account, count);
    if (status == RegistryStatus.ok)
        status = cursorBinding(cursor, account, count);
    if (status != RegistryStatus.ok)
    {
        fail(ErrKind.badState, cast(ulong) status, output);
        return;
    }
    RegistryBatch batch;
    batch.next = cursor;
    batch.next.page = account.key;
    batch.next.observedCount = count;
    const remaining = count - cursor.offset;
    batch.examined = cast(ubyte)(remaining < registryScanWidth ? remaining : registryScanWidth);
    foreach (size_t i; 0 .. batch.examined)
    {
        ref DiscoveredProgram candidate = batch.programs[i];
        candidate.position = cursor.offset + cast(uint) i;
        const size_t at = 4 + cast(size_t) candidate.position * 32;
        copyBytes(account.data[at .. at + 32], candidate.program[]);
        if (allZero(candidate.program[]))
        {
            candidate.kind = DiscoveryKind.zeroKey;
            continue;
        }
        foreach (size_t j; 0 .. i)
            if (equalBytes(candidate.program[], batch.programs[j].program[]))
                candidate.kind = DiscoveryKind.duplicateInBatch;
    }
    batch.next.offset += batch.examined;
    batch.atObservedEnd = batch.next.offset == count;
    ok(batch, output);
}

/// Authenticate the listing's owner and advertised program for an exact index
/// position. No promise of executable control, safety, price or availability.
RegistryStatus bindRegistryEntry(ref const RegistryAccount page, uint position,
        ref const RegistryAccount account, ref RegistryEntry output)
{
    output = RegistryEntry.init;
    uint count;
    auto status = registryCount(page, count);
    if (status != RegistryStatus.ok)
        return status;
    if (position >= count || equalBytes(page.key[], account.key[]))
        return RegistryStatus.binding;
    RegistryEntry entry;
    status = decodeRegistryEntry(account, entry);
    if (status != RegistryStatus.ok)
        return status;
    if (!entry.active)
        return RegistryStatus.inactive;
    const size_t at = 4 + cast(size_t) position * 32;
    if (!equalBytes(page.data[at .. at + 32], entry.program[]))
        return RegistryStatus.binding;
    output = entry;
    return RegistryStatus.ok;
}
