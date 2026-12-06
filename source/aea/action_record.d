/// Durable execution record: a common header, lifecycle metadata and exact intent.
module aea.action_record;

import aea.bytes;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;

public import aea.action_layout;

private void recordHeader(ref const Journal journal, ref ubyte[headerBytes] output)
@safe pure nothrow @nogc
{
    output[] = 0;
    static foreach (i, ch; "AEAHARN2")
        output[i] = ch;
    output[8] = 1;
    output[10] = 4;
    output[12] = 64;
    static foreach (i; 0 .. 4)
        output[16 + i] = cast(ubyte)((actionRecordBytes - headerBytes) >> (8 * i));
    foreach (size_t i; 0 .. 8)
        output[20 + i] = cast(ubyte)(journal.revision >> (8 * i));
    copyBytes(journal.agent[], output[28 .. 60]);
}

/// The caller supplies an independently computed snapshot digest. All fallible
/// checks and source staging precede writes; output may overlap source bytes.
SnapshotStatus encodeActionRecord(ref const Journal journal, ref const SnapshotView view,
        ref const ubyte[32] digest, ubyte[] output) @safe pure nothrow @nogc
{
    if (journal.phase != Phase.idle)
    {
        const(ubyte)[] bytes;
        view.bytes(bytes);
        SnapshotView checked;
        const status = inspectSnapshot(bytes, checked);
        if (status != SnapshotStatus.ok)
            return status;
    }
    return encodeObservedAction(journal, view, digest, output);
}

/// Internal encoding with a previously authenticated snapshot, unchanged since
/// loading. The new metadata is still validated and bound before any write.
package(aea) SnapshotStatus encodeObservedAction(ref const Journal journal,
        ref const SnapshotView view, ref const ubyte[32] digest, ubyte[] output)
@safe pure nothrow @nogc
{
    if (output.length != actionRecordBytes || validateJournal(journal) != StateStatus.ok)
        return SnapshotStatus.shape;
    const(ubyte)[] snapshot;
    view.bytes(snapshot);
    ubyte[journalBytes] metadata;
    if (encodeJournal(journal, metadata[]) != StateStatus.ok)
        return SnapshotStatus.shape;
    ubyte[headerBytes] header;
    recordHeader(journal, header);
    // Separate bounded buffers avoid an unsupported >1 KiB SBF memset.
    ubyte[snapshotBytes / 2] first, second;
    if (journal.phase == Phase.idle)
    {
        if (snapshot.length != 0 || !allZero(digest[]))
            return SnapshotStatus.phase;
    }
    else
    {
        const status = matchObservedSnapshot(view, journal, digest);
        if (status != SnapshotStatus.ok)
            return status;
        copyBytes(snapshot[0 .. first.length], first[]);
        copyBytes(snapshot[first.length .. $], second[]);
    }
    copyBytes(header[], output[0 .. headerBytes]);
    copyBytes(metadata[], output[headerBytes .. actionSnapshotOffset]);
    copyBytes(first[], output[actionSnapshotOffset .. actionSnapshotOffset + first.length]);
    copyBytes(second[], output[actionSnapshotOffset + first.length .. $]);
    return SnapshotStatus.ok;
}

/// Shape-only parsing; loadActionRecord adds cryptographic binding. A parsed
/// snapshot is borrowed from this immutable buffer and is not authority to act.
SnapshotStatus decodeActionRecord(const(ubyte)[] bytes, ref Journal output,
        ref SnapshotView snapshot) @safe pure nothrow @nogc
{
    output = Journal.init;
    snapshot = SnapshotView.init;
    if (bytes.length != actionRecordBytes)
        return SnapshotStatus.shape;
    Journal journal;
    if (decodeJournal(bytes[headerBytes .. actionSnapshotOffset], journal) != StateStatus.ok)
        return SnapshotStatus.shape;
    ubyte[headerBytes] expected;
    recordHeader(journal, expected);
    if (!equalBytes(bytes[0 .. headerBytes], expected[]))
        return SnapshotStatus.shape;
    SnapshotView view;
    if (journal.phase == Phase.idle)
    {
        if (!allZero(bytes[actionSnapshotOffset .. $]))
            return SnapshotStatus.shape;
    }
    else
    {
        const status = inspectSnapshot(bytes[actionSnapshotOffset .. $], view);
        if (status != SnapshotStatus.ok)
            return status;
    }
    output = journal;
    snapshot = view;
    return SnapshotStatus.ok;
}

struct ActionLoad
{
    Journal journal;
    SnapshotView snapshot;
    ubyte[32] actionId;
}

struct ActionState
{
    Journal journal;
    SnapshotView snapshot;
}

/// Recompute the commitment on restart, including terminal records. No state or
/// view escapes on a failed hash, identity check or metadata/snapshot mismatch.
SnapshotStatus authenticateActionRecord(const(ubyte)[] bytes, ref const ubyte[32] program,
        ref ActionState output)
@system nothrow @nogc
{
    output = ActionState.init;
    Journal journal;
    SnapshotView view;
    auto status = decodeActionRecord(bytes, journal, view);
    if (status != SnapshotStatus.ok)
        return status;
    ubyte[32] digest;
    if (journal.phase != Phase.idle)
    {
        status = hashObservedSnapshot(view, program, digest);
        if (status != SnapshotStatus.ok)
            return status;
        status = matchObservedSnapshot(view, journal, digest);
        if (status != SnapshotStatus.ok)
            return status;
    }
    output.journal = journal;
    output.snapshot = view;
    return SnapshotStatus.ok;
}

/// Public full load also derives the action ID. Maintenance authenticates the
/// same intent through authenticateActionRecord without computing an unused ID.
SnapshotStatus loadActionRecord(const(ubyte)[] bytes, ref const ubyte[32] program,
        ref ActionLoad output) @system nothrow @nogc
{
    output = ActionLoad.init;
    ActionState state;
    auto status = authenticateActionRecord(bytes, program, state);
    if (status != SnapshotStatus.ok)
        return status;
    ubyte[32] identifier;
    if (state.journal.phase != Phase.idle)
    {
        status = observedActionId(state.snapshot, program, state.journal.intentHash, identifier);
        if (status != SnapshotStatus.ok)
            return status;
    }
    output.journal = state.journal;
    output.snapshot = state.snapshot;
    output.actionId = identifier;
    return SnapshotStatus.ok;
}
