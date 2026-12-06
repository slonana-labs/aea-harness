module snapshot_test;

import aea.action_record;
import aea.hashing;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;
import host.snapshot_fixtures;
import host.elf : writeLE;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private size_t hashes, failAt;

extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (++hashes == failAt)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 digest;
    digest.start();
    foreach (size_t i; 0 .. 3)
        digest.put(slices[i].data[0 .. cast(size_t) slices[i].length]);
    const result = digest.finish();
    output[0 .. 32] = result[];
    return 0;
}

int main()
{
    size_t checks;
    foreach (test; snapshotCases())
    {
        SnapshotView view;
        const before = test.bytes.dup;
        assert(inspectSnapshot(test.bytes, view) == test.status, test.name);
        assert(view.valid() == (test.status == 0));
        assert(test.bytes == before);
        checks++;
    }
    const snapshot = snapshotFixture();
    ubyte[32] program;
    program[] = 42;
    foreach (size_t length; 0 .. snapshot.length)
    {
        SnapshotView view;
        assert(inspectSnapshot(snapshot[0 .. length], view) == SnapshotStatus.shape);
        assert(!view.valid());
        checks++;
    }
    ubyte[32] digest, actionId;
    assert(commitSnapshot(snapshot, program, digest, actionId) == SnapshotStatus.ok);
    assert(digest[] == snapshotDigest(snapshot) && actionId[] == snapshotId(snapshot));
    const record = snapshotRecord(snapshot);
    foreach (size_t i; 0 .. record.length)
    {
        auto corrupt = record.dup;
        corrupt[i] ^= 1;
        ActionLoad loaded;
        assert(loadActionRecord(corrupt, program, loaded) != SnapshotStatus.ok);
        assert(loaded.journal == Journal.init && !loaded.snapshot.valid() && allZero(loaded.actionId[]));
        checks++;
    }
    foreach (size_t length; 0 .. record.length)
    {
        ActionLoad loaded;
        assert(loadActionRecord(record[0 .. length], program, loaded) == SnapshotStatus.shape);
        assert(!loaded.snapshot.valid());
        checks++;
    }
    ActionLoad loaded;
    assert(loadActionRecord(record, program, loaded) == SnapshotStatus.ok);
    assert(loaded.actionId[] == snapshotId(snapshot));
    foreach (size_t sourceAt; [0, 1, 352])
    {
        auto destination = new ubyte[1440];
        destination[sourceAt .. sourceAt + 1088] = snapshot;
        SnapshotView view;
        assert(inspectSnapshot(destination[sourceAt .. sourceAt + 1088], view) == SnapshotStatus.ok);
        assert(encodeActionRecord(loaded.journal, view, digest, destination) == SnapshotStatus.ok);
        assert(destination == record, "overlapping snapshot and record output");
        checks++;
    }
    foreach (size_t length; 0 .. 1440)
    {
        auto output = new ubyte[length];
        output[] = 165;
        const before = output.dup;
        assert(encodeActionRecord(loaded.journal, loaded.snapshot, digest, output) == SnapshotStatus
                .shape);
        assert(output == before);
        checks++;
    }
    foreach (size_t failure; [1, 2])
    {
        hashes = 0;
        failAt = failure;
        digest[] = 99;
        actionId[] = 99;
        assert(commitSnapshot(snapshot, program, digest, actionId) == SnapshotStatus.hash);
        assert(allZero(digest[]) && allZero(actionId[]));
        hashes = 0;
        assert(loadActionRecord(record, program, loaded) == SnapshotStatus.hash);
        assert(loaded.journal == Journal.init && !loaded.snapshot.valid() && allZero(loaded.actionId[]));
        checks++;
    }
    failAt = 0;
    auto idle = snapshotRecord(snapshot, false);
    hashes = 0;
    assert(loadActionRecord(idle, program, loaded) == SnapshotStatus.ok && hashes == 0);
    assert(!loaded.snapshot.valid() && allZero(loaded.actionId[]));
    auto output = new ubyte[1440];
    ubyte[32] zero;
    assert(encodeActionRecord(loaded.journal, loaded.snapshot, zero, output) == SnapshotStatus.ok);
    assert(output == idle);
    checks++;
    assert(loadActionRecord(record, program, loaded) == SnapshotStatus.ok);
    Core core;
    assert(decodeCore(snapshotCore(true), core) == StateStatus.ok);
    foreach (slot; [105UL, 106UL, 110UL, 111UL, ulong.max])
    {
        const expected = slot >= 106 && slot <= 110 ? SnapshotStatus.ok : SnapshotStatus.temporal;
        assert(executionReady(loaded.snapshot, core, loaded.journal, loaded.journal.intentHash, slot) == expected);
        checks++;
    }
    foreach (mode; [Mode.paused, Mode.active, Mode.conserve, Mode.hibernate, Mode.windDown])
    {
        Core changed = core;
        changed.mode = mode;
        const expected = mode == Mode.paused ? SnapshotStatus.phase : SnapshotStatus.ok;
        assert(executionReady(loaded.snapshot, changed, loaded.journal, loaded.journal.intentHash, 106) == expected);
        checks++;
    }
    auto mutableSnapshot = snapshotFixture();
    SnapshotView borrowed;
    assert(inspectSnapshot(mutableSnapshot, borrowed) == SnapshotStatus.ok);
    mutableSnapshot[1087] = 1;
    Intent intent;
    assert(snapshotIntent(borrowed, loaded.journal.intentHash, intent) == SnapshotStatus.commitment);
    assert(intent == Intent.init);
    assert(executionReady(borrowed, core, loaded.journal, loaded.journal.intentHash, 106) == SnapshotStatus
            .shape);
    checks++;
    auto terminal = record.dup;
    writeLE(terminal, 20, 3, 8);
    writeLE(terminal, 84, 3, 8);
    terminal[128] = 2;
    terminal[336] = 2;
    writeLE(terminal, 344, 111, 8);
    assert(loadActionRecord(terminal, program, loaded) == SnapshotStatus.ok);
    assert(loaded.journal.phase == Phase.terminal && loaded.journal.outcome == Outcome
            .deadlineExceeded);
    const(ubyte)[] retained;
    loaded.snapshot.bytes(retained);
    assert(retained == snapshot && loaded.actionId[] == snapshotId(snapshot));
    checks++;
    mutableSnapshot[11] = 255;
    mutableSnapshot[12 .. 14] = 255;
    const(ubyte)[] field;
    borrowed.arguments(field);
    assert(field.length == 0);
    foreach (index; [4UL, 254UL, ulong.max])
    {
        borrowed.accountKey(index, field);
        assert(field.length == 0);
        borrowed.accountOwner(index, field);
        assert(field.length == 0 && borrowed.accountFlags(index) == 0);
        checks++;
    }
    writeln("PASS ", checks, " snapshot checks; canonical bounds, full-record corruption, overlap and restart");
    return 0;
}
