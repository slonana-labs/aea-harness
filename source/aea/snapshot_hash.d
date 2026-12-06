/// Hash exact canonical snapshot bytes and derive a domain-separated action ID.
module aea.snapshot_hash;

import aea.bytes;
import aea.hashing;
import aea.snapshot;

/// Internal: view was inspected and backing bytes remain unchanged. SHA is the
/// only external effect here; this observation must not cross an untrusted CPI.
package(aea) SnapshotStatus hashObservedSnapshot(ref const SnapshotView view,
        ref const ubyte[32] program, ref ubyte[32] output) @system nothrow @nogc
{
    output[] = 0;
    if (!view.valid() || !keyEquals(view, SnapshotKey.program, program[]))
        return SnapshotStatus.identity;
    const(ubyte)[] bytes;
    view.bytes(bytes);
    ubyte[48] prefix;
    static foreach (i, ch; "AEA-H2-INTENT1")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    HashInput input = HashInput(prefix[], bytes, null);
    return hashParts(input, output) ? SnapshotStatus.ok : SnapshotStatus.hash;
}

package(aea) SnapshotStatus observedActionId(ref const SnapshotView view,
        ref const ubyte[32] program, ref const ubyte[32] digest, ref ubyte[32] output)
@system nothrow @nogc
{
    output[] = 0;
    if (!view.valid() || !keyEquals(view, SnapshotKey.program, program[]))
        return SnapshotStatus.identity;
    ubyte[88] prefix;
    static foreach (i, ch; "AEA-H2-ACTION1")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    const(ubyte)[] agent;
    view.key(SnapshotKey.agent, agent);
    copyBytes(agent, prefix[48 .. 80]);
    const sequence = view.number(SnapshotNumber.sequence);
    foreach (size_t i; 0 .. 8)
        prefix[80 + i] = cast(ubyte)(sequence >> (i * 8));
    HashInput input = HashInput(prefix[], digest[], null);
    return hashParts(input, output) ? SnapshotStatus.ok : SnapshotStatus.hash;
}

SnapshotStatus commitSnapshot(const(ubyte)[] bytes, ref const ubyte[32] program,
        ref ubyte[32] commitment, ref ubyte[32] actionId) @system nothrow @nogc
{
    commitment[] = 0;
    actionId[] = 0;
    SnapshotView view;
    auto status = inspectSnapshot(bytes, view);
    if (status != SnapshotStatus.ok)
        return status;
    ubyte[32] digest, identifier;
    status = hashObservedSnapshot(view, program, digest);
    if (status != SnapshotStatus.ok)
        return status;
    status = observedActionId(view, program, digest, identifier);
    if (status != SnapshotStatus.ok)
        return status;
    commitment = digest;
    actionId = identifier;
    return SnapshotStatus.ok;
}
