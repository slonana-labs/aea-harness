/// Hash exact canonical snapshot bytes and derive a domain-separated action ID.
module aea.snapshot_hash;

import aea.bytes;
import aea.hashing;
import aea.snapshot;

SnapshotStatus commitSnapshot(const(ubyte)[] bytes, ref const ubyte[32] program,
        ref ubyte[32] commitment, ref ubyte[32] actionId) @system nothrow @nogc
{
    commitment[] = 0;
    actionId[] = 0;
    SnapshotView view;
    const status = inspectSnapshot(bytes, view);
    if (status != SnapshotStatus.ok)
        return status;
    if (!keyEquals(view, SnapshotKey.program, program[]))
        return SnapshotStatus.identity;
    ubyte[88] prefix;
    static foreach (i, ch; "AEA-H2-INTENT1")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    HashInput input = HashInput(prefix[0 .. 48], bytes, null);
    ubyte[32] digest, identifier;
    if (!hashParts(input, digest))
        return SnapshotStatus.hash;
    prefix[0 .. 16] = 0;
    static foreach (i, ch; "AEA-H2-ACTION1")
        prefix[i] = ch;
    const(ubyte)[] agent;
    view.key(SnapshotKey.agent, agent);
    copyBytes(agent, prefix[48 .. 80]);
    const sequence = view.number(SnapshotNumber.sequence);
    foreach (size_t i; 0 .. 8)
        prefix[80 + i] = cast(ubyte)(sequence >> (i * 8));
    input = HashInput(prefix[], digest[], null);
    if (!hashParts(input, identifier))
        return SnapshotStatus.hash;
    commitment = digest;
    actionId = identifier;
    return SnapshotStatus.ok;
}
