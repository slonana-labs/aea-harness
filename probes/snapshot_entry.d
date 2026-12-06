/// Test ABI for snapshot commitment, pure admission and serialized restart.
/// Scratch writes are fixture output, not authenticated on-chain account writes.
module snapshot_entry;

import aea.action_record;
import aea.bytes;
import aea.handler;
import aea.slonad;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;

extern (C) void sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

private ulong read64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (i * 8);
    return value;
}

private enum size_t snapshotAt = 17 + coreBytes + journalBytes;
private enum size_t recordAt = snapshotAt + snapshotBytes;
private enum size_t instructionBytes = recordAt + actionRecordBytes;

private struct Context
{
    AgentState state;
    SnapshotView view;
    ubyte[32] digest, actionId;
}

private ulong run(ubyte[] bytes, ref const ubyte[32] program, ref ubyte[coreBytes + journalBytes + 64] output,
        ref size_t outputLength) @system nothrow @nogc
{
    outputLength = 0;
    if (bytes.length != instructionBytes || bytes[0] > 2)
        return SnapshotStatus.shape;
    Context context;
    ref ubyte[32] digest = context.digest;
    ref ubyte[32] actionId = context.actionId;
    const snapshot = bytes[snapshotAt .. recordAt];
    if (bytes[0] == 0)
    {
        const status = commitSnapshot(snapshot, program, digest, actionId);
        if (status != SnapshotStatus.ok)
            return status;
        copyBytes(digest[], output[0 .. 32]);
        copyBytes(actionId[], output[32 .. 64]);
        outputLength = 64;
        return 0;
    }
    ref AgentState state = context.state;
    if (decodeCore(bytes[17 .. 17 + coreBytes], state.core) != StateStatus.ok)
        return SnapshotStatus.shape;
    ref SnapshotView view = context.view;
    if (bytes[0] == 2)
    {
        ActionLoad loaded;
        auto status = loadActionRecord(bytes[recordAt .. $], program, loaded);
        if (status != SnapshotStatus.ok)
            return status;
        state.journal = loaded.journal;
        view = loaded.snapshot;
        actionId = loaded.actionId;
        digest = state.journal.intentHash;
        status = executionReady(view, state.core, state.journal, digest, read64(bytes, 1));
        if (status != SnapshotStatus.ok)
            return status;
    }
    else
    {
        const status = prepareSnapshot(bytes, program, context);
        if (status != 0)
            return status;
    }
    if (encodeCore(state.core, output[0 .. coreBytes]) != StateStatus.ok)
        return SnapshotStatus.shape;
    if (encodeJournal(state.journal, output[coreBytes .. coreBytes + journalBytes]) != StateStatus.ok)
        return SnapshotStatus.shape;
    copyBytes(digest[], output[coreBytes + journalBytes .. coreBytes + journalBytes + 32]);
    copyBytes(actionId[], output[coreBytes + journalBytes + 32 .. coreBytes + journalBytes + 64]);
    if (bytes[0] == 1)
    {
        const status = encodeActionRecord(state.journal, view, digest, bytes[recordAt .. $]);
        if (status != SnapshotStatus.ok)
            return status;
    }
    outputLength = coreBytes + journalBytes + 64;
    return 0;
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    if (read64(input[0 .. 8], 0) != 0)
        return SnapshotStatus.shape;
    if (read64(input[8 .. 16], 0) != instructionBytes)
        return SnapshotStatus.shape;
    ubyte[32] program;
    copyBytes(input[16 + instructionBytes .. 48 + instructionBytes], program[]);
    ubyte[coreBytes + journalBytes + 64] output;
    size_t length;
    const status = run(input[16 .. 16 + instructionBytes], program, output, length);
    if (status == 0)
        sol_set_return_data(output.ptr, length);
    return status;
}

private ulong prepareSnapshot(ubyte[] bytes, ref const ubyte[32] program, ref Context context)
@system nothrow @nogc
{
    ref AgentState state = context.state;
    ref SnapshotView view = context.view;
    ref ubyte[32] digest = context.digest;
    ref ubyte[32] actionId = context.actionId;
    const snapshot = bytes[snapshotAt .. recordAt];
    if (decodeJournal(bytes[17 + coreBytes .. snapshotAt], state.journal) != StateStatus.ok)
        return SnapshotStatus.shape;
    auto status = commitSnapshot(snapshot, program, digest, actionId);
    if (status != SnapshotStatus.ok)
        return status;
    status = inspectSnapshot(snapshot, view);
    if (status != SnapshotStatus.ok)
        return status;
    Instruction instruction;
    instruction.op = Op.prepare;
    instruction.slot = read64(bytes, 1);
    instruction.cash = read64(bytes, 9);
    status = admissionIntent(view, state.core, digest, instruction.slot, instruction.intent);
    if (status != SnapshotStatus.ok)
        return status;
    Result!(Plan!AgentState) result;
    agentHandler(state, instruction, result);
    const error = result.match!((SlonError e) => e.detail, (ref const Plan!AgentState plan) {
        state = plan.state;
        return 0UL;
    });
    if (error != 0)
        return error;
    return 0;
}
