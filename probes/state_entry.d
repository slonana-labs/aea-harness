/// Test ABI for persistent state codecs and transitions; no account authority,
/// settlement verification, custody, scheduling or autonomous execution.
module state_entry;
import aea.state;
import aea.bytes;
import aea.handler;
import aea.slonad;

extern (C) void sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;
private ulong read64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong v;
    foreach (size_t i; 0 .. 8)
        v |= cast(ulong) bytes[at + i] << (8 * i);
    return v;
}

private StateStatus run(const(ubyte)[] bytes, ubyte[] output) @safe pure nothrow @nogc
{
    enum size_t fixed = 17 + coreBytes + journalBytes;
    if (bytes.length < fixed)
        return StateStatus.length;
    Core c;
    Journal j;
    auto status = decodeCore(bytes[17 .. 17 + coreBytes], c);
    if (status != StateStatus.ok)
        return status;
    status = decodeJournal(bytes[17 + coreBytes .. fixed], j);
    if (status != StateStatus.ok)
        return status;
    status = validatePair(c, j);
    if (status != StateStatus.ok)
        return status;
    const ulong slot = read64(bytes, 1), cash = read64(bytes, 9);
    Instruction instruction;
    instruction.slot = slot;
    instruction.cash = cash;
    // Test observations only. The deployed interpreter must establish these
    // facts from authenticated accounts, never from a client-supplied boolean.
    instruction.adminAuthorized = true;
    instruction.settlementVerified = true;
    instruction.recoveryVerified = true;
    status = decodeTestCommand(bytes[0], bytes[fixed .. $], instruction);
    if (status != StateStatus.ok)
        return status;
    const state = AgentState(c, j);
    Result!(Plan!AgentState) result;
    if (bytes[0] == 0)
        identityHandler!(AgentState, Instruction)(state, instruction, result);
    else
        agentHandler(state, instruction, result);
    return result.match!((SlonError error) => cast(StateStatus) error.detail, (ref const Plan!AgentState plan) {
        const encoded = encodeCore(plan.state.core, output[0 .. coreBytes]);
        if (encoded != StateStatus.ok)
            return encoded;
        return encodeJournal(plan.state.journal, output[coreBytes .. coreBytes + journalBytes]);
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    // Test loader envelope: zero accounts, bounded instruction, program ID.
    // As for other raw entrypoints, the runtime must map the complete envelope.
    if (read64(input[0 .. 8], 0) != 0)
        return 101;
    const ulong n = read64(input[8 .. 16], 0);
    if (n > 1024)
        return cast(ulong) StateStatus.length;
    ubyte[coreBytes + journalBytes] output;
    const status = run(input[16 .. 16 + cast(size_t) n], output[]);
    if (status == StateStatus.ok)
        sol_set_return_data(output.ptr, output.length);
    return cast(ulong) status;
}

private StateStatus decodeTestCommand(ubyte op, const(ubyte)[] tail, ref Instruction instruction)
@safe pure nothrow @nogc
{
    const shape = testCommandShape(op, tail.length);
    if (shape != StateStatus.ok)
        return shape;
    switch (op)
    {
    case 0:
        break;
    case 1:
        Intent i;
        copyBytes(tail[0 .. 32], i.commitment[]);
        copyBytes(tail[32 .. 64], i.capability[]);
        i.policyEpoch = read64(tail, 64);
        i.sequence = read64(tail, 72);
        i.earliestSlot = read64(tail, 80);
        i.deadlineSlot = read64(tail, 88);
        i.maximumDebit = read64(tail, 96);
        i.maximumLocked = read64(tail, 104);
        instruction.op = Op.prepare;
        instruction.intent = i;
        break;
    case 2:
    case 9:
        if (tail[48] > 1)
            return StateStatus.invalid;
        Settlement s;
        copyBytes(tail[0 .. 32], s.commitment[]);
        s.spent = read64(tail, 32);
        s.received = read64(tail, 40);
        s.resourcesReleased = tail[48] == 1;
        instruction.op = op == 2 ? Op.complete : Op.reconcileExpired;
        instruction.settlement = s;
        break;
    case 3:
        instruction.op = Op.expire;
        break;
    case 4:
        instruction.op = Op.recoverExpired;
        break;
    case 5:
        instruction.op = Op.archive;
        break;
    case 6:
        if (tail[0] > 1)
            return StateStatus.invalid;
        instruction.op = Op.setPaused;
        instruction.paused = tail[0] == 1;
        break;
    case 7:
        instruction.op = Op.coordinate;
        break;
    case 8:
        Policy p;
        copyBytes(tail[0 .. 32], p.hash[]);
        p.reserveFloor = read64(tail, 32);
        p.actionCap = read64(tail, 40);
        p.windowCap = read64(tail, 48);
        p.windowSlots = read64(tail, 56);
        p.lastAdmission = read64(tail, 64);
        p.mandateEnd = read64(tail, 72);
        instruction.op = Op.configure;
        instruction.policy = p;
        break;
    default:
        return StateStatus.schema;
    }
    return StateStatus.ok;
}

private StateStatus testCommandShape(ubyte op, size_t length) @safe pure nothrow @nogc
{
    size_t expected;
    switch (op)
    {
    case 0:
    case 3:
    case 4:
    case 5:
    case 7:
        break;
    case 1:
        expected = 112;
        break;
    case 2:
    case 9:
        expected = 49;
        break;
    case 6:
        expected = 1;
        break;
    case 8:
        expected = 80;
        break;
    default:
        return StateStatus.schema;
    }
    return length == expected ? StateStatus.ok : StateStatus.length;
}
