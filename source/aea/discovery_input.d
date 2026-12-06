/// Authenticated public discovery interpreter. Only the discovery PDA is written.
module aea.discovery_input;
import aea.mcp : CommandView, commandView;

import aea.bytes;
import aea.cpi : SolSeed;
import aea.creation : sol_try_find_program_address;
import aea.discovery;
import aea.loader;
import aea.persistence : sol_get_clock_sysvar;
import aea.slonad;
import aea.state;

private struct Context
{
    Core core;
    DiscoveryState state;
    DiscoveryObservation observed;
    ubyte[32] program, address;
    size_t destination;
}

private ulong read64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private bool canonicalAddress(ref const Context context) @system nothrow @nogc
{
    ubyte[16] domain;
    static foreach (i, ch; "aea-h2-discovery")
        domain[i] = ch;
    SolSeed[2] seeds;
    seeds[0] = SolSeed(domain.ptr, 16);
    seeds[1] = SolSeed(context.core.agent.ptr, 32);
    ubyte[32] address;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, seeds.length, context.program.ptr, address.ptr, &bump) != 0)
        return false;
    return equalBytes(address[], context.address[]);
}

private ulong decodeCommand(const(ubyte)[] raw, ref Context context)
@safe pure nothrow @nogc
{
    CommandView command;
    if (!commandView(raw, command))
        return DiscoveryStatus.shape;
    const instruction = command.wire;
    if (instruction.length < 21 || command.opcode != 3)
        return DiscoveryStatus.shape;
    if (instruction[1] != 1)
        return DiscoveryStatus.shape;
    const size_t payload = instruction[2] | (cast(size_t) instruction[3] << 8);
    if (payload + 4 != instruction.length || instruction[20] > DiscoveryOp.configure)
        return DiscoveryStatus.shape;
    if (command.variant == 0x31 && instruction[20] != DiscoveryOp.configure)
        return DiscoveryStatus.shape;
    if (read64(instruction, 4) != context.core.revision)
        return DiscoveryStatus.stale;
    if (read64(instruction, 12) != context.state.revision)
        return DiscoveryStatus.stale;
    context.observed.op = cast(DiscoveryOp) instruction[20];
    final switch (context.observed.op)
    {
    case DiscoveryOp.scan:
        return instruction.length == 21 ? 0 : DiscoveryStatus.shape;
    case DiscoveryOp.configure:
        if (instruction.length != 29)
            return DiscoveryStatus.shape;
        context.observed.interval = read64(instruction, 21);
        return 0;
    }
}

private ulong load(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    Frame frame;
    const status = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    if (frame.count != 3 && frame.count != 4)
        return DiscoveryStatus.binding;
    copyBytes(bytes[frame.programOffset .. frame.programOffset + 32], context.program[]);
    if (allZero(context.program[]))
        return DiscoveryStatus.binding;
    foreach (size_t i; 0 .. frame.count)
    {
        if (frame.accounts[i].canonicalIndex != i || frame.accounts[i].executable)
            return DiscoveryStatus.binding;
    }
    foreach (size_t i; 0 .. 2)
    {
        const owner = frame.accounts[i].ownerOffset;
        if (!equalBytes(bytes[owner .. owner + 32], context.program[]))
            return DiscoveryStatus.binding;
    }
    ref const AccountView core = frame.accounts[0];
    if (decodeCore(bytes[core.dataOffset .. core.dataOffset + core.dataLength], context.core) != StateStatus
            .ok)
        return DiscoveryStatus.shape;
    if (!equalBytes(bytes[core.keyOffset .. core.keyOffset + 32], context.core.agent[]))
        return DiscoveryStatus.binding;
    ref const AccountView state = frame.accounts[1];
    if (!state.writable)
        return DiscoveryStatus.binding;
    if (decodeDiscovery(bytes[state.dataOffset .. state.dataOffset + state.dataLength], context.state)
            != DiscoveryStatus.ok)
        return DiscoveryStatus.shape;
    context.destination = state.dataOffset;
    copyBytes(bytes[state.keyOffset .. state.keyOffset + 32], context.address[]);
    ref const AccountView page = frame.accounts[2];
    copyBytes(bytes[page.keyOffset .. page.keyOffset + 32], context.observed.page.key[]);
    copyBytes(bytes[page.ownerOffset .. page.ownerOffset + 32], context.observed.page.owner[]);
    context.observed.page.data = bytes[page.dataOffset .. page.dataOffset + page.dataLength];
    context.observed.page.executable = page.executable;
    if (frame.count == 4)
    {
        ref const AccountView admin = frame.accounts[3];
        context.observed.adminAuthorized = admin.signer && equalBytes(
                bytes[admin.keyOffset .. admin.keyOffset + 32], context.core.admin[]);
    }
    return decodeCommand(bytes[frame.instructionOffset .. frame.programOffset], context);
}

private ulong commit(ubyte[] bytes, ref const Context context, ref const Plan!DiscoveryState plan)
@safe pure nothrow @nogc
{
    if (plan.effectCount != 1 || plan.effects[0].tag != FxTag.persistDiscovery)
        return DiscoveryStatus.shape;
    if (plan.effects[0].a != plan.state.revision || plan.effects[0].b != context.state.revision)
        return DiscoveryStatus.stale;
    if (context.state.revision == ulong.max || plan.state.revision != context.state.revision + 1)
        return DiscoveryStatus.stale;
    if (!equalBytes(plan.state.agent[], context.core.agent[]))
        return DiscoveryStatus.binding;
    // Codec stages the complete record; no fallible operation follows its write.
    return encodeDiscovery(plan.state, bytes[context.destination .. context.destination + discoveryBytes]);
}

ulong runDiscoveryInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    context.core = Core.init;
    context.state = DiscoveryState.init;
    context.observed = DiscoveryObservation.init;
    context.program[] = 0;
    context.address[] = 0;
    context.destination = 0;
    const status = load(bytes, context);
    if (status != 0)
        return status;
    if (!canonicalAddress(context))
        return DiscoveryStatus.binding;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return DiscoveryStatus.observation;
    context.observed.slot = read64(clock[], 0);
    Result!(Plan!DiscoveryState) result;
    discoveryHandler(context.core, context.state, context.observed, result);
    return result.match!((SlonError error) => error.detail, (ref const Plan!DiscoveryState plan) {
        return commit(bytes, context, plan);
    });
}
