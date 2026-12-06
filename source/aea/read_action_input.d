/// Authenticated controller preparation and permissionless exact-result execution.
module aea.read_action_input;

import aea.account_layout;
import aea.action_record;
import aea.bytes;
import aea.capability;
import aea.capability_hash;
import aea.capability_record;
import aea.cpi_abi : SolSeed;
import aea.creation : sol_try_find_program_address;
import aea.descriptor;
import aea.executable;
import aea.handler;
import aea.hashing;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.persistence : sol_get_clock_sysvar, reconcileReceipts;
import aea.read_action;
import aea.receipts;
import aea.slonad;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;
import aea.tool_call;
import aea.tool_invoke;

private struct Context
{
    AccountLayout layout;
    AgentState state;
    SnapshotView snapshot;
    CapabilityMeta capability;
    ToolClaim claim;
    CommandView command;
    ulong slot, cash;
    ubyte capIndex, targetIndex, dataIndex;
}

@safe pure nothrow @nogc
private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

@safe pure nothrow @nogc
private void data(const(ubyte)[] bytes, ref const Context context, size_t index, ref const(ubyte)[] output)
{
    ref const AccountView account = context.layout.original.accounts[index];
    output = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
}

private bool owned(const(ubyte)[] bytes, ref const Context context, size_t index)
@safe pure nothrow @nogc
{
    ref const AccountView account = context.layout.original.accounts[index];
    return equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], context.layout.program[]);
}

private ulong roles(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    const prepare = context.command.opcode == 5;
    if (frame.count != (prepare ? 8 : 9))
        return ReadActionStatus.binding;
    context.capIndex = prepare ? 4 : 2;
    context.targetIndex = prepare ? 5 : 3;
    context.dataIndex = cast(ubyte)(context.targetIndex + 1);
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.writable != (i < 2) || account.signer != (prepare && i == 7))
            return ReadActionStatus.binding;
        if (i <= context.targetIndex || (prepare && i == 7))
            if (account.canonicalIndex != i)
                return ReadActionStatus.binding;
    }
    foreach (i; [cast(size_t) 0, 1, context.capIndex])
    {
        if (!owned(bytes, context, i) || frame.accounts[i].executable)
            return ReadActionStatus.binding;
    }
    if (!frame.accounts[context.targetIndex].executable)
        return ReadActionStatus.binding;
    ref const AccountView target = frame.accounts[context.targetIndex];
    if (target.dataLength == 36)
    {
        if (frame.accounts[context.dataIndex].canonicalIndex != context.dataIndex)
            return ReadActionStatus.binding;
    }
    else
    {
        if (frame.accounts[context.dataIndex].canonicalIndex != context.targetIndex)
            return ReadActionStatus.binding;
        context.dataIndex = 255;
    }
    return 0;
}

private ulong load(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    const captured = captureLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (captured != DecodeStatus.ok)
        return cast(ulong) captured;
    ref const Frame frame = context.layout.original;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], context.command))
        return ReadActionStatus.shape;
    if (context.command.opcode != 5 && context.command.opcode != 6)
        return ReadActionStatus.shape;
    const bound = roles(bytes, context);
    if (bound != 0)
        return bound;
    const(ubyte)[] raw;
    data(bytes, context, 0, raw);
    if (decodeCore(raw, context.state.core) != StateStatus.ok)
        return ReadActionStatus.shape;
    if (!equalBytes(context.state.core.agent[], context.layout.keys[0][]))
        return ReadActionStatus.binding;
    if (!equalBytes(context.state.core.journal[], context.layout.keys[1][]))
        return ReadActionStatus.binding;
    data(bytes, context, 1, raw);
    ActionState action;
    const loaded = authenticateActionRecord(raw, context.layout.program, action);
    if (loaded != SnapshotStatus.ok)
        return cast(ulong) loaded;
    context.state.journal = action.journal;
    context.snapshot = action.snapshot;
    if (validatePair(context.state.core, context.state.journal) != StateStatus.ok)
        return ReadActionStatus.shape;
    data(bytes, context, context.capIndex, raw);
    if (decodeCapability(raw, context.capability, context.claim) != CapabilityStatus.ok)
        return ReadActionStatus.shape;
    if (!verifyCapabilityHashes(context.capability, context.claim))
        return ReadActionStatus.hash;
    return bindRevisions(context);
}

private ulong bindRevisions(ref const Context context) @safe pure nothrow @nogc
{
    const wire = context.command.wire;
    if (wire.length < 28 || wire[1] != 1)
        return ReadActionStatus.shape;
    if (number!2(wire, 2) + 4 != wire.length)
        return ReadActionStatus.shape;
    if (number!8(wire, 4) != context.state.core.revision || number!8(wire, 12) != context.state
            .journal.revision)
        return ReadActionStatus.stale;
    if (number!8(wire, 20) != context.capability.revision)
        return ReadActionStatus.stale;
    if (!equalBytes(context.capability.agent[], context.state.core.agent[]))
        return ReadActionStatus.binding;
    if (!equalBytes(context.capability.target[], context.layout.keys[context.targetIndex][]))
        return ReadActionStatus.binding;
    return 0;
}

private bool inventoryAddress(ref const Context context) @system nothrow @nogc
{
    ubyte[16] domain;
    static foreach (i, ch; "aea-h2-cap")
        domain[i] = ch;
    ubyte[9] sequence;
    static foreach (i; 0 .. 8)
        sequence[i] = cast(ubyte)(context.capability.nonce >> (8 * i));
    sequence[8] = context.claim.walletOpcode;
    SolSeed[3] seeds;
    seeds[0] = SolSeed(domain.ptr, 16);
    seeds[1] = SolSeed(context.state.core.agent.ptr, 32);
    seeds[2] = SolSeed(sequence.ptr, 9);
    ubyte[32] address;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, 3, context.layout.program.ptr, address.ptr, &bump) != 0)
        return false;
    return equalBytes(address[], context.layout.keys[context.capIndex][]);
}

private ulong preparationRoles(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    ref const Core core = context.state.core;
    if (!equalBytes(core.admin[], context.layout.keys[7][]) || frame.accounts[7].executable)
        return ReadActionStatus.authority;
    if (!equalBytes(core.treasury[], context.layout.keys[3][]))
        return ReadActionStatus.binding;
    ref const AccountView treasury = frame.accounts[3];
    if (treasury.executable || treasury.dataLength != 0)
        return ReadActionStatus.binding;
    if (!allZero(bytes[treasury.ownerOffset .. treasury.ownerOffset + 32]))
        return ReadActionStatus.binding;
    context.cash = number!8(bytes, treasury.lamportsOffset);
    if (!owned(bytes, context, 2) || frame.accounts[2].executable)
        return ReadActionStatus.binding;
    if (!equalBytes(core.receipts[], context.layout.keys[2][]))
        return ReadActionStatus.binding;
    const receipts = ReceiptContext(context.layout.program, core.receipts, core.agent, core.journal);
    const(ubyte)[] raw;
    data(bytes, context, 2, raw);
    ReceiptHead head;
    const valid = validateReceiptPage(raw, receipts, head);
    return valid == ReceiptStatus.ok ? reconcileReceipts(context.state, head) : cast(ulong) valid;
}

private ulong proposal(ref const Context context, ref ReadProposal output) @safe pure nothrow @nogc
{
    const wire = context.command.wire;
    if (wire.length < 72 || wire[71] != 0 || wire[70] > 4)
        return ReadActionStatus.shape;
    const size_t length = cast(size_t) number!2(wire, 68);
    if (length > snapshotArguments || wire.length != 72 + length + wire[70] * 64)
        return ReadActionStatus.shape;
    output.program = context.layout.program;
    output.slot = context.slot;
    output.deadline = number!8(wire, 28);
    copyBytes(wire[36 .. 68], output.expected[]);
    output.instruction = wire[72 .. 72 + length];
    output.accounts = wire[72 + length .. $];
    return 0;
}

private ulong persist(ubyte[] bytes, ref const Context context, ref const SnapshotView snapshot,
        ref const Plan!AgentState plan) @system nothrow @nogc
{
    if (plan.effectCount != 2 || validatePair(plan.state.core, plan.state.journal) != StateStatus.ok)
        return ReadActionStatus.postcondition;
    if (context.state.core.revision == ulong.max || context.state.journal.revision == ulong.max)
        return ReadActionStatus.stale;
    const journal = Fx(FxTag.persistJournal, context.state.journal.revision + 1, context.state
            .journal.revision);
    const core = Fx(FxTag.persistCore, context.state.core.revision + 1, context.state.core.revision);
    if (plan.effects[0] != journal || plan.effects[1] != core)
        return ReadActionStatus.postcondition;
    if (plan.state.journal.revision != journal.a || plan.state.core.revision != core.a)
        return ReadActionStatus.postcondition;
    ubyte[coreBytes] encodedCore;
    ubyte[actionRecordBytes] encodedAction = void;
    if (encodeCore(plan.state.core, encodedCore[]) != StateStatus.ok)
        return ReadActionStatus.postcondition;
    const encoded = encodeActionRecord(plan.state.journal, snapshot,
            plan.state.journal.intentHash, encodedAction[]);
    if (encoded != SnapshotStatus.ok)
        return ReadActionStatus.postcondition;
    const a = context.layout.original.accounts[0].dataOffset;
    const b = context.layout.original.accounts[1].dataOffset;
    copyBytes(encodedCore[], bytes[a .. a + coreBytes]);
    copyBytes(encodedAction[], bytes[b .. b + actionRecordBytes]);
    return 0;
}

private ulong admit(ubyte[] bytes, ref const Context context, ref const SnapshotView view)
@system nothrow @nogc
{
    ReadContext read = ReadContext(context.state.core, view);
    Result!ReadCall result;
    prepareReadCall(context.capability, context.claim, read, result);
    return result.match!((SlonError e) => e.detail, (ref const ReadCall _) {
        ubyte[32] digest;
        const hash = hashObservedSnapshot(view, context.layout.program, digest);
        if (hash != SnapshotStatus.ok)
            return cast(ulong) hash;
        Instruction instruction;
        instruction.op = Op.prepare;
        instruction.slot = context.slot;
        instruction.cash = context.cash;
        const bound = admissionIntent(view, context.state.core, digest, context.slot, instruction
            .intent);
        if (bound != SnapshotStatus.ok)
            return cast(ulong) bound;
        Result!(Plan!AgentState) plan;
        agentHandler(context.state, instruction, plan);
        return plan.match!((SlonError e) => e.detail, (ref const Plan!AgentState value) {
            return persist(bytes, context, view, value);
        });
    });
}

private ulong prepare(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    const authorized = preparationRoles(bytes, context);
    if (authorized != 0)
        return authorized;
    ReadProposal candidate;
    const decoded = proposal(context, candidate);
    if (decoded != 0)
        return decoded;
    Result!ExecutableView inspected;
    inspectExecutable(bytes, context.targetIndex, context.dataIndex, inspected);
    return inspected.match!((SlonError e) => e.detail, (ref const ExecutableView view) {
        Result!CodeIdentity pinned;
        pinExecutable(view, pinned);
        return pinned.match!((SlonError e) => e.detail, (ref const CodeIdentity identity) {
            if (!equalBytes(identity.digest[], context.capability.code[]))
                return cast(ulong) ToolStatus.identity;
            candidate.loader = identity.loader;
            ubyte[snapshotBytes] raw = void;
            const compiled = compileReadSnapshot(context.state.core, context.capability, candidate, raw[]);
            if (compiled != ReadActionStatus.ok)
                return cast(ulong) compiled;
            SnapshotView snapshot;
            const valid = inspectSnapshot(raw[], snapshot);
            return valid == SnapshotStatus.ok ? admit(bytes, context, snapshot) : cast(ulong) valid;
        });
    });
}

private ulong executionRoles(ref const Context context) @safe pure nothrow @nogc
{
    if (context.command.wire.length != 28)
        return ReadActionStatus.shape;
    ref const Frame frame = context.layout.original;
    foreach (i; 0 .. 4)
    {
        const index = i + 5;
        if (i >= context.snapshot.count())
        {
            if (frame.accounts[index].canonicalIndex != context.targetIndex)
                return ReadActionStatus.binding;
        }
        else
        {
            const(ubyte)[] key;
            context.snapshot.accountKey(i, key);
            if (frame.accounts[index].canonicalIndex != index || !equalBytes(key, context.layout.keys[index][]))
                return ReadActionStatus.binding;
        }
    }
    return 0;
}

private bool sources(const(ubyte)[] bytes, ref const Context context, ref ubyte[32][3] hashes, bool compare)
@system nothrow @nogc
{
    Frame refreshed;
    if (refreshFrame(bytes, context.layout, refreshed) != DecodeStatus.ok)
        return false;
    foreach (i; 0 .. 3)
    {
        if (!owned(bytes, context, i))
            return false;
        ref const AccountView account = context.layout.original.accounts[i];
        if (refreshed.accounts[i].dataLength != account.dataLength)
            return false;
        const input = HashInput(bytes[account.lamportsOffset .. account.lamportsOffset + 8],
                bytes[account.dataOffset .. account.dataOffset + account.dataLength], null);
        ubyte[32] digest;
        if (!hashParts(input, digest))
            return false;
        if (compare && !equalBytes(digest[], hashes[i][]))
            return false;
        hashes[i] = digest;
    }
    return true;
}

private ulong complete(ubyte[] bytes, ref const Context context, ref const ReadOutput reply)
@system nothrow @nogc
{
    ubyte[32] result;
    if (!exactResultHash(reply.data[0 .. reply.length], result))
        return ReadActionStatus.hash;
    if (!keyEquals(context.snapshot, SnapshotKey.output, result[]))
        return ReadActionStatus.result;
    Instruction instruction;
    instruction.op = Op.complete;
    instruction.slot = context.slot;
    instruction.settlementVerified = true;
    instruction.settlement.resourcesReleased = true;
    if (!readCompletionHash(context.state.journal.intentHash, result,
            context.slot, instruction.settlement.commitment))
        return ReadActionStatus.hash;
    Result!(Plan!AgentState) plan;
    agentHandler(context.state, instruction, plan);
    return plan.match!((SlonError e) => e.detail, (ref const Plan!AgentState value) {
        return persist(bytes, context, context.snapshot, value);
    });
}

private ulong execute(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    const bound = executionRoles(context);
    if (bound != 0)
        return bound;
    const ready = executionReady(context.snapshot, context.state.core,
            context.state.journal, context.state.journal.intentHash, context.slot);
    if (ready != SnapshotStatus.ok)
        return cast(ulong) ready;
    const profile = validateReadProfile(context.snapshot);
    if (profile != ReadActionStatus.ok)
        return cast(ulong) profile;
    ReadContext read = ReadContext(context.state.core, context.snapshot);
    Result!ReadCall result;
    prepareReadCall(context.capability, context.claim, read, result);
    return result.match!((SlonError e) => e.detail, (ref const ReadCall call) {
        ubyte[32][3] hashes;
        if (!sources(bytes, context, hashes, false))
            return cast(ulong) ReadActionStatus.hash;
        ReadOutput reply = void;
        const invoked = interpretReadCall(bytes, context.layout, call, reply);
        if (invoked != 0)
            return invoked;
        if (!sources(bytes, context, hashes, true))
            return cast(ulong) ReadActionStatus.postcondition;
        return complete(bytes, context, reply);
    });
}

ulong runReadActionInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    const loaded = load(bytes, context);
    if (loaded != 0)
        return loaded;
    if (!inventoryAddress(context))
        return ReadActionStatus.address;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return ReadActionStatus.clock;
    context.slot = number!8(clock[], 0);
    return context.command.opcode == 5 ? prepare(bytes, context) : execute(bytes, context);
}
