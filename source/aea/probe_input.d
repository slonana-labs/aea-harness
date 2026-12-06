/// Public durable list probing. No treasury, signer or writable account reaches the target.
module aea.probe_input;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.creation_policy : creationRent;
import aea.discovery;
import aea.executable;
import aea.hashing;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.persistence : sol_get_clock_sysvar;
import aea.probe;
import aea.probe_funding;
import aea.probe_record;
import aea.probe_state;
import aea.slonad;
import aea.state;

private enum ProbeOp : ubyte
{
    prepare,
    run,
    expire
}

private struct Context
{
    AccountLayout layout;
    Core core;
    DiscoveryState discovery;
    ProbeAttempt attempt;
    PdaSigner signer;
    ulong slot, maximumDebit, coreBalance, discoveryBalance, attemptBalance;
    ProbeOp op;
    ubyte dataIndex = 255;
}

private struct Reply
{
    const(ubyte)[] data;
}

private ulong read64(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ulong command(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected))
        return AttemptStatus.shape;
    const wire = selected.wire;
    if (selected.opcode != 4 || wire.length < 29)
        return AttemptStatus.shape;
    if (wire[1] != 1 || wire[28] > ProbeOp.expire)
        return AttemptStatus.shape;
    const size_t payload = wire[2] | (cast(size_t) wire[3] << 8);
    if (payload + 4 != wire.length)
        return AttemptStatus.shape;
    context.op = cast(ProbeOp) wire[28];
    const prepare = context.op == ProbeOp.prepare;
    if (wire.length != (prepare ? 37 : 29))
        return AttemptStatus.shape;
    if (read64(wire, 4) != context.core.revision || read64(wire, 12) != context.discovery.revision)
        return AttemptStatus.stale;
    if (read64(wire, 20) != (prepare ? 0 : context.attempt.revision))
        return AttemptStatus.stale;
    if (prepare)
        context.maximumDebit = read64(wire, 29);
    return variant(selected.variant, context.op, frame.count);
}

private ulong variant(ubyte value, ProbeOp op, size_t count) @safe pure nothrow @nogc
{
    switch (value)
    {
    case 0x32:
        return op == ProbeOp.prepare && count == 6 ? 0 : AttemptStatus.shape;
    case 0x35:
        return op == ProbeOp.prepare && count == 5 ? 0 : AttemptStatus.shape;
    case 0x33:
        return op == ProbeOp.run && count == 5 ? 0 : AttemptStatus.shape;
    case 0x36:
        return op == ProbeOp.run && count == 4 ? 0 : AttemptStatus.shape;
    case 0x34:
        return op == ProbeOp.expire && count == 3 ? 0 : AttemptStatus.shape;
    default:
        return value == 4 ? 0 : AttemptStatus.shape;
    }
}

private bool owned(const(ubyte)[] bytes, ref const Context context, size_t index)
@safe pure nothrow @nogc
{
    const at = context.layout.original.accounts[index].ownerOffset;
    return equalBytes(bytes[at .. at + 32], context.layout.program[]);
}

private ulong baseRoles(const(ubyte)[] bytes, ref const Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    if (frame.count < 3 || frame.count > 6)
        return AttemptStatus.binding;
    if (allZero(context.layout.program[]))
        return AttemptStatus.binding;
    foreach (i; 0 .. frame.count)
        if (frame.accounts[i].canonicalIndex != i)
            return AttemptStatus.binding;
    foreach (i; 0 .. 3)
    {
        ref const AccountView a = frame.accounts[i];
        if (a.executable || a.signer || a.writable != (i != 0))
            return AttemptStatus.binding;
    }
    if (!owned(bytes, context, 0) || !owned(bytes, context, 1))
        return AttemptStatus.binding;
    return 0;
}

private ulong load(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    const status = captureLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    const roles = baseRoles(bytes, context);
    if (roles != 0)
        return roles;
    ref const Frame frame = context.layout.original;
    ref const AccountView core = frame.accounts[0], discovery = frame.accounts[1], attempt = frame
        .accounts[2];
    if (decodeCore(bytes[core.dataOffset .. core.dataOffset + core.dataLength], context.core) != StateStatus
            .ok)
        return AttemptStatus.shape;
    if (!equalBytes(context.core.agent[], context.layout.keys[0][]))
        return AttemptStatus.binding;
    if (decodeDiscovery(bytes[discovery.dataOffset .. discovery.dataOffset + discovery.dataLength], context
            .discovery)
            != DiscoveryStatus.ok)
        return AttemptStatus.shape;
    if (!equalBytes(context.discovery.agent[], context.core.agent[]))
        return AttemptStatus.binding;
    context.coreBalance = read64(bytes, core.lamportsOffset);
    context.discoveryBalance = read64(bytes, discovery.lamportsOffset);
    context.attemptBalance = read64(bytes, attempt.lamportsOffset);
    if (attempt.dataLength != 0)
    {
        if (!owned(bytes, context, 2))
            return AttemptStatus.binding;
        if (decodeAttempt(bytes[attempt.dataOffset .. attempt.dataOffset + attempt.dataLength], context
                .attempt)
                != AttemptStatus.ok)
            return AttemptStatus.shape;
    }
    const decoded = command(bytes, context);
    if (decoded != 0)
        return decoded;
    return 0;
}

private ulong roles(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    if (context.op == ProbeOp.expire)
        return frame.count == 3 && owned(bytes, context, 2) ? 0 : AttemptStatus.binding;
    const prepare = context.op == ProbeOp.prepare;
    const size_t minimum = prepare ? 5 : 4;
    if (frame.count < minimum || frame.count > minimum + 1)
        return AttemptStatus.binding;
    context.dataIndex = frame.count == minimum + 1 ? cast(ubyte) minimum : 255;
    ref const AccountView target = frame.accounts[3];
    if (!target.executable || target.signer || target.writable)
        return AttemptStatus.binding;
    if (equalBytes(context.layout.keys[3][], context.layout.program[]))
        return AttemptStatus.binding;
    if (!prepare)
        return owned(bytes, context, 2) ? 0 : AttemptStatus.binding;
    ref const AccountView attempt = frame.accounts[2], payer = frame.accounts[4];
    if (attempt.dataLength != 0 || !allZero(bytes[attempt.ownerOffset .. attempt.ownerOffset + 32]))
        return AttemptStatus.binding;
    if (!payer.signer || !payer.writable || payer.executable || payer.dataLength != 0)
        return AttemptStatus.binding;
    return allZero(bytes[payer.ownerOffset .. payer.ownerOffset + 32]) ? 0 : AttemptStatus.binding;
}

private bool addresses(ref Context context) @system nothrow @nogc
{
    ubyte[16] discoveryDomain;
    static foreach (i, ch; "aea-h2-discovery")
        discoveryDomain[i] = ch;
    SolSeed[2] discoverySeeds;
    discoverySeeds[0] = SolSeed(discoveryDomain.ptr, 16);
    discoverySeeds[1] = SolSeed(context.core.agent.ptr, 32);
    ubyte[32] key;
    ubyte bump;
    if (sol_try_find_program_address(discoverySeeds.ptr, 2, context.layout.program.ptr, key.ptr, &bump) != 0)
        return false;
    if (!equalBytes(key[], context.layout.keys[1][]))
        return false;
    ref PdaSigner signer = context.signer;
    signer = PdaSigner.init;
    signer.accountIndex = 2;
    signer.count = 4;
    signer.lengths[0] = 16;
    signer.lengths[1] = 32;
    signer.lengths[2] = 8;
    signer.lengths[3] = 1;
    static foreach (i, ch; "aea-h2-probe")
        signer.seeds[0][i] = ch;
    signer.seeds[1] = context.core.agent;
    const nonce = context.op == ProbeOp.prepare ? context.discovery.probeSequence + 1 : context
        .attempt.nonce;
    put64(signer.seeds[2][], 0, nonce);
    SolSeed[3] seeds;
    foreach (i; 0 .. 3)
        seeds[i] = SolSeed(signer.seeds[i].ptr, signer.lengths[i]);
    if (sol_try_find_program_address(seeds.ptr, 3, context.layout.program.ptr, key.ptr, &bump) != 0)
        return false;
    signer.seeds[3][0] = bump;
    return equalBytes(key[], context.layout.keys[2][]);
}

private ulong fingerprint(const(ubyte)[] bytes, ref const Context context, ref CodeIdentity identity)
@system nothrow @nogc
{
    Result!ExecutableView view;
    inspectExecutable(bytes, 3, context.dataIndex, view);
    return view.match!((SlonError e) => e.detail, (ref const ExecutableView value) {
        Result!CodeIdentity pinned;
        pinExecutable(value, pinned);
        return pinned.match!((SlonError e) => e.detail, (ref const CodeIdentity code) {
            identity = code;
            return 0UL;
        });
    });
}

private bool sameCode(ref const CodeIdentity expected, ref const CodeIdentity observed)
@safe pure nothrow @nogc
{
    ubyte[192] first, second;
    if (encodeIdentity(expected, first[]) != ExecutableStatus.ok)
        return false;
    if (encodeIdentity(observed, second[]) != ExecutableStatus.ok)
        return false;
    return equalBytes(first[], second[]);
}

private bool protectedState(const(ubyte)[] bytes, ref const Context context, ref const Frame frame)
@safe pure nothrow @nogc
{
    ubyte[352] core;
    ubyte[512] discovery;
    if (encodeCore(context.core, core[]) != StateStatus.ok)
        return false;
    if (encodeDiscovery(context.discovery, discovery[]) != DiscoveryStatus.ok)
        return false;
    foreach (i; 0 .. 2)
    {
        ref const AccountView a = frame.accounts[i];
        if (!equalBytes(bytes[a.ownerOffset .. a.ownerOffset + 32], context.layout.program[]))
            return false;
        const balance = i == 0 ? context.coreBalance : context.discoveryBalance;
        if (read64(bytes, a.lamportsOffset) != balance)
            return false;
    }
    ref const AccountView c = frame.accounts[0], d = frame.accounts[1];
    if (c.dataLength != 352 || d.dataLength != 512)
        return false;
    if (!equalBytes(bytes[c.dataOffset .. c.dataOffset + 352], core[]))
        return false;
    return equalBytes(bytes[d.dataOffset .. d.dataOffset + 512], discovery[]);
}

private ulong commit(ubyte[] bytes, ref const Context context, ref const Plan!ProbeAttempt plan,
        ref const Reply reply) @system nothrow @nogc
{
    // Pure header/queue validation precedes all persistent writes.
    if (!effectsMatch(context, plan))
        return AttemptStatus.postcondition;
    DiscoveryState next;
    if (probeDiscovery(context.discovery, plan.state, next) != AttemptStatus.ok)
        return AttemptStatus.postcondition;
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return AttemptStatus.postcondition;
    if (!protectedState(bytes, context, frame))
        return AttemptStatus.postcondition;
    ref const AccountView account = frame.accounts[2];
    if (account.dataLength != attemptBytes)
        return AttemptStatus.postcondition;
    if (!equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], context.layout.program[]))
        return AttemptStatus.postcondition;
    if (context.op != ProbeOp.prepare)
    {
        ubyte[1536] old = void;
        if (encodeAttempt(context.attempt, null, old[]) != AttemptStatus.ok)
            return AttemptStatus.postcondition;
        if (!equalBytes(bytes[account.dataOffset .. account.dataOffset + attemptBytes], old[]))
            return AttemptStatus.postcondition;
    }
    const balance = context.attemptBalance + (context.op == ProbeOp.prepare ? plan.state.debit : 0);
    if (read64(bytes, account.lamportsOffset) != balance)
        return AttemptStatus.postcondition;
    ubyte[512] discovery;
    if (encodeDiscovery(next, discovery[]) != DiscoveryStatus.ok)
        return AttemptStatus.postcondition;
    const written = encodeAttempt(plan.state, reply.data, bytes[account.dataOffset .. account
            .dataOffset + attemptBytes]);
    if (written != AttemptStatus.ok)
        return written;
    const offset = frame.accounts[1].dataOffset;
    copyBytes(discovery[], bytes[offset .. offset + 512]);
    return 0;
}

private bool effectsMatch(ref const Context context, ref const Plan!ProbeAttempt plan)
@safe pure nothrow @nogc
{
    const preparing = context.op == ProbeOp.prepare;
    const size_t offset = preparing ? 1 : 0;
    if (plan.effectCount != offset + 2)
        return false;
    if (preparing && plan.effects[0] != Fx(FxTag.provisionAccount, 2, plan.state.debit))
        return false;
    const expected = preparing ? Fx(FxTag.persistProbe, 1, 0) : Fx(FxTag.persistProbe, 2, 1);
    if (plan.effects[offset] != expected)
        return false;
    return plan.effects[offset + 1] == Fx(FxTag.persistDiscovery,
            context.discovery.revision + 1, context.discovery.revision);
}

private ulong prepare(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    BeginProbe observed;
    auto status = fingerprint(bytes, context, observed.code);
    if (status != 0)
        return status;
    ubyte[24] rent;
    if (sol_get_rent_sysvar(rent.ptr) != 0)
        return AttemptStatus.observation;
    if (read64(rent[], 8) != 0x4000000000000000UL)
        return AttemptStatus.observation;
    if (!creationRent(attemptBytes, read64(rent[], 0), observed.rent))
        return AttemptStatus.budget;
    observed.slot = context.slot;
    observed.payer = context.layout.keys[4];
    observed.maximumDebit = context.maximumDebit;
    observed.balance = read64(bytes, context.layout.original.accounts[2].lamportsOffset);
    observed.payerBalance = read64(bytes, context.layout.original.accounts[4].lamportsOffset);
    Result!(Plan!ProbeAttempt) result;
    beginProbe(context.core, context.discovery, observed, result);
    return result.match!((SlonError e) => e.detail, (ref const Plan!ProbeAttempt plan) {
        if (!effectsMatch(context, plan))
            return cast(ulong) AttemptStatus.postcondition;
        ProbeFunding funding;
        funding.signer = context.signer;
        funding.program = context.layout.program;
        funding.debit = plan.state.debit;
        funding.balance = observed.balance;
        funding.payerBalance = observed.payerBalance;
        const status = fundProbe(bytes, context.layout, funding);
        if (status != 0)
            return status;
        Reply empty;
        return commit(bytes, context, plan, empty);
    });
}

private bool responseDigest(ref const ProbeAttempt attempt, const(ubyte)[] bytes, ref ubyte[32] digest)
@system nothrow @nogc
{
    ubyte[128] prefix;
    static foreach (i, ch; "AEA-H2-PROBE1")
        prefix[i] = ch;
    copyBytes(attempt.agent[], prefix[16 .. 48]);
    put64(prefix[], 48, attempt.nonce);
    copyBytes(attempt.code.program[], prefix[64 .. 96]);
    copyBytes(attempt.code.digest[], prefix[96 .. 128]);
    HashInput input = HashInput(prefix[], bytes, null);
    return hashParts(input, digest);
}

private ulong finish(ubyte[] bytes, ref const Context context, ref const ProbeObservation observed,
        ref const Reply reply) @system nothrow @nogc
{
    Result!(Plan!ProbeAttempt) result;
    finishProbe(context.core, context.discovery, context.attempt, observed, result);
    return result.match!((SlonError e) => e.detail, (ref const Plan!ProbeAttempt plan) {
        return commit(bytes, context, plan, reply);
    });
}

private ulong run(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    const allowed = canRunProbe(context.core, context.discovery, context.attempt, context.slot);
    if (allowed != AttemptStatus.ok)
        return allowed;
    CodeIdentity current;
    auto status = fingerprint(bytes, context, current);
    if (status != 0)
        return status;
    if (!sameCode(context.attempt.code, current))
        return AttemptStatus.stale;
    ProbeRequest request;
    request.program = context.attempt.code.program;
    request.owner = context.attempt.code.loader;
    request.targetIndex = 3;
    Result!ProbeCall call;
    prepareProbe(request, call);
    return call.match!((SlonError e) => e.detail, (ref const ProbeCall value) {
        ProbeOutput reply = void;
        reply.receipt = ProbeReceipt.init;
        const invoked = interpretProbe(bytes, context.layout, value, reply);
        if (invoked != 0 && (invoked < ProbeStatus.empty || invoked > ProbeStatus.producer))
            return invoked;
        if (!reply.receipt.invoked || reply.receipt.calleeCode != 0)
            return cast(ulong) AttemptStatus.postcondition;
        CodeIdentity after;
        const pinned = fingerprint(bytes, context, after);
        if (pinned != 0)
            return pinned;
        if (!sameCode(context.attempt.code, after))
            return cast(ulong) AttemptStatus.stale;
        ProbeObservation observed;
        observed.slot = context.slot;
        observed.transportCode = invoked;
        observed.length = reply.receipt.length;
        if (invoked == 0 && !responseDigest(context.attempt, reply.data[0 .. observed.length], observed
            .responseHash))
            return cast(ulong) AttemptStatus.observation;
        const payload = Reply(reply.data[0 .. observed.length]);
        return finish(bytes, context, observed, payload);
    });
}

ulong runProbeInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    context.core = Core.init;
    context.discovery = DiscoveryState.init;
    context.attempt = ProbeAttempt.init;
    context.signer = PdaSigner.init;
    context.dataIndex = 255;
    context.maximumDebit = 0;
    auto status = load(bytes, context);
    if (status == 0)
        status = roles(bytes, context);
    if (status != 0)
        return status;
    if (!addresses(context))
        return AttemptStatus.address;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return AttemptStatus.observation;
    context.slot = read64(clock[], 0);
    if (context.op > ProbeOp.expire)
        return AttemptStatus.shape;
    final switch (context.op)
    {
    case ProbeOp.prepare:
        return prepare(bytes, context);
    case ProbeOp.run:
        return run(bytes, context);
    case ProbeOp.expire:
        ProbeObservation observation;
        observation.slot = context.slot;
        observation.timeout = true;
        Reply empty;
        return finish(bytes, context, observation, empty);
    }
}
