/// Public durable list probing. No treasury, signer or writable account reaches the target.
module aea.probe_input;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.creation_policy : creationRent;
import aea.discovery;
import aea.detail_state;
import aea.descriptor;
import aea.executable;
import aea.executable_rejection;
import aea.probe_hash;
import aea.loader;
import aea.json;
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
    expire,
    prepareDetail,
    runDetail,
    expireDetail
}

private struct Context
{
    AccountLayout layout;
    Core core;
    DiscoveryState discovery;
    ProbeAttempt attempt;
    ProbeAttempt parent;
    PdaSigner signer;
    ulong slot, maximumDebit, coreBalance, discoveryBalance, attemptBalance;
    ProbeOp op;
    ubyte dataIndex = 255;
    ubyte ordinal, selectedOpcode;
}

private bool detailing(ProbeOp op) @safe pure nothrow @nogc
{
    return op >= ProbeOp.prepareDetail;
}

private bool preparing(ProbeOp op) @safe pure nothrow @nogc
{
    return op == ProbeOp.prepare || op == ProbeOp.prepareDetail;
}

private bool expiring(ProbeOp op) @safe pure nothrow @nogc
{
    return op == ProbeOp.expire || op == ProbeOp.expireDetail;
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
    if (wire[1] != 1 || wire[28] > ProbeOp.expireDetail)
        return AttemptStatus.shape;
    const size_t payload = wire[2] | (cast(size_t) wire[3] << 8);
    if (payload + 4 != wire.length)
        return AttemptStatus.shape;
    context.op = cast(ProbeOp) wire[28];
    const prepare = preparing(context.op);
    const expectedLength = prepare ? (detailing(context.op) ? 38 : 37) : 29;
    if (wire.length != expectedLength)
        return AttemptStatus.shape;
    const sourceRevision = detailing(context.op) ? context.parent.revision : context.discovery
        .revision;
    if (read64(wire, 4) != context.core.revision || read64(wire, 12) != sourceRevision)
        return AttemptStatus.stale;
    if (read64(wire, 20) != (prepare ? 0 : context.attempt.revision))
        return AttemptStatus.stale;
    if (prepare)
        context.maximumDebit = read64(wire, 29);
    if (context.op == ProbeOp.prepareDetail)
        context.ordinal = wire[37];
    return variant(selected.variant, context.op, frame.count);
}

private ulong variant(ubyte value, ProbeOp op, size_t count) @safe pure nothrow @nogc
{
    switch (value)
    {
    case 0x32:
        return matchingVariant(op, count, ProbeOp.prepare, 6);
    case 0x35:
        return matchingVariant(op, count, ProbeOp.prepare, 5);
    case 0x33:
        return matchingVariant(op, count, ProbeOp.run, 5);
    case 0x36:
        return matchingVariant(op, count, ProbeOp.run, 4);
    case 0x34:
        return matchingVariant(op, count, ProbeOp.expire, 3);
    case 0x37:
        return matchingVariant(op, count, ProbeOp.prepareDetail, 6);
    case 0x38:
        return matchingVariant(op, count, ProbeOp.runDetail, 5);
    case 0x39:
        return matchingVariant(op, count, ProbeOp.expireDetail, 3);
    case 0x3a:
        return matchingVariant(op, count, ProbeOp.prepareDetail, 5);
    case 0x3b:
        return matchingVariant(op, count, ProbeOp.runDetail, 4);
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

private ulong matchingVariant(ProbeOp op, size_t count, ProbeOp expected, size_t roles)
@safe pure nothrow @nogc
{
    return op == expected && count == roles ? 0 : AttemptStatus.shape;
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
        const writable = i == 2 || (i == 1 && !detailing(context.op));
        if (a.executable || a.signer || a.writable != writable)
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
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected))
        return AttemptStatus.shape;
    if (selected.wire.length < 29 || selected.wire[28] > ProbeOp.expireDetail)
        return AttemptStatus.shape;
    context.op = cast(ProbeOp) selected.wire[28];
    const roles = baseRoles(bytes, context);
    if (roles != 0)
        return roles;
    ref const AccountView core = frame.accounts[0], discovery = frame.accounts[1], attempt = frame
        .accounts[2];
    if (decodeCore(bytes[core.dataOffset .. core.dataOffset + core.dataLength], context.core) != StateStatus
            .ok)
        return AttemptStatus.shape;
    if (!equalBytes(context.core.agent[], context.layout.keys[0][]))
        return AttemptStatus.binding;
    const sourceStatus = loadSource(bytes, context);
    if (sourceStatus != 0)
        return sourceStatus;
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

private ulong loadSource(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const AccountView account = context.layout.original.accounts[1];
    const data = bytes[account.dataOffset .. account.dataOffset + account.dataLength];
    if (detailing(context.op))
    {
        if (decodeAttempt(data, context.parent) != AttemptStatus.ok)
            return AttemptStatus.shape;
        return equalBytes(context.parent.agent[], context.core.agent[]) ? 0 : AttemptStatus.binding;
    }
    if (decodeDiscovery(data, context.discovery) != DiscoveryStatus.ok)
        return AttemptStatus.shape;
    return equalBytes(context.discovery.agent[], context.core.agent[]) ? 0 : AttemptStatus.binding;
}

private ulong roles(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    if (expiring(context.op))
        return frame.count == 3 && owned(bytes, context, 2) ? 0 : AttemptStatus.binding;
    const prepare = preparing(context.op);
    const size_t minimum = prepare ? 5 : 4;
    if (frame.count < minimum || frame.count > minimum + 1)
        return AttemptStatus.binding;
    context.dataIndex = frame.count == minimum + 1 ? cast(ubyte) minimum : 255;
    ref const AccountView target = frame.accounts[3];
    if (target.signer || target.writable)
        return AttemptStatus.binding;
    if (context.op != ProbeOp.prepare)
    {
        if (!target.executable || equalBytes(context.layout.keys[3][], context.layout.program[]))
            return AttemptStatus.binding;
    }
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
    if (!sourceAddress(context))
        return false;
    ubyte[32] key;
    ubyte bump;
    ref PdaSigner signer = context.signer;
    signer = PdaSigner.init;
    signer.accountIndex = 2;
    signer.count = 4;
    signer.lengths[0] = 16;
    signer.lengths[1] = 32;
    signer.lengths[2] = detailing(context.op) ? 9 : 8;
    signer.lengths[3] = 1;
    if (detailing(context.op))
    {
        static foreach (i, ch; "aea-h2-detail")
            signer.seeds[0][i] = ch;
        signer.seeds[2][8] = context.selectedOpcode;
    }
    else
    {
        static foreach (i, ch; "aea-h2-probe")
            signer.seeds[0][i] = ch;
    }
    signer.seeds[1] = context.core.agent;
    const nonce = detailing(context.op) ? context.parent.nonce : preparing(context.op) ? context
        .discovery.probeSequence + 1 : context.attempt.nonce;
    put64(signer.seeds[2][], 0, nonce);
    SolSeed[3] seeds;
    foreach (i; 0 .. 3)
        seeds[i] = SolSeed(signer.seeds[i].ptr, signer.lengths[i]);
    if (sol_try_find_program_address(seeds.ptr, 3, context.layout.program.ptr, key.ptr, &bump) != 0)
        return false;
    signer.seeds[3][0] = bump;
    return equalBytes(key[], context.layout.keys[2][]);
}

private bool sourceAddress(ref const Context context) @system nothrow @nogc
{
    ubyte[16] domain;
    if (detailing(context.op))
    {
        static foreach (i, ch; "aea-h2-probe")
            domain[i] = ch;
    }
    else
    {
        static foreach (i, ch; "aea-h2-discovery")
            domain[i] = ch;
    }
    ubyte[8] nonce;
    put64(nonce[], 0, context.parent.nonce);
    SolSeed[3] seeds;
    seeds[0] = SolSeed(domain.ptr, 16);
    seeds[1] = SolSeed(context.core.agent.ptr, 32);
    seeds[2] = SolSeed(nonce.ptr, 8);
    ubyte[32] key;
    ubyte bump;
    const count = detailing(context.op) ? 3 : 2;
    if (sol_try_find_program_address(seeds.ptr, count, context.layout.program.ptr, key.ptr, &bump) != 0)
        return false;
    return equalBytes(key[], context.layout.keys[1][]);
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
@system nothrow @nogc
{
    ubyte[352] core;
    ubyte[512] discovery;
    if (encodeCore(context.core, core[]) != StateStatus.ok)
        return false;
    if (!detailing(context.op) && encodeDiscovery(context.discovery, discovery[]) != DiscoveryStatus
            .ok)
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
    if (c.dataLength != 352)
        return false;
    if (!equalBytes(bytes[c.dataOffset .. c.dataOffset + 352], core[]))
        return false;
    if (detailing(context.op))
        return protectedParent(bytes, context, d);
    if (d.dataLength != 512)
        return false;
    return equalBytes(bytes[d.dataOffset .. d.dataOffset + 512], discovery[]);
}

private bool protectedParent(const(ubyte)[] bytes, ref const Context context, ref const AccountView account)
@system nothrow @nogc
{
    if (account.dataLength != attemptBytes)
        return false;
    const data = bytes[account.dataOffset .. account.dataOffset + attemptBytes];
    const reply = data[512 .. 512 + context.parent.responseLength];
    ubyte[1536] canonical = void;
    if (encodeAttempt(context.parent, reply, canonical[]) != AttemptStatus.ok)
        return false;
    if (!equalBytes(canonical[], data))
        return false;
    ubyte[32] digest;
    return probeResponseHash(context.parent, reply, digest) && equalBytes(digest[], context.parent
            .responseHash[]);
}

private ulong commit(ubyte[] bytes, ref const Context context, ref const Plan!ProbeAttempt plan,
        ref const Reply reply) @system nothrow @nogc
{
    // Pure header/queue validation precedes all persistent writes.
    if (!effectsMatch(context, plan))
        return AttemptStatus.postcondition;
    DiscoveryState next;
    if (!detailing(context.op) && probeDiscovery(context.discovery, plan.state, next) != AttemptStatus
            .ok)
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
    if (!preparing(context.op))
    {
        ubyte[1536] old = void;
        if (encodeAttempt(context.attempt, null, old[]) != AttemptStatus.ok)
            return AttemptStatus.postcondition;
        if (!equalBytes(bytes[account.dataOffset .. account.dataOffset + attemptBytes], old[]))
            return AttemptStatus.postcondition;
    }
    const balance = context.attemptBalance + (preparing(context.op) ? plan.state.debit : 0);
    if (read64(bytes, account.lamportsOffset) != balance)
        return AttemptStatus.postcondition;
    ubyte[512] discovery;
    if (!detailing(context.op) && encodeDiscovery(next, discovery[]) != DiscoveryStatus.ok)
        return AttemptStatus.postcondition;
    const written = encodeAttempt(plan.state, reply.data, bytes[account.dataOffset .. account
            .dataOffset + attemptBytes]);
    if (written != AttemptStatus.ok)
        return written;
    if (!detailing(context.op))
    {
        const offset = frame.accounts[1].dataOffset;
        copyBytes(discovery[], bytes[offset .. offset + 512]);
    }
    return 0;
}

private bool effectsMatch(ref const Context context, ref const Plan!ProbeAttempt plan)
@safe pure nothrow @nogc
{
    const isPreparation = preparing(context.op);
    const size_t offset = isPreparation ? 1 : 0;
    if (plan.effectCount != offset + (detailing(context.op) ? 1 : 2))
        return false;
    if (isPreparation && plan.effects[0] != Fx(FxTag.provisionAccount, 2, plan.state.debit))
        return false;
    const expected = isPreparation ? Fx(FxTag.persistProbe, 1, 0) : Fx(FxTag.persistProbe, 2, 1);
    if (plan.effects[offset] != expected)
        return false;
    if (detailing(context.op))
        return true;
    return plan.effects[offset + 1] == Fx(FxTag.persistDiscovery,
            context.discovery.revision + 1, context.discovery.revision);
}

private ulong prepare(ubyte[] bytes, ref Context context) @system nothrow @nogc
{
    BeginProbe observed;
    auto status = observeTarget(bytes, context, observed);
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
    if (detailing(context.op))
    {
        const detail = BeginDetail(observed, context.ordinal, context.selectedOpcode);
        beginDetail(context.core, context.parent, detail, result);
    }
    else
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
        if (observed.rejection && !unchangedRejection(bytes, context, observed))
            return cast(ulong) AttemptStatus.postcondition;
        Reply empty;
        return commit(bytes, context, plan, empty);
    });
}

private ulong observeTarget(const(ubyte)[] bytes, ref const Context context, ref BeginProbe observed)
@system nothrow @nogc
{
    const status = fingerprint(bytes, context, observed.code);
    const self = equalBytes(context.layout.keys[3][], context.layout.program[]);
    if (status == 0 && !self)
        return 0;
    if (context.op != ProbeOp.prepare || status == ExecutableStatus.hash)
        return status;
    Result!RejectedExecutable rejected;
    const roles = RejectionRoles(context.layout.program, 3, context.dataIndex);
    observeRejectedExecutable(bytes, context.layout.original, roles, rejected);
    return rejected.match!((SlonError e) => e.detail, (ref const RejectedExecutable value) {
        observed.code = value.code;
        observed.rejection = value.reason;
        return 0UL;
    });
}

private bool unchangedRejection(const(ubyte)[] bytes, ref const Context context, ref const BeginProbe observed)
@system nothrow @nogc
{
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return false;
    Result!RejectedExecutable rejected;
    const roles = RejectionRoles(context.layout.program, 3, context.dataIndex);
    observeRejectedExecutable(bytes, frame, roles, rejected);
    return rejected.match!((SlonError _) => false, (ref const RejectedExecutable value) {
        return value.reason == observed.rejection && value.code == observed.code;
    });
}

private ulong finish(ubyte[] bytes, ref const Context context, ref const ProbeObservation observed,
        ref const Reply reply) @system nothrow @nogc
{
    Result!(Plan!ProbeAttempt) result;
    if (detailing(context.op))
        finishDetail(context.core, context.parent, context.attempt, observed, result);
    else
        finishProbe(context.core, context.discovery, context.attempt, observed, result);
    return result.match!((SlonError e) => e.detail, (ref const Plan!ProbeAttempt plan) {
        return commit(bytes, context, plan, reply);
    });
}

private ulong run(ubyte[] bytes, ref const Context context) @system nothrow @nogc
{
    const allowed = detailing(context.op) ? canRunDetail(context.core, context.parent, context
            .attempt, context.slot) : canRunProbe(context.core, context.discovery, context.attempt, context
            .slot);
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
    request.method = context.attempt.method == 1 ? ProbeMethod.detail : ProbeMethod.list;
    request.opcode = context.attempt.opcode;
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
        if (invoked == 0 && !probeResponseHash(context.attempt, reply.data[0 .. observed.length], observed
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
    resetAttempt(context.attempt);
    resetAttempt(context.parent);
    context.signer = PdaSigner.init;
    context.dataIndex = 255;
    context.maximumDebit = 0;
    auto status = load(bytes, context);
    if (status == 0)
        status = roles(bytes, context);
    if (status != 0)
        return status;
    if (detailing(context.op))
    {
        status = selectParent(bytes, context);
        if (status != 0)
            return status;
    }
    if (!addresses(context))
        return AttemptStatus.address;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return AttemptStatus.observation;
    context.slot = read64(clock[], 0);
    if (context.op > ProbeOp.expireDetail)
        return AttemptStatus.shape;
    final switch (context.op)
    {
    case ProbeOp.prepare:
    case ProbeOp.prepareDetail:
        return prepare(bytes, context);
    case ProbeOp.run:
    case ProbeOp.runDetail:
        return run(bytes, context);
    case ProbeOp.expire:
    case ProbeOp.expireDetail:
        ProbeObservation observation;
        observation.slot = context.slot;
        observation.timeout = true;
        Reply empty;
        return finish(bytes, context, observation, empty);
    }
}

pragma(inline, false)
private void resetAttempt(ref ProbeAttempt value) @safe pure nothrow @nogc
{
    value = ProbeAttempt.init;
}

private ulong selectParent(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    ref const ProbeAttempt parent = context.parent;
    if (parent.method != 0 || parent.phase != AttemptPhase.observed)
        return AttemptStatus.shape;
    ref const AccountView account = context.layout.original.accounts[1];
    if (!protectedParent(bytes, context, account))
        return AttemptStatus.binding;
    if (!preparing(context.op))
    {
        context.selectedOpcode = context.attempt.opcode;
        return 0;
    }
    Result!JsonView parsed;
    parseJson(bytes[account.dataOffset + 512 .. account.dataOffset + 512 + parent.responseLength], parsed);
    return parsed.match!((SlonError e) => e.detail, (ref const JsonView view) {
        Result!DetailReference selected;
        selectDetail(view, context.ordinal, selected);
        return selected.match!((SlonError e) => e.detail, (ref const DetailReference reference) {
            context.selectedOpcode = reference.opcode;
            return 0UL;
        });
    });
}
