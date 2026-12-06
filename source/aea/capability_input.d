/// Fund immutable typed inventory records from authenticated list/detail evidence.
module aea.capability_input;

import aea.account_layout;
import aea.bytes;
import aea.capability;
import aea.capability_hash;
import aea.capability_record;
import aea.cpi;
import aea.creation : sol_try_find_program_address, sol_get_rent_sysvar;
import aea.creation_policy : creationRent;
import aea.descriptor;
import aea.hashing;
import aea.json;
import aea.loader;
import aea.mcp : CommandView, commandView;
import aea.persistence : sol_get_clock_sysvar;
import aea.probe_funding;
import aea.probe_hash;
import aea.probe_record;
import aea.probe_state;
import aea.slonad;
import aea.state;

private struct Context
{
    AccountLayout layout;
    Core core;
    ProbeAttempt parent, detail;
    PdaSigner signer;
    ubyte[32][3] originals;
    ulong[3] balances;
    ulong slot, maximumDebit;
}

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private bool owner(const(ubyte)[] bytes, ref const Context context, size_t index, bool system)
@safe pure nothrow @nogc
{
    const at = context.layout.original.accounts[index].ownerOffset;
    return system ? allZero(bytes[at .. at + 32]) : equalBytes(bytes[at .. at + 32], context.layout
            .program[]);
}

private ulong roles(const(ubyte)[] bytes, ref const Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    if (frame.count != 5 || allZero(context.layout.program[]))
        return CapabilityStatus.binding;
    foreach (i; 0 .. frame.count)
    {
        ref const AccountView account = frame.accounts[i];
        if (account.canonicalIndex != i || account.executable)
            return CapabilityStatus.binding;
        if (account.signer != (i == 4) || account.writable != (i == 2 || i == 4))
            return CapabilityStatus.binding;
        const system = i == 2 || i == 4;
        if (!owner(bytes, context, i, system))
            return CapabilityStatus.binding;
        if (system && account.dataLength != 0)
            return CapabilityStatus.binding;
    }
    return 0;
}

private ulong command(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView selected;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], selected))
        return CapabilityStatus.shape;
    const wire = selected.wire;
    if (selected.opcode != 0x3c || wire.length != 36)
        return CapabilityStatus.shape;
    if (wire[1] != 1 || wire[2] != 32 || wire[3] != 0)
        return CapabilityStatus.shape;
    if (number(wire, 4) != context.core.revision || number(wire, 12) != context.parent.revision)
        return CapabilityStatus.binding;
    if (number(wire, 20) != context.detail.revision)
        return CapabilityStatus.binding;
    context.maximumDebit = number(wire, 28);
    return 0;
}

private ulong load(const(ubyte)[] bytes, ref Context context) @safe pure nothrow @nogc
{
    const captured = captureLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (captured != DecodeStatus.ok)
        return cast(ulong) captured;
    const bound = roles(bytes, context);
    if (bound != 0)
        return bound;
    ref const Frame frame = context.layout.original;
    ref const AccountView c = frame.accounts[0], p = frame.accounts[1], d = frame.accounts[3];
    if (decodeCore(bytes[c.dataOffset .. c.dataOffset + c.dataLength], context.core) != StateStatus
            .ok)
        return CapabilityStatus.shape;
    if (!equalBytes(context.core.agent[], context.layout.keys[0][]))
        return CapabilityStatus.binding;
    if (decodeAttempt(bytes[p.dataOffset .. p.dataOffset + p.dataLength], context.parent) != AttemptStatus
            .ok)
        return CapabilityStatus.shape;
    if (decodeAttempt(bytes[d.dataOffset .. d.dataOffset + d.dataLength], context.detail) != AttemptStatus
            .ok)
        return CapabilityStatus.shape;
    return command(bytes, context);
}

private bool derive(string domain)(ref Context context, size_t index, bool detail)
@system nothrow @nogc
{
    ubyte[16] prefix;
    static foreach (i, ch; domain)
        prefix[i] = ch;
    ubyte[9] sequence;
    static foreach (i; 0 .. 8)
        sequence[i] = cast(ubyte)(context.parent.nonce >> (8 * i));
    sequence[8] = context.detail.opcode;
    const size_t length = detail ? 9 : 8;
    SolSeed[3] seeds;
    seeds[0] = SolSeed(prefix.ptr, 16);
    seeds[1] = SolSeed(context.core.agent.ptr, 32);
    seeds[2] = SolSeed(sequence.ptr, length);
    ubyte[32] key;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, 3, context.layout.program.ptr, key.ptr, &bump) != 0)
        return false;
    if (!equalBytes(key[], context.layout.keys[index][]))
        return false;
    if (index == 2)
    {
        context.signer = PdaSigner.init;
        context.signer.accountIndex = 2;
        context.signer.count = 4;
        context.signer.lengths = [16, 32, 9, 1];
        copyBytes(prefix[], context.signer.seeds[0][]);
        context.signer.seeds[1] = context.core.agent;
        copyBytes(sequence[], context.signer.seeds[2][]);
        context.signer.seeds[3][0] = bump;
    }
    return true;
}

private bool replyBound(const(ubyte)[] bytes, ref const AccountView account, ref const ProbeAttempt attempt)
@system nothrow @nogc
{
    ubyte[32] digest;
    const raw = bytes[account.dataOffset + 512 .. account.dataOffset + 512 + attempt.responseLength];
    return probeResponseHash(attempt, raw, digest) && equalBytes(digest[], attempt.responseHash[]);
}

private bool originals(const(ubyte)[] bytes, ref Context context) @system nothrow @nogc
{
    foreach (i, index; [0, 1, 3])
    {
        ref const AccountView account = context.layout.original.accounts[index];
        const input = HashInput(null, bytes[account.dataOffset .. account.dataOffset + account
                .dataLength], null);
        if (!hashParts(input, context.originals[i]))
            return false;
        context.balances[i] = number(bytes, account.lamportsOffset);
    }
    return true;
}

private bool preserved(const(ubyte)[] bytes, ref const Context context, ref const Frame frame)
@system nothrow @nogc
{
    foreach (i, index; [0, 1, 3])
    {
        ref const AccountView account = frame.accounts[index];
        if (!equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], context.layout
                .program[]))
            return false;
        if (number(bytes, account.lamportsOffset) != context.balances[i])
            return false;
        const input = HashInput(null, bytes[account.dataOffset .. account.dataOffset + account
                .dataLength], null);
        ubyte[32] digest;
        if (!hashParts(input, digest) || !equalBytes(digest[], context.originals[i][]))
            return false;
    }
    return true;
}

private void choose(const(ubyte)[] bytes, ref const Context context, ref Result!DetailReference output)
@safe pure nothrow @nogc
{
    const at = context.layout.original.accounts[1].dataOffset + 512;
    Result!JsonView parsed;
    parseJson(bytes[at .. at + context.parent.responseLength], parsed);
    parsed.match!((SlonError e) { fail(e, output); }, (ref const JsonView view) {
        selectDetail(view, context.detail.ordinal, output);
    });
}

private bool singleTool(ref const JsonView view) @safe pure nothrow @nogc
{
    size_t index;
    if (member!"tools"(view, 0, index) != JsonStatus.ok)
        return false;
    JsonNode array, element;
    if (!view.node(index, array) || array.kind != JsonKind.array)
        return false;
    return view.node(index + 1, element) && element.kind == JsonKind.object && element.next == array
        .next;
}

private void claims(const(ubyte)[] bytes, ref const Context context, ref Result!ToolClaim output)
@safe pure nothrow @nogc
{
    const at = context.layout.original.accounts[3].dataOffset + 512;
    Result!JsonView parsed;
    parseJson(bytes[at .. at + context.detail.responseLength], parsed);
    parsed.match!((SlonError e) { fail(e, output); }, (ref const JsonView view) {
        if (!singleTool(view))
            fail(ErrKind.badState, CapabilityStatus.identity, output);
        else
            normalizeTool(view, 0, output);
    });
}

private ulong commit(ubyte[] bytes, ref const Context context, ref const Plan!CapabilityMeta plan,
        ref const ToolClaim claim) @system nothrow @nogc
{
    if (plan.effectCount != 2 || plan.effects[0] != Fx(FxTag.provisionAccount, 2, plan.state.debit))
        return CapabilityStatus.postcondition;
    if (plan.effects[1] != Fx(FxTag.persistCapability, 1, 0))
        return CapabilityStatus.postcondition;
    ProbeFunding funding;
    funding.signer = context.signer;
    funding.program = context.layout.program;
    funding.debit = plan.state.debit;
    funding.balance = number(bytes, context.layout.original.accounts[2].lamportsOffset);
    funding.payerBalance = number(bytes, context.layout.original.accounts[4].lamportsOffset);
    const funded = fundProbe(bytes, context.layout, funding);
    if (funded != 0)
        return funded;
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return CapabilityStatus.postcondition;
    if (!preserved(bytes, context, frame))
        return CapabilityStatus.postcondition;
    const at = frame.accounts[2].dataOffset;
    return encodeCapability(plan.state, claim, bytes[at .. at + capabilityBytes]);
}

private ulong prepare(ubyte[] bytes, ref const Context context, ref const ToolClaim claim,
        ref const ClaimAssessment assessment) @system nothrow @nogc
{
    AdmissionInput observed;
    observed.listAccount = context.layout.keys[1];
    observed.detailAccount = context.layout.keys[3];
    observed.payer = context.layout.keys[4];
    observed.slot = context.slot;
    observed.maximumDebit = context.maximumDebit;
    observed.assessment = assessment;
    if (!claimDigest(claim, observed.schema))
        return CapabilityStatus.hash;
    const identity = CapabilityIdentity(context.core.agent, context.detail.code.program,
            context.detail.code.digest, observed.schema);
    if (!capabilityDigest(identity, claim, observed.id))
        return CapabilityStatus.hash;
    ubyte[24] rent;
    if (sol_get_rent_sysvar(rent.ptr) != 0 || number(rent[], 8) != 0x4000000000000000UL)
        return CapabilityStatus.budget;
    if (!creationRent(capabilityBytes, number(rent[], 0), observed.rent))
        return CapabilityStatus.budget;
    observed.balance = number(bytes, context.layout.original.accounts[2].lamportsOffset);
    observed.payerBalance = number(bytes, context.layout.original.accounts[4].lamportsOffset);
    Result!(Plan!CapabilityMeta) result;
    admitCapability(context.core, context.parent, context.detail, observed, result);
    return result.match!((SlonError e) => e.detail, (ref const Plan!CapabilityMeta plan) {
        return commit(bytes, context, plan, claim);
    });
}

private ulong selectedClaim(ubyte[] bytes, ref const Context context, ref const DetailReference reference)
@system nothrow @nogc
{
    if (reference.opcode != context.detail.opcode)
        return CapabilityStatus.identity;
    Result!ToolClaim parsed;
    claims(bytes, context, parsed);
    return parsed.match!((SlonError e) => e.detail, (ref const ToolClaim claim) {
        Result!ClaimAssessment assessment;
        assessClaim(reference, claim, assessment);
        return assessment.match!((SlonError e) => e.detail, (ref const ClaimAssessment value) {
            return prepare(bytes, context, claim, value);
        });
    });
}

ulong runCapabilityInstruction(ubyte[] bytes) @system nothrow @nogc
{
    Context context = void;
    const loaded = load(bytes, context);
    if (loaded != 0)
        return loaded;
    if (!derive!"aea-h2-probe"(context, 1, false) || !derive!"aea-h2-detail"(context, 3, true))
        return CapabilityStatus.address;
    if (!derive!"aea-h2-cap"(context, 2, true))
        return CapabilityStatus.address;
    if (!replyBound(bytes, context.layout.original.accounts[1], context.parent))
        return CapabilityStatus.hash;
    if (!replyBound(bytes, context.layout.original.accounts[3], context.detail))
        return CapabilityStatus.hash;
    if (!originals(bytes, context))
        return CapabilityStatus.hash;
    ubyte[40] clock;
    if (sol_get_clock_sysvar(clock.ptr) != 0)
        return CapabilityStatus.policy;
    context.slot = number(clock[], 0);
    Result!DetailReference reference;
    choose(bytes, context, reference);
    return reference.match!((SlonError e) => e.detail, (ref const DetailReference value) {
        return selectedClaim(bytes, context, value);
    });
}
