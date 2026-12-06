/// Typed inventory admission. Observed authority claims never become signer grants.
module aea.capability;

import aea.bytes;
import aea.descriptor;
import aea.executable;
import aea.probe_state;
import aea.slonad;
import aea.state;

@safe pure nothrow @nogc:

enum size_t capabilityBytes = 1536;

enum CapabilityStatus : ulong
{
    ok,
    shape = 840,
    binding,
    identity,
    policy,
    budget,
    hash,
    address,
    postcondition,
}

enum CapabilityAccess : ubyte
{
    invalid,
    readOnly,
    requiresAdapter,
}

enum ClaimRequirement : ushort
{
    unknownFee = 1,
    payment = 2,
    authority = 4,
    specialBinding = 8,
    arguments = 16,
    returns = 32,
    accounts = 64,
    argumentSize = 128,
    returnSize = 256,
}

struct ClaimAssessment
{
    CapabilityAccess access;
    ushort requirements, argumentBytes, returnBytes;
}

size_t fixedWidth(ValueType type)
{
    if (type > ValueType.pubkey)
        return 0;
    final switch (type)
    {
    case ValueType.invalid:
        return 0;
    case ValueType.boolean:
    case ValueType.u8:
        return 1;
    case ValueType.u16:
        return 2;
    case ValueType.u32:
        return 4;
    case ValueType.u64:
    case ValueType.i64:
        return 8;
    case ValueType.pubkey:
        return 32;
    }
}

private ushort missingRequirements(ref const ToolClaim claim)
{
    ushort result;
    if (!claim.feeKnown)
        result |= ClaimRequirement.unknownFee;
    if (claim.fee != 0)
        result |= ClaimRequirement.payment;
    if (!claim.argumentsKnown)
        result |= ClaimRequirement.arguments;
    if (!claim.returnsKnown)
        result |= ClaimRequirement.returns;
    if (claim.accountTotal > 4)
        result |= ClaimRequirement.accounts;
    foreach (i; 0 .. claim.accountTotal)
    {
        AccountClaim account;
        claim.account(i, account);
        if (account.binding == AccountBinding.payer || account.binding == AccountBinding.treasury)
            result |= ClaimRequirement.specialBinding;
    }
    return result;
}

void assessClaim(ref const DetailReference selected, ref const ToolClaim claim, ref Result!ClaimAssessment result)
{
    ubyte[16] name;
    claim.name(name[]);
    if (!claim.walletOpcodeKnown || claim.walletOpcode != selected.opcode)
    {
        fail(ErrKind.badState, CapabilityStatus.identity, result);
        return;
    }
    if (selected.length != claim.nameSize || selected.length == 0 || selected.length > 16)
    {
        fail(ErrKind.badState, CapabilityStatus.identity, result);
        return;
    }
    if (!equalBytes(name[0 .. selected.length], selected.name[0 .. selected.length]))
    {
        fail(ErrKind.badState, CapabilityStatus.identity, result);
        return;
    }
    ClaimAssessment assessment;
    assessment.requirements = missingRequirements(claim);
    foreach (i; 0 .. claim.count)
    {
        ClaimField field;
        claim.field(i, field);
        if (field.use == FieldUse.account && field.flags != 0)
            assessment.requirements |= ClaimRequirement.authority;
        if (field.use == FieldUse.argument)
            assessment.argumentBytes += cast(ushort) fixedWidth(field.type);
        if (field.use == FieldUse.returned)
            assessment.returnBytes += cast(ushort) fixedWidth(field.type);
    }
    if (assessment.argumentBytes > 256)
        assessment.requirements |= ClaimRequirement.argumentSize;
    if (assessment.returnBytes > 1024)
        assessment.requirements |= ClaimRequirement.returnSize;
    assessment.access = assessment.requirements == 0 ? CapabilityAccess.readOnly : CapabilityAccess
        .requiresAdapter;
    ok(assessment, result);
}

struct CapabilityMeta
{
    ulong revision;
    ubyte[32] agent, target, code, policy, listHash, detailHash;
    ubyte[32] listAccount, detailAccount, payer, id, page, schema;
    ulong nonce, policyEpoch, coreRevision, admittedSlot, expiry, debit;
    ClaimAssessment assessment;
}

struct AdmissionInput
{
    ubyte[32] listAccount, detailAccount, payer, id, schema;
    ulong slot, rent, balance, payerBalance, maximumDebit;
    ClaimAssessment assessment;
}

private CapabilityStatus evidence(ref const Core core, ref const ProbeAttempt parent, ref const ProbeAttempt detail)
{
    if (validateCore(core) != StateStatus.ok || validateAttempt(parent) != AttemptStatus.ok)
        return CapabilityStatus.shape;
    if (validateAttempt(detail) != AttemptStatus.ok)
        return CapabilityStatus.shape;
    if (parent.method != 0 || detail.method != 1)
        return CapabilityStatus.binding;
    if (parent.phase != AttemptPhase.observed || detail.phase != AttemptPhase.observed)
        return CapabilityStatus.binding;
    if (!equalBytes(core.agent[], parent.agent[]) || !equalBytes(core.agent[], detail.agent[]))
        return CapabilityStatus.binding;
    if (parent.nonce != detail.nonce || detail.discoveryRevision != parent.revision)
        return CapabilityStatus.binding;
    if (!equalBytes(detail.parentHash[], parent.responseHash[]))
        return CapabilityStatus.binding;
    if (detail.generation != parent.generation || detail.position != parent.position)
        return CapabilityStatus.binding;
    if (!equalBytes(detail.page[], parent.page[]))
        return CapabilityStatus.binding;
    ubyte[192] first, second;
    encodeIdentity(parent.code, first[]);
    encodeIdentity(detail.code, second[]);
    return equalBytes(first[], second[]) ? CapabilityStatus.ok : CapabilityStatus.identity;
}

private bool policyMatches(ref const Core core, ref const ProbeAttempt attempt)
{
    return core.policyEpoch == attempt.policyEpoch && equalBytes(core.policyHash[], attempt
            .policyHash[]);
}

CapabilityStatus validateCapability(ref const CapabilityMeta state)
{
    if (state.revision != 1 || state.nonce == 0 || state.policyEpoch == 0 || state.coreRevision == 0)
        return CapabilityStatus.shape;
    static foreach (name; [
        "agent", "target", "code", "listHash", "detailHash",
        "listAccount", "detailAccount", "payer", "id", "page", "schema"
    ])
        if (allZero(__traits(getMember, state, name)[]))
            return CapabilityStatus.shape;
    if (state.expiry < state.admittedSlot || state.assessment.requirements > 511)
        return CapabilityStatus.shape;
    const expected = state.assessment.requirements == 0
        ? CapabilityAccess.readOnly : CapabilityAccess.requiresAdapter;
    return state.assessment.access == expected ? CapabilityStatus.ok : CapabilityStatus.shape;
}

void admitCapability(ref const Core core, ref const ProbeAttempt parent, ref const ProbeAttempt detail,
        ref const AdmissionInput observed, ref Result!(Plan!CapabilityMeta) result)
{
    const bound = evidence(core, parent, detail);
    if (bound != CapabilityStatus.ok)
    {
        fail(ErrKind.badState, bound, result);
        return;
    }
    if (active(core, observed.slot) != AttemptStatus.ok || observed.slot < detail.finishedSlot)
    {
        fail(ErrKind.badState, CapabilityStatus.policy, result);
        return;
    }
    if (!policyMatches(core, parent) || !policyMatches(core, detail))
    {
        fail(ErrKind.badState, CapabilityStatus.policy, result);
        return;
    }
    const debit = observed.rent > observed.balance ? observed.rent - observed.balance : 0;
    if (observed.rent == 0 || debit > observed.maximumDebit || debit > observed.payerBalance)
    {
        fail(ErrKind.insufficient, CapabilityStatus.budget, result);
        return;
    }
    Plan!CapabilityMeta plan;
    ref CapabilityMeta state = plan.state;
    state.revision = 1;
    state.agent = core.agent;
    state.target = detail.code.program;
    state.code = detail.code.digest;
    state.policy = core.policyHash;
    state.listHash = parent.responseHash;
    state.detailHash = detail.responseHash;
    static foreach (name; ["listAccount", "detailAccount", "payer", "id", "schema", "assessment"])
        __traits(getMember, state, name) = __traits(getMember, observed, name);
    state.page = parent.page;
    state.nonce = parent.nonce;
    state.policyEpoch = core.policyEpoch;
    state.coreRevision = core.revision;
    state.admittedSlot = observed.slot;
    state.expiry = core.lastAdmission;
    state.debit = debit;
    const valid = validateCapability(state);
    if (valid != CapabilityStatus.ok)
    {
        fail(ErrKind.badState, valid, result);
        return;
    }
    plan.effects[0] = Fx(FxTag.provisionAccount, 2, debit);
    plan.effects[1] = Fx(FxTag.persistCapability, 1, 0);
    plan.effectCount = 2;
    ok(plan, result);
}
