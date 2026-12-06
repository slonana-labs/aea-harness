/// Compile fixed-width readonly claims into owned calls. Authentication belongs to the caller.
module aea.tool_call;

import aea.bytes;
import aea.capability;
import aea.descriptor;
import aea.slonad;
import aea.snapshot;
import aea.state;

@safe pure nothrow @nogc:

enum ToolStatus : ulong
{
    ok,
    shape = 860,
    identity,
    policy,
    permissions,
    arguments,
    accounts,
    target,
    clear,
    returned,
    producer,
    postcondition,
}

struct ReadContext
{
    Core core;
    SnapshotView snapshot;
}

/// No borrowed storage, closures, signer seeds or client-supplied proof flags.
struct ReadCall
{
private:
    bool valid;
package(aea):
    ubyte[32] harness, target, owner, code;
    ubyte[32][snapshotAccounts] keys, owners;
    ubyte[snapshotArguments] wire;
    ValueType[8] returns;
    ushort length, outputLength;
    ubyte count, returnCount;
}

private ToolStatus bindIdentity(ref const CapabilityMeta meta, ref const ReadContext context)
{
    ref const SnapshotView view = context.snapshot;
    ref const Core core = context.core;
    if (validateCapability(meta) != CapabilityStatus.ok || validateCore(core) != StateStatus.ok)
        return ToolStatus.shape;
    const(ubyte)[] raw;
    view.bytes(raw);
    SnapshotView checked;
    if (inspectSnapshot(raw, checked) != SnapshotStatus.ok)
        return ToolStatus.shape;
    if (view.profile() != CallProfile.readOnly)
        return ToolStatus.permissions;
    if (!equalBytes(meta.agent[], core.agent[]) || !keyEquals(view, SnapshotKey.agent, core.agent[]))
        return ToolStatus.identity;
    if (!keyEquals(view, SnapshotKey.journal, core.journal[]))
        return ToolStatus.identity;
    if (!keyEquals(view, SnapshotKey.target, meta.target[]) || !keyEquals(view, SnapshotKey
            .executable, meta.code[]))
        return ToolStatus.identity;
    if (!keyEquals(view, SnapshotKey.capability, meta.id[]))
        return ToolStatus.identity;
    if (meta.policyEpoch != core.policyEpoch || view.number(SnapshotNumber.policyEpoch) != core
            .policyEpoch)
        return ToolStatus.policy;
    if (!equalBytes(meta.policy[], core.policyHash[]) || !keyEquals(view, SnapshotKey.policy, core
            .policyHash[]))
        return ToolStatus.policy;
    if (view.number(SnapshotNumber.preparedSlot) < meta.admittedSlot)
        return ToolStatus.policy;
    if (view.number(SnapshotNumber.deadlineSlot) > meta.expiry)
        return ToolStatus.policy;
    return ToolStatus.ok;
}

private ToolStatus profile(ref const CapabilityMeta meta, ref const ToolClaim claim)
{
    DetailReference reference;
    reference.length = cast(ubyte) claim.nameSize;
    reference.opcode = claim.walletOpcode;
    claim.name(reference.name[]);
    Result!ClaimAssessment result;
    assessClaim(reference, claim, result);
    return result.match!((SlonError _) => ToolStatus.shape, (ref const ClaimAssessment assessment) {
        if (assessment != meta.assessment)
            return ToolStatus.shape;
        return assessment.access == CapabilityAccess.readOnly ? ToolStatus.ok : ToolStatus
            .permissions;
    });
}

private bool protectedKey(const(ubyte)[] key, ref const Core core)
{
    static foreach (name; ["agent", "journal", "treasury", "receipts", "admin"])
        if (equalBytes(key, __traits(getMember, core, name)[]))
            return true;
    return false;
}

private ToolStatus bindAccounts(ref const ToolClaim claim, ref const ReadContext context, ref ReadCall call)
{
    ref const SnapshotView view = context.snapshot;
    if (claim.accountTotal != view.count())
        return ToolStatus.accounts;
    if (protectedKey(call.target[], context.core))
        return ToolStatus.permissions;
    call.count = cast(ubyte) view.count();
    foreach (i; 0 .. call.count)
    {
        AccountClaim rule;
        claim.account(i, rule);
        const(ubyte)[] key, owner;
        view.accountKey(i, key);
        view.accountOwner(i, owner);
        if (protectedKey(key, context.core))
            return ToolStatus.permissions;
        if (rule.binding > AccountBinding.literal)
            return ToolStatus.accounts;
        final switch (rule.binding)
        {
        case AccountBinding.dynamic:
            break;
        case AccountBinding.literal:
            if (!equalBytes(key, rule.key[]))
                return ToolStatus.accounts;
            break;
        case AccountBinding.system:
            if (!allZero(key))
                return ToolStatus.accounts;
            break;
        case AccountBinding.payer:
        case AccountBinding.treasury:
            return ToolStatus.permissions;
        }
        copyBytes(key, call.keys[i][]);
        copyBytes(owner, call.owners[i][]);
    }
    return ToolStatus.ok;
}

private bool selector(ref const ToolClaim claim, const(ubyte)[] wire, size_t prefix)
{
    if (prefix == 1)
        return claim.walletOpcodeKnown && wire[0] == claim.walletOpcode;
    if (prefix != 8)
        return false;
    static foreach (i; 0 .. 8)
        if (wire[i] != cast(ubyte)(claim.nameHash >> (8 * i)))
            return false;
    return true;
}

private ToolStatus bindArguments(ref const ToolClaim claim, ref const SnapshotView view,
        ref const ClaimAssessment assessment, ref ReadCall call)
{
    const(ubyte)[] wire;
    view.arguments(wire);
    if (wire.length < assessment.argumentBytes)
        return ToolStatus.arguments;
    const prefix = wire.length - assessment.argumentBytes;
    if (!selector(claim, wire, prefix))
        return ToolStatus.arguments;
    if (view.outputLength() != assessment.returnBytes)
        return ToolStatus.returned;
    size_t at = prefix;
    foreach (i; 0 .. claim.count)
    {
        ClaimField field;
        claim.field(i, field);
        if (field.use > FieldUse.returned)
            return ToolStatus.arguments;
        final switch (field.use)
        {
        case FieldUse.argument:
            const width = fixedWidth(field.type);
            if (width == 0 || width > wire.length - at)
                return ToolStatus.arguments;
            if (field.type == ValueType.boolean && wire[at] > 1)
                return ToolStatus.arguments;
            at += width;
            break;
        case FieldUse.returned:
            if (call.returnCount == call.returns.length)
                return ToolStatus.returned;
            call.returns[call.returnCount++] = field.type;
            break;
        case FieldUse.account:
            break;
        }
    }
    if (at != wire.length)
        return ToolStatus.arguments;
    copyBytes(wire, call.wire[]);
    call.length = cast(ushort) wire.length;
    call.outputLength = assessment.returnBytes;
    return ToolStatus.ok;
}

/// The enclosing handler must authenticate the inventory owner/PDA and hashes,
/// authorize the candidate, and bind its phase, slot, commitment and verifier.
void prepareReadCall(ref const CapabilityMeta meta, ref const ToolClaim claim,
        ref const ReadContext context, ref Result!ReadCall output)
{
    auto status = bindIdentity(meta, context);
    if (status == ToolStatus.ok)
        status = profile(meta, claim);
    ReadCall call;
    copyKey(context.snapshot, SnapshotKey.program, call.harness);
    copyKey(context.snapshot, SnapshotKey.target, call.target);
    copyKey(context.snapshot, SnapshotKey.targetOwner, call.owner);
    copyKey(context.snapshot, SnapshotKey.executable, call.code);
    if (status == ToolStatus.ok)
        status = bindAccounts(claim, context, call);
    if (status == ToolStatus.ok)
        status = bindArguments(claim, context.snapshot, meta.assessment, call);
    if (status != ToolStatus.ok)
    {
        fail(ErrKind.badInstruction, status, output);
        return;
    }
    call.valid = true;
    ok(call, output);
}

bool validReadCall(ref const ReadCall call)
{
    return call.valid;
}

ToolStatus validateToolReturn(ref const ReadCall call, const(ubyte)[] bytes)
{
    if (!call.valid || bytes.length != call.outputLength)
        return ToolStatus.returned;
    size_t at;
    foreach (type; call.returns[0 .. call.returnCount])
    {
        const width = fixedWidth(type);
        if (width == 0 || width > bytes.length - at)
            return ToolStatus.returned;
        if (type == ValueType.boolean && bytes[at] > 1)
            return ToolStatus.returned;
        at += width;
    }
    return at == bytes.length ? ToolStatus.ok : ToolStatus.returned;
}
