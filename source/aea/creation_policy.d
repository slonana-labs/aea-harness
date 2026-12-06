/// Pure funded-creation admission and bounded provisioning plans.
module aea.creation_policy;

import aea.handler;
import aea.receipt_layout : receiptPageBytes, receiptCapacity;
import aea.action_layout : actionRecordBytes;
import aea.slonad;
import aea.state;
import aea.discovery;

enum CreationStatus : ulong
{
    ok,
    malformed = 640,
    account,
    authority,
    rent,
    address,
    budget,
    postcondition,
    observation,
}

struct CreationInput
{
    ubyte[32] program, origin, agent, journal, receipts, treasury, discoveryPage;
    Policy policy;
    ulong nonce, slot, rentPerByte, treasuryTarget, maximumDebit, payerBalance;
    ulong discoveryInterval;
    ulong[5] balances;
}

package(aea) enum CreationRole : ubyte
{
    core,
    action,
    receipts,
    treasury,
    discovery,
}

package(aea) enum size_t creationRoles = 5;

package(aea) size_t accountSize(size_t role) @safe pure nothrow @nogc
{
    if (role > CreationRole.discovery)
        return size_t.max;
    final switch (cast(CreationRole) role)
    {
    case CreationRole.core:
        return coreBytes;
    case CreationRole.action:
        return actionRecordBytes;
    case CreationRole.receipts:
        return receiptPageBytes;
    case CreationRole.treasury:
        return 0;
    case CreationRole.discovery:
        return discoveryBytes;
    }
}

package(aea) DiscoveryStatus initialDiscovery(ref const CreationInput input, ref DiscoveryState output)
@safe pure nothrow @nogc
{
    output = DiscoveryState.init;
    output.agent = input.agent;
    output.page = input.discoveryPage;
    output.interval = input.discoveryInterval;
    output.configuredAt = input.slot;
    output.nextScanSlot = input.slot;
    return validateDiscovery(output);
}

/// The supported runtime profile has threshold exactly 2.0. Bound yearly rent
/// to 2^53 so the runtime's double multiplication and this integer result agree.
bool creationRent(size_t size, ulong rate, ref ulong output) @safe pure nothrow @nogc
{
    output = 0;
    if (size > receiptPageBytes)
        return false;
    const ulong bytes = 128 + size;
    if (rate > (1UL << 53) / bytes)
        return false;
    output = bytes * rate * 2;
    return true;
}

private void reject(CreationStatus status, ref Result!(Plan!AgentState) output)
@safe pure nothrow @nogc
{
    fail(ErrKind.badInstruction, cast(ulong) status, output);
}

private enum bool fixedArray(T) = is(T == E[N], E, size_t N);

/// Compare named wire-model fields against their declared defaults. Immediate
/// scalar comparisons avoid an SBF pointer relocation to a struct initializer.
private bool defaultRecord(T)(ref const T value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. T.tupleof.length)
    {
        static if (fixedArray!(typeof(T.init.tupleof[i])))
        {
            static foreach (j; 0 .. T.init.tupleof[i].length)
                if (value.tupleof[i][j] != T.init.tupleof[i][j])
                    return false;
        }
        else
        {
            if (value.tupleof[i] != T.init.tupleof[i])
                return false;
        }
    }
    return true;
}

/// Inputs are authenticated observations. A blank logical prestate describes
/// unallocated System-owned PDAs, never an existing agent whose data can reset.
void creationHandler(scope ref const AgentState state, scope ref const CreationInput input,
        ref Result!(Plan!AgentState) output) @safe pure nothrow @nogc
{
    if (!defaultRecord(state.core) || !defaultRecord(state.journal))
    {
        reject(CreationStatus.account, output);
        return;
    }
    DiscoveryState discovery;
    if (initialDiscovery(input, discovery) != DiscoveryStatus.ok)
    {
        reject(CreationStatus.malformed, output);
        return;
    }
    ulong walletRent;
    if (!creationRent(0, input.rentPerByte, walletRent))
    {
        reject(CreationStatus.rent, output);
        return;
    }
    if (input.policy.reserveFloor < walletRent || input.treasuryTarget < input.policy.reserveFloor)
    {
        reject(CreationStatus.budget, output);
        return;
    }
    if (input.treasuryTarget == 0 || input.slot > input.policy.lastAdmission)
    {
        reject(CreationStatus.budget, output);
        return;
    }
    Plan!AgentState plan;
    ref Core core = plan.state.core;
    core.agent = input.agent;
    core.admin = input.origin;
    core.journal = input.journal;
    core.receipts = input.receipts;
    core.treasury = input.treasury;
    core.policyHash = input.policy.hash;
    core.receiptSlots = receiptCapacity;
    core.reserveFloor = input.policy.reserveFloor;
    core.actionCap = input.policy.actionCap;
    core.windowCap = input.policy.windowCap;
    core.windowSlots = input.policy.windowSlots;
    core.windowStart = input.slot;
    core.lastAdmission = input.policy.lastAdmission;
    core.mandateEnd = input.policy.mandateEnd;
    plan.state.journal.agent = input.agent;
    if (validatePair(core, plan.state.journal) != StateStatus.ok)
    {
        reject(CreationStatus.malformed, output);
        return;
    }
    ulong debit;
    foreach (size_t role; 0 .. creationRoles)
    {
        ulong target;
        if (!creationRent(accountSize(role), input.rentPerByte, target))
        {
            reject(CreationStatus.rent, output);
            return;
        }
        if (role == CreationRole.treasury)
            target = input.treasuryTarget;
        const ulong topUp = input.balances[role] >= target ? 0 : target - input.balances[role];
        if (topUp > ulong.max - debit)
        {
            reject(CreationStatus.budget, output);
            return;
        }
        debit += topUp;
        plan.effects[role] = Fx(FxTag.provisionAccount, role, topUp);
    }
    if (debit > input.maximumDebit || debit > input.payerBalance)
    {
        reject(CreationStatus.budget, output);
        return;
    }
    const ulong remaining = input.payerBalance - debit;
    const leavesFundedWallet = debit != 0 && remaining != 0;
    if (leavesFundedWallet && remaining < walletRent)
    {
        reject(CreationStatus.rent, output);
        return;
    }
    plan.effectCount = creationRoles;
    ok(plan, output);
}
