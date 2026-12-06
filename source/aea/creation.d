/// Funded PDA creation: pure admission followed by a bounded System interpreter.
module aea.creation;
import aea.mcp : CommandView, commandView;

import aea.account_layout;
import aea.bytes;
import aea.cpi;
import aea.handler;
import aea.hashing;
import aea.loader;
import aea.persistence : sol_get_clock_sysvar;
import aea.receipts;
import aea.slonad;
import aea.state;

import aea.creation_policy;
import aea.action_record;
import aea.snapshot;
import aea.discovery;

extern (C) ulong sol_get_rent_sysvar(ubyte* output) nothrow @nogc;
extern (C) ulong sol_try_find_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address, ubyte* bump) nothrow @nogc;

private struct CreationContext
{
    AccountLayout layout;
    CreationInput input;
    PdaSigner[creationRoles] signers;
    ubyte payer;
}

private ulong read64(const(ubyte)[] bytes, size_t offset) @safe pure nothrow @nogc
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t offset, ulong value) @safe pure nothrow @nogc
{
    foreach (size_t i; 0 .. 8)
        bytes[offset + i] = cast(ubyte)(value >> (8 * i));
}

private void domain(string value)(ref PdaSigner signer) @safe pure nothrow @nogc
{
    signer.lengths[0] = value.length;
    static foreach (i, ch; value)
        signer.seeds[0][i] = ch;
}

private bool derive(size_t role, ref CreationContext context) @system nothrow @nogc
{
    if (role > CreationRole.discovery)
        return false;
    ref PdaSigner signer = context.signers[role];
    signer = PdaSigner.init;
    signer.accountIndex = cast(ubyte) role;
    signer.lengths[1] = 32;
    signer.seeds[1] = context.input.agent;
    signer.count = 2;
    final switch (cast(CreationRole) role)
    {
    case CreationRole.core:
        domain!"aea-h2-agent"(signer);
        signer.seeds[1] = context.input.origin;
        signer.lengths[2] = 8;
        put64(signer.seeds[2][], 0, context.input.nonce);
        signer.count = 3;
        break;
    case CreationRole.action:
        domain!"aea-h2-action"(signer);
        break;
    case CreationRole.receipts:
        domain!"aea-h2-log"(signer);
        signer.lengths[2] = 8; // page zero, explicit LE64
        signer.count = 3;
        break;
    case CreationRole.treasury:
        domain!"aea-h2-vault"(signer);
        break;
    case CreationRole.discovery:
        domain!"aea-h2-discovery"(signer);
        break;
    }
    SolSeed[4] seeds;
    foreach (size_t i; 0 .. signer.count)
        seeds[i] = SolSeed(signer.seeds[i].ptr, signer.lengths[i]);
    ubyte[32] address;
    ubyte bump;
    if (sol_try_find_program_address(seeds.ptr, signer.count,
            context.input.program.ptr, address.ptr, &bump) != 0)
        return false;
    if (!equalBytes(address[], context.layout.keys[role][]))
        return false;
    signer.lengths[signer.count] = 1;
    signer.seeds[signer.count][0] = bump;
    ++signer.count;
    return true;
}

private bool systemTail(ref const AccountLayout layout) @safe pure nothrow @nogc
{
    const last = layout.original.count - 1;
    ref const AccountView account = layout.original.accounts[last];
    return account.executable && account.canonicalIndex == last && !account.signer
        && !account.writable && allZero(layout.keys[last][]);
}

private bool creationRole(const(ubyte)[] bytes, ref const Frame frame, size_t index, size_t payer)
@safe pure nothrow @nogc
{
    ref const AccountView account = frame.accounts[index];
    const independentController = index == 5 && payer != index;
    const funded = account.writable && account.dataLength == 0
        && allZero(bytes[account.ownerOffset .. account.ownerOffset + 32]);
    return account.canonicalIndex == index && !account.executable && (independentController || funded);
}

private ulong validateCreationRoles(const(ubyte)[] bytes, ref CreationContext context)
@safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    switch (frame.count)
    {
    case 6:
    case 7:
    case 8:
        break;
    default:
        return CreationStatus.account;
    }
    const roles = frame.count - cast(size_t) systemTail(context.layout);
    switch (roles)
    {
    case 6:
    case 7:
        context.payer = cast(ubyte)(roles - 1);
        break;
    default:
        return CreationStatus.account;
    }
    foreach (index; 0 .. roles)
        if (!creationRole(bytes, frame, index, context.payer))
            return CreationStatus.account;
    return frame.accounts[5].signer && frame.accounts[context.payer].signer
        ? 0 : cast(ulong) CreationStatus.authority;
}

private ulong decodeCreation(const(ubyte)[] bytes, ref CreationContext context)
@safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    CommandView command;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], command))
        return CreationStatus.malformed;
    if (command.variant == 0x30 && context.payer != 6)
        return CreationStatus.account;
    const instruction = command.wire;
    if (instruction.length != 116)
        return CreationStatus.malformed;
    if (command.opcode != 0 || instruction[1] != 2)
        return CreationStatus.malformed;
    if (instruction[2] != 112 || instruction[3] != 0)
        return CreationStatus.malformed;
    ref CreationInput input = context.input;
    input.program = context.layout.program;
    if (allZero(input.program[]))
        return CreationStatus.account;
    input.origin = context.layout.keys[5];
    input.agent = context.layout.keys[0];
    input.journal = context.layout.keys[1];
    input.receipts = context.layout.keys[2];
    input.treasury = context.layout.keys[3];
    input.nonce = read64(instruction, 4);
    input.treasuryTarget = read64(instruction, 12);
    input.maximumDebit = read64(instruction, 20);
    input.policy.reserveFloor = read64(instruction, 28);
    input.policy.actionCap = read64(instruction, 36);
    input.policy.windowCap = read64(instruction, 44);
    input.policy.windowSlots = read64(instruction, 52);
    input.policy.lastAdmission = read64(instruction, 60);
    input.policy.mandateEnd = read64(instruction, 68);
    copyBytes(instruction[76 .. 108], input.discoveryPage[]);
    input.discoveryInterval = read64(instruction, 108);
    foreach (size_t i; 0 .. creationRoles)
        input.balances[i] = read64(bytes, frame.accounts[i].lamportsOffset);
    input.payerBalance = read64(bytes, frame.accounts[context.payer].lamportsOffset);
    return 0;
}

private ulong observe(ubyte[] bytes, ref CreationContext context) @system nothrow @nogc
{
    // Initialize fields separately to avoid a >1 KiB aggregate init memcpy.
    context.input = CreationInput.init;
    // derive initializes every signer before a successful observation. Clearing
    // them here too lets LLVM merge >1 KiB of stores into unsupported memset.
    context.payer = 0;
    const decoded = captureLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto status = validateCreationRoles(bytes, context);
    if (status != 0)
        return status;
    status = decodeCreation(bytes, context);
    if (status != 0)
        return status;
    ref CreationInput input = context.input;
    ubyte[40] clock;
    ubyte[24] rent;
    if (sol_get_clock_sysvar(clock.ptr) != 0 || sol_get_rent_sysvar(rent.ptr) != 0)
        return CreationStatus.observation;
    input.slot = read64(clock[], 0);
    input.rentPerByte = read64(rent[], 0);
    if (read64(rent[], 8) != 0x4000000000000000UL)
        return CreationStatus.rent;
    foreach (size_t role; 0 .. creationRoles)
        if (!derive(role, context))
            return CreationStatus.address;
    ubyte[48] prefix;
    static foreach (i, ch; "AEA-H2-HOTPOL1")
        prefix[i] = ch;
    copyBytes(input.agent[], prefix[16 .. 48]);
    ref const Frame frame = context.layout.original;
    CommandView command;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], command))
        return CreationStatus.malformed;
    HashInput policy = HashInput(prefix[], command.wire[28 .. 76], null);
    if (!hashParts(policy, input.policy.hash))
        return CreationStatus.observation;
    return 0;
}

private enum SystemOp : ubyte
{
    fund,
    allocate,
    assign,
}

private struct Progress
{
    ulong[creationRoles] balances;
    size_t[creationRoles] sizes;
    bool[creationRoles] assigned;
    ulong payerBalance;
}

/// Verify all provisioned roles after every CPI, not just the most recent one.
private bool verify(ubyte[] bytes, ref const CreationContext context, ref const Progress progress,
        ref const Frame frame) @safe pure nothrow @nogc
{
    foreach (size_t i; 0 .. creationRoles)
    {
        ref const AccountView account = frame.accounts[i];
        if (read64(bytes, account.lamportsOffset) != progress.balances[i])
            return false;
        if (account.dataLength != progress.sizes[i])
            return false;
        auto owner = bytes[account.ownerOffset .. account.ownerOffset + 32];
        if (progress.assigned[i])
        {
            if (!equalBytes(owner, context.input.program[]))
                return false;
        }
        else if (!allZero(owner))
            return false;
    }
    ref const AccountView payer = frame.accounts[context.payer];
    if (read64(bytes, payer.lamportsOffset) != progress.payerBalance)
        return false;
    if (payer.dataLength != 0 || !allZero(bytes[payer.ownerOffset .. payer.ownerOffset + 32]))
        return false;
    return true;
}

private struct SystemCall
{
    SystemOp op;
    ubyte role;
    ulong amount;
}

private ulong executeSystem(ubyte[] bytes, ref const CreationContext context,
        ref const SystemCall call, ref Progress progress) @system nothrow @nogc
{
    const SystemOp op = call.op;
    if (op > SystemOp.assign)
        return CreationStatus.postcondition;
    CpiRequest request;
    ubyte[36] data;
    size_t length;
    const size_t target = op == SystemOp.fund ? 1 : 0;
    request.count = cast(ubyte)(target + 1);
    request.accounts[target].index = call.role;
    request.accounts[target].key = context.layout.keys[call.role];
    request.accounts[target].writable = true;
    if (op != SystemOp.fund)
    {
        request.accounts[target].signer = true;
        request.signerCount = 1;
        request.signers[0] = context.signers[call.role];
    }
    final switch (op)
    {
    case SystemOp.fund:
        data[0] = 2;
        put64(data[], 4, call.amount);
        length = 12;
        request.accounts[0].index = context.payer;
        request.accounts[0].key = context.layout.keys[context.payer];
        request.accounts[0].signer = true;
        request.accounts[0].writable = true;
        break;
    case SystemOp.allocate:
        data[0] = 8;
        put64(data[], 4, accountSize(call.role));
        length = 12;
        break;
    case SystemOp.assign:
        data[0] = 1;
        copyBytes(context.input.program[], data[4 .. 36]);
        length = 36;
        break;
    }
    request.data = data[0 .. length];
    CpiResult result;
    const status = invoke(bytes, context.layout, request, result);
    if (status != CpiStatus.ok)
        return cast(ulong) status;
    final switch (op)
    {
    case SystemOp.fund:
        progress.balances[call.role] += call.amount;
        progress.payerBalance -= call.amount;
        break;
    case SystemOp.allocate:
        progress.sizes[call.role] = accountSize(call.role);
        break;
    case SystemOp.assign:
        progress.assigned[call.role] = true;
        break;
    }
    return verify(bytes, context, progress, result.frame) ? 0 : CreationStatus.postcondition;
}

private ulong interpretCreation(ubyte[] bytes, ref const CreationContext context,
        ref const Plan!AgentState plan) @system nothrow @nogc
{
    if (plan.effectCount != creationRoles)
        return CreationStatus.postcondition;
    foreach (size_t i; 0 .. creationRoles)
        if (plan.effects[i].tag != FxTag.provisionAccount || plan.effects[i].a != i)
            return CreationStatus.postcondition;
    ubyte[coreBytes] core;
    ubyte[actionRecordBytes] journal = void;
    ubyte[receiptHeaderBytes] page;
    if (encodeCore(plan.state.core, core[]) != StateStatus.ok)
        return StateStatus.invalid;
    SnapshotView empty;
    ubyte[32] zero;
    if (encodeActionRecord(plan.state.journal, empty, zero, journal[]) != SnapshotStatus.ok)
        return StateStatus.invalid;
    initialReceiptHeader(plan.state.core.agent, page);
    DiscoveryState initial;
    ubyte[discoveryBytes] discovery;
    if (initialDiscovery(context.input, initial) != DiscoveryStatus.ok)
        return CreationStatus.malformed;
    if (encodeDiscovery(initial, discovery[]) != DiscoveryStatus.ok)
        return CreationStatus.malformed;
    const provisioned = provisionRoles(bytes, context, plan);
    if (provisioned != 0)
        return provisioned;
    Frame frame;
    if (refreshFrame(bytes, context.layout, frame) != DecodeStatus.ok)
        return CreationStatus.postcondition;
    foreach (size_t i; 0 .. creationRoles)
    {
        if (i == CreationRole.treasury)
            continue;
        ref const AccountView account = frame.accounts[i];
        if (!allZero(bytes[account.dataOffset .. account.dataOffset + account.dataLength]))
            return CreationStatus.postcondition;
    }
    const size_t c = frame.accounts[0].dataOffset;
    const size_t j = frame.accounts[1].dataOffset;
    const size_t p = frame.accounts[2].dataOffset;
    copyBytes(core[], bytes[c .. c + coreBytes]);
    copyBytes(journal[], bytes[j .. j + actionRecordBytes]);
    copyBytes(page[], bytes[p .. p + receiptHeaderBytes]);
    const size_t d = frame.accounts[CreationRole.discovery].dataOffset;
    copyBytes(discovery[], bytes[d .. d + discoveryBytes]);
    return 0;
}

/// Provisioning precedes every record write. Each System effect checks the
/// complete expected balance/owner/size postimage before the next effect.
private ulong provisionRoles(ubyte[] bytes, ref const CreationContext context,
        ref const Plan!AgentState plan) @system nothrow @nogc
{
    Progress progress;
    progress.balances = context.input.balances;
    progress.payerBalance = context.input.payerBalance;
    foreach (size_t i; 0 .. creationRoles)
    {
        ref const Fx effect = plan.effects[i];
        SystemCall call;
        call.role = cast(ubyte) i;
        if (effect.b != 0)
        {
            call.op = SystemOp.fund;
            call.amount = effect.b;
            const status = executeSystem(bytes, context, call, progress);
            if (status != 0)
                return status;
        }
        if (i == CreationRole.treasury)
            continue; // Treasury stays System-owned with zero data.
        call.op = SystemOp.allocate;
        auto status = executeSystem(bytes, context, call, progress);
        if (status != 0)
            return status;
        call.op = SystemOp.assign;
        status = executeSystem(bytes, context, call, progress);
        if (status != 0)
            return status;
    }
    return 0;
}

/// A nonzero result MUST be returned by the program entrypoint so the bank
/// rolls back any earlier System CPIs. No compensation or partial commit path.
ulong runCreateInstruction(ubyte[] bytes) @system nothrow @nogc
{
    CreationContext context = void;
    const status = observe(bytes, context);
    if (status != 0)
        return status;
    const AgentState absent;
    Result!(Plan!AgentState) result;
    creationHandler(absent, context.input, result);
    return result.match!((SlonError error) => error.detail, (ref const Plan!AgentState plan) {
        return interpretCreation(bytes, context, plan);
    });
}
