/// Authenticated funded offers. Account observation, pure funding admission and
/// immutable record staging all complete before the restricted System effects.
module aea.job_offer;

import aea.account_layout;
import aea.bytes;
import aea.cpi : PdaSigner;
import aea.creation_policy : creationRent;
import aea.job_address;
import aea.job_deployment;
import aea.job_hash;
import aea.job_paid_mcp : CommandView, commandView;
import aea.job_offer_effects;
import aea.job_system : systemRole;
import aea.job_record;
import aea.job_state;
import aea.job_wire;
import aea.loader;
import aea.slonad;

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc;
extern (C) ulong sol_get_rent_sysvar(ubyte* output) nothrow @nogc;

private struct Observation
{
    ulong slot, floor, payerFloor;
}

private ulong number(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private bool freshJob(const(ubyte)[] bytes, ref const AccountView job) @safe pure nothrow @nogc
{
    return job.canonicalIndex == 0 && !job.signer && job.writable && !job.executable
        && job.dataLength == 0 && zeroBytes(bytes[job.ownerOffset .. job.ownerOffset + 32]);
}

private bool fundedWallet(const(ubyte)[] bytes, ref const AccountView payer) @safe pure nothrow @nogc
{
    return payer.signer && payer.writable && !payer.executable && payer.dataLength == 0
        && zeroBytes(bytes[payer.ownerOffset .. payer.ownerOffset + 32]);
}

private bool customerRole(ref const AccountView customer) @safe pure nothrow @nogc
{
    return customer.canonicalIndex == 1 && customer.signer && !customer.executable;
}

private bool payerAlias(ref const AccountView payer) @safe pure nothrow @nogc
{
    return payer.canonicalIndex == 1 || payer.canonicalIndex == 2;
}

private bool offerRoles(const(ubyte)[] bytes, ref const AccountLayout layout) @safe pure nothrow @nogc
{
    ref const Frame frame = layout.original;
    return frame.count == 6 && freshJob(bytes, frame.accounts[0])
        && customerRole(frame.accounts[1]) && payerAlias(frame.accounts[2])
        && fundedWallet(bytes, frame.accounts[2]) && immutableJobDeployment(bytes, layout)
        && systemRole(bytes, frame.accounts[5]);
}

private bool safeIdentity(ref const ubyte[32] key, ref const AccountLayout layout)
@safe pure nothrow @nogc
{
    return !zeroBytes(key[]) && !equalBytes(key[], layout.keys[0][])
        && !equalBytes(key[], layout.program[]) && !equalBytes(key[], layout.keys[4][]);
}

private bool offerIdentities(ref const JobOffer offer, ref const AccountLayout layout)
@safe pure nothrow @nogc
{
    return safeIdentity(offer.worker, layout) && safeIdentity(offer.beneficiary, layout)
        && safeIdentity(offer.refund, layout);
}

private bool sameOffer(ref const JobOffer expected, ref const JobOffer actual)
@safe pure nothrow @nogc
{
    static foreach (field; [
        "nonce", "price", "acceptBy", "deliverBy", "maximumRent", "maximumDebit"
    ])
        if (__traits(getMember, expected, field) != __traits(getMember, actual, field))
            return false;
    static foreach (field; ["worker", "beneficiary", "refund"])
        if (!equalBytes(__traits(getMember, expected, field)[], __traits(getMember, actual, field)[]))
            return false;
    return equalBytes(expected.input, actual.input);
}

private bool boundOffer(const(ubyte)[] bytes, ref const Frame frame, ref const JobOffer offer)
@safe pure nothrow @nogc
{
    CommandView command;
    if (!commandView(bytes[frame.instructionOffset .. frame.programOffset], command))
        return false;
    if (command.opcode != KernelOp.offer)
        return false;
    Result!JobWire decoded;
    decodeJobWire(command.opcode, command.wire[1 .. $], decoded);
    return decoded.match!((ref const SlonError _) => false,
            (ref const JobWire value) => sameOffer(offer, value.offer));
}

private bool observeClockRent(ref Observation output) @system nothrow @nogc
{
    ubyte[40] clock;
    ubyte[24] rent;
    if (sol_get_clock_sysvar(clock.ptr) != 0 || sol_get_rent_sysvar(rent.ptr) != 0)
        return false;
    if (number(rent[], 8) != 0x4000000000000000UL)
        return false;
    ulong floor, payerFloor;
    if (!creationRent(jobBytes, number(rent[], 0), floor)
            || !creationRent(0, number(rent[], 0), payerFloor))
        return false;
    output = Observation(number(clock[], 0), floor, payerFloor);
    return true;
}

private bool signer(ref const JobOffer offer, ref JobProvision context) @system nothrow @nogc
{
    ubyte[32] address;
    ubyte bump;
    if (!deriveJobAddress(context.layout.program, context.layout.keys[1], offer.nonce, address, bump))
        return false;
    if (!equalBytes(address[], context.layout.keys[0][]))
        return false;
    // Fresh owned descriptor; no seed borrows mutable account/instruction bytes.
    PdaSigner value;
    value.accountIndex = 0;
    value.count = 4;
    value.lengths = [16, 32, 8, 1];
    static foreach (i, ch; "aea-k1-job")
        value.seeds[0][i] = ch;
    value.seeds[1] = context.layout.keys[1];
    static foreach (i; 0 .. 8)
        value.seeds[2][i] = cast(ubyte)(offer.nonce >> (8 * i));
    value.seeds[3][0] = bump;
    context.signer = value;
    return true;
}

pragma(inline, false)
private ulong observe(const(ubyte)[] bytes, ref const JobOffer offer,
        ref JobProvision context, ref Observation output) @system nothrow @nogc
{
    const captured = captureKernelLayout(bytes, EnvelopeProfile.standard, context.layout);
    if (captured != DecodeStatus.ok)
        return cast(ulong) captured;
    if (!offerRoles(bytes, context.layout) || !offerIdentities(offer, context.layout))
        return JobStatus.authority;
    ref const Frame frame = context.layout.original;
    if (!boundOffer(bytes, frame, offer))
        return JobStatus.terms;
    ref const AccountView job = frame.accounts[0];
    if (!observeClockRent(output))
        return JobStatus.funding;
    if (output.slot <= number(bytes, frame.accounts[4].dataOffset + 4))
        return JobStatus.deadline;
    if (!signer(offer, context))
        return JobStatus.authority;
    context.opening = number(bytes, job.lamportsOffset);
    context.payerBalance = number(bytes, frame.accounts[2].lamportsOffset);
    return jobOfferProtectedHash(bytes, context, context.protectedHash) ? 0 : cast(ulong) JobStatus
        .hash;
}

/// Fresh metadata construction is confined to this codec-like adapter. Funding
/// and lifecycle validity are decided by the existing pure contract predicates.
private void initialMeta(ref const JobOffer offer, ref const JobProvision context,
        ref const Observation observation, ref const FundingPlan funding, ref JobMeta output)
@safe pure nothrow @nogc
{
    output.job = context.layout.keys[0];
    output.customer = context.layout.keys[1];
    output.payer = context.layout.keys[2];
    output.program = context.layout.program;
    output.worker = offer.worker;
    output.beneficiary = offer.beneficiary;
    output.refund = offer.refund;
    output.nonce = offer.nonce;
    output.price = offer.price;
    output.createdSlot = observation.slot;
    output.acceptBy = offer.acceptBy;
    output.deliverBy = offer.deliverBy;
    output.storageFloor = observation.floor;
    output.openingBalance = context.opening;
    output.fundingDebit = funding.debit;
    output.inputLength = cast(ushort) offer.input.length;
    output.revision = 1;
    output.phase = JobPhase.offered;
}

pragma(inline, false)
private ulong stageAndProvision(ref ubyte[] bytes, ref const JobOffer offer,
        ref const JobProvision context, ref const Observation observation,
        ref const FundingPlan funding) @system nothrow @nogc
{
    JobMeta meta;
    initialMeta(offer, context, observation, funding, meta);
    if (!jobContentHash(false, offer.input, meta.inputHash) || !jobTermsHash(meta, meta.termsHash))
        return JobStatus.hash;
    const payload = JobPayload(offer.input, null);
    ubyte[jobBytes] staged = void;
    const status = encodeJob(meta, payload, staged[]);
    return status == JobStatus.ok ? provisionJob(bytes, context, funding, staged) : cast(ulong) status;
}

pragma(inline, false)
private ulong admittedOffer(ubyte[] bytes, ref const JobOffer offer,
        ref const JobProvision context, ref const Observation observation) @system nothrow @nogc
{
    const funding = FundingObservation(observation.floor, context.opening, context.payerBalance,
            observation.payerFloor, offer.maximumRent, offer.maximumDebit);
    Result!FundingPlan planned;
    planFunding(offer.price, funding, planned);
    return planned.match!((ref const SlonError error) => error.detail,
            (ref const FundingPlan value) => stageAndProvision(bytes, offer, context, observation, value));
}

/// Accounts: job_w, customer_s, payer_sw (may alias customer), self_rx,
/// ProgramData_r, system_rx. Only System transfer/allocate/assign may run, and only a fully
/// verified sequence publishes the staged record. Return every error unchanged
/// from the entrypoint so the bank rolls back prior CPIs.
ulong offerJob(ubyte[] bytes, ref const JobOffer offer) @system nothrow @nogc
{
    // Observation initializes every consumed field before admission. Avoid an
    // oversized aggregate memset that the pinned SBF backend cannot lower.
    JobProvision context = void;
    Observation observation;
    const status = observe(bytes, offer, context, observation);
    return status == 0 ? admittedOffer(bytes, offer, context, observation) : status;
}
