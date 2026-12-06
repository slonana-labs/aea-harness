/// Readonly exact-result action profile. Pure snapshot construction and explicit commitments.
module aea.read_action;

import aea.bytes;
import aea.capability;
import aea.decision_choice : choiceReadVerifier;
import aea.hashing;
import aea.snapshot;
import aea.state;

enum ReadActionStatus : ulong
{
    ok,
    shape = 880,
    binding,
    authority,
    stale,
    clock,
    address,
    verifier,
    hash,
    result,
    postcondition,
}

struct ReadProposal
{
    ubyte[32] program, loader, expected;
    ulong slot, deadline;
    const(ubyte)[] instruction, accounts;
}

@safe pure nothrow @nogc
private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

@safe pure nothrow @nogc
void exactReturnVerifier(ref ubyte[32] output)
{
    output[] = 0;
    static foreach (i, ch; "AEA-H2-EXACT-RETURN1")
        output[i] = ch;
}

pragma(inline, false)
@safe pure nothrow @nogc
private void clearHalf(ubyte[] bytes)
{
    ubyte[snapshotBytes / 2] zero;
    copyBytes(zero[], bytes);
}

/// Output is scratch storage, never an account destination. Consumers must
/// inspect and bind it before persistence; failure confers no authority.
ReadActionStatus compileReadSnapshot(ref const Core core, ref const CapabilityMeta capability,
        ref const ReadProposal proposal, ubyte[] output) @safe pure nothrow @nogc
{
    if (output.length != snapshotBytes || proposal.instruction.length > snapshotArguments)
        return ReadActionStatus.shape;
    if (proposal.accounts.length % 64 != 0 || proposal.accounts.length > snapshotAccounts * 64)
        return ReadActionStatus.shape;
    if (proposal.slot == ulong.max || proposal.deadline <= proposal.slot)
        return ReadActionStatus.clock;
    clearHalf(output[0 .. snapshotBytes / 2]);
    clearHalf(output[snapshotBytes / 2 .. $]);
    static foreach (i, ch; "AEASNAP1")
        output[i] = ch;
    output[8] = 1;
    output[11] = cast(ubyte)(proposal.accounts.length / 64);
    put!2(output, 12, proposal.instruction.length);
    put!2(output, 14, capability.assessment.returnBytes);
    copyBytes(proposal.program[], output[16 .. 48]);
    copyBytes(core.agent[], output[48 .. 80]);
    copyBytes(core.journal[], output[80 .. 112]);
    copyBytes(capability.target[], output[144 .. 176]);
    copyBytes(proposal.loader[], output[176 .. 208]);
    copyBytes(capability.code[], output[208 .. 240]);
    copyBytes(capability.id[], output[240 .. 272]);
    copyBytes(core.policyHash[], output[272 .. 304]);
    ubyte[32] verifier;
    exactReturnVerifier(verifier);
    copyBytes(verifier[], output[368 .. 400]);
    copyBytes(proposal.expected[], output[400 .. 432]);
    put!8(output, 464, core.nextSequence);
    put!8(output, 472, core.policyEpoch);
    put!8(output, 480, proposal.slot);
    put!8(output, 488, proposal.slot + 1);
    put!8(output, 496, proposal.deadline);
    foreach (i; 0 .. output[11])
        copyBytes(proposal.accounts[i * 64 .. i * 64 + 64], output[536 + i * 72 .. 600 + i * 72]);
    copyBytes(proposal.instruction, output[824 .. 824 + proposal.instruction.length]);
    return ReadActionStatus.ok;
}

private bool emptyKey(ref const SnapshotView view, SnapshotKey field) @safe pure nothrow @nogc
{
    const(ubyte)[] value;
    view.key(field, value);
    return value.length == 32 && allZero(value);
}

ReadActionStatus validateReadProfile(ref const SnapshotView view) @safe pure nothrow @nogc
{
    if (!view.valid() || view.profile() != CallProfile.readOnly)
        return ReadActionStatus.shape;
    ubyte[32] verifier;
    exactReturnVerifier(verifier);
    const exact = keyEquals(view, SnapshotKey.verifier, verifier[]);
    if (!exact)
    {
        choiceReadVerifier(verifier);
        if (!keyEquals(view, SnapshotKey.verifier, verifier[]))
            return ReadActionStatus.verifier;
    }
    static foreach (field; [SnapshotKey.job, SnapshotKey.quote, SnapshotKey.dependencies])
        if (emptyKey(view, field) != exact)
            return ReadActionStatus.verifier;
    if (view.number(SnapshotNumber.minimumOutput) != 0)
        return ReadActionStatus.verifier;
    if (!exact && view.number(SnapshotNumber.quoteExpiry) != view.number(SnapshotNumber.deadlineSlot))
        return ReadActionStatus.verifier;
    return ReadActionStatus.ok;
}

bool exactResultHash(const(ubyte)[] bytes, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[16] prefix;
    static foreach (i, ch; "AEA-H2-RESULT1")
        prefix[i] = ch;
    const input = HashInput(prefix[], bytes, null);
    return hashParts(input, output);
}

bool readCompletionHash(ref const ubyte[32] intent, ref const ubyte[32] result,
        ulong slot, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[56] prefix;
    static foreach (i, ch; "AEA-H2-DONE1")
        prefix[i] = ch;
    copyBytes(intent[], prefix[16 .. 48]);
    put!8(prefix[], 48, slot);
    const input = HashInput(prefix[], result[], null);
    return hashParts(input, output);
}
