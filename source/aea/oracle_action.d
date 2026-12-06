/// Native oracle snapshot construction and committed question authentication.
/// Owner, canonical PDA and controller/policy authorization belong to the caller.
module aea.oracle_action;

import aea.bytes;
import aea.oracle_keys;
import aea.oracle_intent;
import aea.oracle_intent_hash;
import aea.oracle_response;
import aea.protocol;
import aea.slonad;
import aea.snapshot;
import aea.snapshot_hash;
import aea.state;
import aea.decision_format;

enum OracleActionStatus : ulong
{
    ok,
    shape = 1040,
    binding,
    profile,
    request,
    budget,
    hash,
}

struct OracleProposal
{
    ubyte[32] program, purse, question, response, profile, candidates, requestHash;
    ulong slot, deadline, maximumDebit, maximumLocked, storageDebit;
    ulong maximumDecisionDebit;
    DecisionFormat decisionFormat;
    DecisionPermission decisionPermission;
    const(ubyte)[] wire;
}

/// Observed inputs, not an authority token. The account boundary authenticates
/// both owned metadata values and the borrowed snapshot before construction.
struct OracleActionContext
{
    Core core;
    Journal journal;
    ubyte[32] program, question;
    const(ubyte)[] snapshot;
}

@safe pure nothrow @nogc
private void put64(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

@safe pure nothrow @nogc
private ulong number(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

/// An ABI version marker, not a deployed executable content hash.
@safe pure nothrow @nogc
void oracleAbiMarker(ref ubyte[32] output)
{
    output[] = 0;
    static foreach (i, ch; "AEA-H2-HTTP-ABI1")
        output[i] = ch;
}

@safe pure nothrow @nogc
void oracleVerifierMarker(ref ubyte[32] output)
{
    output[] = 0;
    static foreach (i, ch; "AEA-H2-ORACLE-RESULT1")
        output[i] = ch;
}

pragma(inline, false)
@safe pure nothrow @nogc
private void clearHalf(ubyte[] bytes)
{
    ubyte[snapshotBytes / 2] zero;
    copyBytes(zero[], bytes);
}

@safe pure nothrow @nogc
private OracleActionStatus proposalShape(ref const Core core, ref const OracleProposal proposal)
{
    if (proposal.decisionFormat > DecisionFormat.quotedObject || proposal.decisionPermission > DecisionPermission
            .exactReadChoice)
        return OracleActionStatus.profile;
    if (validateCore(core) != StateStatus.ok || core.phase != Phase.idle || core.mode != Mode.active)
        return OracleActionStatus.binding;
    if (proposal.slot == ulong.max || proposal.deadline <= proposal.slot)
        return OracleActionStatus.shape;
    OracleRequest request;
    if (decodeOracle(proposal.wire, request) != WireStatus.ok || !allZero(request.callback[]))
        return OracleActionStatus.request;
    if (request.nonce != core.nextSequence || request.expirySlots > proposal.deadline - proposal.slot - 1)
        return OracleActionStatus.request;
    const allocation = 184 + request.url.length + request.post.length + request.path.length + request
        .maxResponse;
    if (allocation > 10_240)
        return OracleActionStatus.request;
    if (proposal.maximumDebit > ulong.max - proposal.maximumLocked)
        return OracleActionStatus.budget;
    if (proposal.storageDebit > proposal.maximumDebit || request.fee > proposal.maximumDebit - proposal
            .storageDebit)
        return OracleActionStatus.budget;
    if (proposal.maximumDecisionDebit > proposal.maximumDebit - proposal.storageDebit - request.fee)
        return OracleActionStatus.budget;
    static foreach (name; [
        "program", "purse", "question", "response", "profile", "candidates", "requestHash"
    ])
        if (allZero(__traits(getMember, proposal, name)[]))
            return OracleActionStatus.binding;
    return OracleActionStatus.ok;
}

/// Construct scratch bytes from an independently hashed request. This pure
/// function does not authenticate the hash or authorize the proposal. The caller
/// must inspect the result, hash it and run Core admission before persistence.
OracleActionStatus compileOracleSnapshot(ref const Core core, ref const OracleProposal proposal,
        ubyte[] output) @safe pure nothrow @nogc
{
    if (output.length != snapshotBytes)
        return OracleActionStatus.shape;
    const checked = proposalShape(core, proposal);
    if (checked != OracleActionStatus.ok)
        return checked;
    clearHalf(output[0 .. snapshotBytes / 2]);
    clearHalf(output[snapshotBytes / 2 .. $]);
    static foreach (i, ch; "AEASNAP1")
        output[i] = ch;
    output[8] = 1;
    output[10] = CallProfile.nativeOracle;
    output[11] = 3;
    output[12] = 50;
    copyBytes(proposal.program[], output[16 .. 48]);
    copyBytes(core.agent[], output[48 .. 80]);
    copyBytes(core.journal[], output[80 .. 112]);
    copyBytes(proposal.purse[], output[112 .. 144]);
    ubyte[32] target, registry, marker;
    oracleProgramKey(target);
    oracleRegistryKey(registry);
    copyBytes(target[], output[144 .. 176]);
    oracleAbiMarker(marker);
    copyBytes(marker[], output[208 .. 240]);
    copyBytes(proposal.profile[], output[240 .. 272]);
    copyBytes(core.policyHash[], output[272 .. 304]);
    copyBytes(proposal.question[], output[304 .. 336]);
    oracleVerifierMarker(marker);
    copyBytes(marker[], output[368 .. 400]);
    copyBytes(proposal.requestHash[], output[400 .. 432]);
    copyBytes(proposal.candidates[], output[432 .. 464]);
    put64(output, 464, core.nextSequence);
    put64(output, 472, core.policyEpoch);
    put64(output, 480, proposal.slot);
    put64(output, 488, proposal.slot + 1);
    put64(output, 496, proposal.deadline);
    put64(output, 504, proposal.maximumDebit);
    put64(output, 512, proposal.maximumLocked);
    copyBytes(proposal.purse[], output[536 .. 568]);
    output[600] = 3;
    copyBytes(registry[], output[608 .. 640]);
    copyBytes(target[], output[640 .. 672]);
    output[672] = 1;
    copyBytes(proposal.response[], output[680 .. 712]);
    output[744] = 1;
    put64(output, 824, proposal.storageDebit);
    copyBytes(proposal.response[], output[832 .. 864]);
    output[864] = proposal.decisionFormat;
    put64(output, 865, proposal.maximumDecisionDebit);
    output[873] = proposal.decisionPermission;
    SnapshotView view;
    if (inspectSnapshot(output, view) != SnapshotStatus.ok)
        return OracleActionStatus.shape;
    return validateOracleProfile(view);
}

OracleActionStatus validateOracleProfile(ref const SnapshotView view) @safe pure nothrow @nogc
{
    const(ubyte)[] bytes;
    view.bytes(bytes);
    SnapshotView checked;
    if (inspectSnapshot(bytes, checked) != SnapshotStatus.ok || view.profile() != CallProfile
            .nativeOracle)
        return OracleActionStatus.shape;
    ubyte[32] marker;
    oracleAbiMarker(marker);
    if (!keyEquals(view, SnapshotKey.executable, marker[]))
        return OracleActionStatus.profile;
    oracleVerifierMarker(marker);
    if (!keyEquals(view, SnapshotKey.verifier, marker[]))
        return OracleActionStatus.profile;
    const(ubyte)[] question, candidates, quote;
    view.key(SnapshotKey.job, question);
    view.key(SnapshotKey.dependencies, candidates);
    view.key(SnapshotKey.quote, quote);
    if (allZero(question) || allZero(candidates) || !allZero(quote))
        return OracleActionStatus.profile;
    static foreach (field; [
        SnapshotKey.program, SnapshotKey.agent, SnapshotKey.journal, SnapshotKey.target
    ])
        if (keyEquals(view, field, question))
            return OracleActionStatus.binding;
    foreach (i; 0 .. view.count())
    {
        const(ubyte)[] account;
        view.accountKey(i, account);
        if (equalBytes(question, account))
            return OracleActionStatus.binding;
    }
    if (view.outputLength() != 0 || view.number(SnapshotNumber.minimumOutput) != 0)
        return OracleActionStatus.profile;
    return OracleActionStatus.ok;
}

@safe pure nothrow @nogc
private OracleActionStatus bindQuestion(ref const SnapshotView snapshot,
        ref const ubyte[32] question, ref const OracleIntentView view)
{
    const profile = validateOracleProfile(snapshot);
    if (profile != OracleActionStatus.ok)
        return profile;
    if (!keyEquals(snapshot, SnapshotKey.job, question[]))
        return OracleActionStatus.binding;
    static foreach (i, name; ["purse", "requestHash", "candidates", "journal"])
        if (!keyEquals(snapshot, [
            SnapshotKey.purse, SnapshotKey.output,
            SnapshotKey.dependencies, SnapshotKey.journal
    ][i], __traits(getMember, view.state, name)[]))
            return OracleActionStatus.binding;
    const(ubyte)[] arguments;
    snapshot.arguments(arguments);
    if (number(arguments, 0) != view.state.storageDebit || !equalBytes(arguments[8 .. 40], view.state
            .response[]))
        return OracleActionStatus.binding;
    if (arguments[40] != view.state.decisionFormat || number(arguments, 41) != view.state
            .maximumDecisionDebit)
        return OracleActionStatus.binding;
    if (arguments[49] != view.state.decisionPermission)
        return OracleActionStatus.binding;
    return OracleActionStatus.ok;
}

/// Verify both persisted commitments; no caller-chosen request can replace the
/// wire bound by the action snapshot. The surrounding interpreter owns PDA/owner
/// authentication. Reload on every invocation and after any untrusted CPI.
void authenticateOracleQuestion(ref const OracleActionContext context,
        const(ubyte)[] record, ref Result!OracleIntentView output) @system nothrow @nogc
{
    Result!OracleIntentView loaded;
    authenticateOracleIntent(record, context.program, loaded);
    loaded.match!((ref const SlonError error) { fail(error.kind, error.detail, output); },
            (ref const OracleIntentView view) {
        const status = committedQuestion(context, view);
        if (status != 0)
            fail(ErrKind.badState, status, output);
        else
            ok(view, output);
    });
}

private ulong committedQuestion(ref const OracleActionContext context,
        ref const OracleIntentView view) @system nothrow @nogc
{
    ubyte[32] digest, id;
    const committed = commitSnapshot(context.snapshot, context.program, digest, id);
    if (committed != SnapshotStatus.ok)
        return cast(ulong) committed;
    SnapshotView snapshot;
    inspectSnapshot(context.snapshot, snapshot);
    const bound = snapshotMatchesJournal(snapshot, context.journal, digest);
    if (bound != SnapshotStatus.ok)
        return cast(ulong) bound;
    const matched = bindOracleIntent(context.core, context.journal, view);
    if (matched != OracleIntentStatus.ok)
        return cast(ulong) matched;
    return cast(ulong) bindQuestion(snapshot, context.question, view);
}

/// Build the prepared question from the exact admitted snapshot, rather than
/// accepting caller-manufactured lifecycle metadata. Storage provisioning and
/// Core admission must commit atomically in the enclosing transaction.
void prepareCommittedOracleQuestion(ref const OracleActionContext context,
        const(ubyte)[] wire, ref Result!(Plan!OracleIntent) output) @system nothrow @nogc
{
    OracleIntentView view;
    const status = constructQuestion(context, wire, view);
    if (status != 0)
        fail(ErrKind.badState, status, output);
    else
        prepareOracleIntent(context.core, context.journal, view, output);
}

private ulong constructQuestion(ref const OracleActionContext context,
        const(ubyte)[] wire, ref OracleIntentView view) @system nothrow @nogc
{
    ref const Core core = context.core;
    ref const Journal journal = context.journal;
    ref const ubyte[32] program = context.program;
    const bytes = context.snapshot;
    if (wire.length > oracleWireLimit)
        return OracleActionStatus.request;
    ubyte[32] digest, id;
    const committed = commitSnapshot(bytes, program, digest, id);
    if (committed != SnapshotStatus.ok)
        return cast(ulong) committed;
    SnapshotView snapshot;
    inspectSnapshot(bytes, snapshot);
    const bound = snapshotMatchesJournal(snapshot, journal, digest);
    if (bound != SnapshotStatus.ok)
        return cast(ulong) bound;
    const profile = validateOracleProfile(snapshot);
    if (profile != OracleActionStatus.ok)
        return cast(ulong) profile;
    view.wire = wire;
    ref OracleIntent state = view.state;
    state.revision = 1;
    state.phase = OracleIntentPhase.prepared;
    state.agent = core.agent;
    state.journal = core.journal;
    state.policy = core.policyHash;
    state.profile = journal.capabilityHash;
    state.intentHash = digest;
    copyKey(snapshot, SnapshotKey.purse, state.purse);
    copyKey(snapshot, SnapshotKey.dependencies, state.candidates);
    copyKey(snapshot, SnapshotKey.output, state.requestHash);
    const(ubyte)[] arguments;
    snapshot.arguments(arguments);
    state.storageDebit = number(arguments, 0);
    copyBytes(arguments[8 .. 40], state.response[]);
    state.decisionFormat = cast(DecisionFormat) arguments[40];
    state.maximumDecisionDebit = number(arguments, 41);
    state.decisionPermission = cast(DecisionPermission) arguments[49];
    static foreach (name; [
        "sequence", "policyEpoch", "preparedSlot", "earliestSlot", "deadlineSlot"
    ])
        __traits(getMember, state, name) = __traits(getMember, journal, name);
    state.requestLength = cast(ushort) wire.length;
    if (!oracleWireHash(wire, digest))
        return OracleActionStatus.hash;
    if (!equalBytes(digest[], state.requestHash[]))
        return OracleActionStatus.request;
    if (!oracleQuestionId(state, wire, program, state.id))
        return OracleActionStatus.hash;
    const valid = bindOracleIntent(core, journal, view);
    if (valid != OracleIntentStatus.ok)
        return cast(ulong) valid;
    OracleExpectation expected;
    decodeOracle(wire, expected.request);
    expected.payer = state.purse;
    if (!oracleAddress(expected, digest))
        return OracleActionStatus.hash;
    if (!equalBytes(digest[], state.response[]))
        return OracleActionStatus.binding;
    return cast(ulong) bindQuestion(snapshot, context.question, view);
}
