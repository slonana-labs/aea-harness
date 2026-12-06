/// Oracle intent commitments and authenticated reload. Account owner/PDA remain caller checks.
module aea.oracle_intent_hash;

import aea.bytes;
import aea.hashing;
import aea.oracle_intent;
import aea.oracle_intent_record;
import aea.oracle_response;
import aea.protocol;
import aea.slonad;
import aea.state : allZero;

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

bool oracleWireHash(const(ubyte)[] wire, ref ubyte[32] output) @system nothrow @nogc
{
    output[] = 0;
    if (wire.length > oracleWireLimit)
        return false;
    ubyte[16] domain;
    static foreach (i, ch; "AEA-H2-ORACLE1")
        domain[i] = ch;
    const input = HashInput(domain[], wire, null);
    return hashParts(input, output);
}

/// Immutable identity excludes lifecycle progress and its own id. The original
/// request and the Core action commitment remain bound after response cleanup.
/// Initial construction may call this with id zero before validating the record.
bool oracleQuestionId(ref const OracleIntent state, const(ubyte)[] wire,
        ref const ubyte[32] program, ref ubyte[32] output) @system nothrow @nogc
{
    output[] = 0;
    if (wire.length > oracleWireLimit || allZero(program[]))
        return false;
    ubyte[394] prefix;
    static foreach (i, ch; "AEA-H2-QUESTION3")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    static foreach (i, name; [
        "agent", "journal", "purse", "response", "policy", "profile",
        "candidates", "requestHash", "intentHash"
    ])
        copyBytes(__traits(getMember, state, name)[], prefix[48 + i * 32 .. 80 + i * 32]);
    static foreach (i, name; [
        "sequence", "policyEpoch", "preparedSlot", "earliestSlot",
        "deadlineSlot", "storageDebit"
    ])
        put64(prefix[], 336 + i * 8, __traits(getMember, state, name));
    prefix[384] = state.decisionFormat;
    put64(prefix[], 385, state.maximumDecisionDebit);
    prefix[393] = state.decisionPermission;
    const input = HashInput(prefix[], wire, null);
    return hashParts(input, output);
}

/// Hash the canonical terminal record metadata and exact request. Unused zero
/// capacity is validated by the codec and need not add syscall hashing work.
bool oracleTerminalHash(ref const OracleIntentView view, ref const ubyte[32] program,
        ref ubyte[32] output) @system nothrow @nogc
{
    output[] = 0;
    if (allZero(program[]) || validateOracleIntent(view.state, view.wire) != OracleIntentStatus.ok)
        return false;
    if (view.state.phase != OracleIntentPhase.closed && view.state.phase != OracleIntentPhase
            .abandoned)
        return false;
    ubyte[48] prefix;
    static foreach (i, ch; "AEA-H2-ORCDONE1")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    ubyte[oracleIntentHeader] header;
    oracleIntentHeaderBytes(view.state, header);
    const input = HashInput(prefix[], header[], view.wire);
    return hashParts(input, output);
}

private OracleIntentStatus commitments(ref const OracleIntentView view, ref const ubyte[32] program)
@system nothrow @nogc
{
    if (allZero(program[]))
        return OracleIntentStatus.binding;
    ubyte[32] digest;
    if (!oracleWireHash(view.wire, digest))
        return OracleIntentStatus.hash;
    if (!equalBytes(digest[], view.state.requestHash[]))
        return OracleIntentStatus.commitment;
    if (!oracleQuestionId(view.state, view.wire, program, digest))
        return OracleIntentStatus.hash;
    if (!equalBytes(digest[], view.state.id[]))
        return OracleIntentStatus.commitment;
    OracleExpectation expected;
    decodeOracle(view.wire, expected.request);
    expected.payer = view.state.purse;
    if (!oracleAddress(expected, digest))
        return OracleIntentStatus.hash;
    return equalBytes(digest[], view.state.response[]) ? OracleIntentStatus.ok : OracleIntentStatus
        .binding;
}

void authenticateOracleIntent(const(ubyte)[] bytes, ref const ubyte[32] program,
        ref Result!OracleIntentView output) @system nothrow @nogc
{
    OracleIntentView view;
    auto status = decodeOracleIntent(bytes, view);
    if (status == OracleIntentStatus.ok)
        status = commitments(view, program);
    if (status != OracleIntentStatus.ok)
        fail(ErrKind.badState, status, output);
    else
        ok(view, output);
}
