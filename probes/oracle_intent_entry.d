/// Test ABI for retained intent reload and pure plans, never public spending authority.
module probes.oracle_intent_entry;

import aea.bytes;
import aea.loader;
import aea.runtime_input;
import aea.oracle_intent;
import aea.oracle_intent_record;
import aea.oracle_intent_hash;
import aea.oracle_response;
import aea.oracle_action;
import aea.protocol;
import aea.slonad;
import aea.handler;
import aea.state;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

private enum recordAt = 9 + coreBytes + journalBytes;
private enum tailAt = recordAt + oracleIntentBytes;

private void actionContext(const(ubyte)[] wire, ref const Context context,
        ref OracleActionContext output) @safe pure nothrow @nogc
{
    output.core = context.core;
    output.journal = context.journal;
    output.program = context.program;
    output.question[] = 17;
    output.snapshot = wire[tailAt .. $];
}

private struct Context
{
    Core core;
    Journal journal;
    OracleIntentView view;
    ubyte[32] program;
}

private ulong number(size_t width = 8)(const(ubyte)[] bytes, size_t at) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

pragma(inline, false)
private ulong load(const(ubyte)[] wire, ref Context context) @system nothrow @nogc
{
    if (wire.length < tailAt || wire[0] > 8)
        return OracleIntentStatus.shape;
    const size_t tail = wire[0] >= 7 ? 1088 : wire[0] == 2 ? 112 : wire[0] == 3 ? 104 : 0;
    if (wire.length != tailAt + tail)
        return OracleIntentStatus.shape;
    if (decodeCore(wire[9 .. 9 + coreBytes], context.core) != StateStatus.ok)
        return OracleIntentStatus.shape;
    if (decodeJournal(wire[9 + coreBytes .. recordAt], context.journal) != StateStatus.ok)
        return OracleIntentStatus.shape;
    Result!OracleIntentView loaded;
    if (wire[0] == 7)
    {
        OracleActionContext bound;
        actionContext(wire, context, bound);
        authenticateOracleQuestion(bound, wire[recordAt .. tailAt], loaded);
    }
    else
        authenticateOracleIntent(wire[recordAt .. tailAt], context.program, loaded);
    return loaded.match!((ref const SlonError error) => error.detail, (ref const OracleIntentView view) {
        context.view = view;
        return cast(ulong) bindOracleIntent(context.core, context.journal, view);
    });
}

private void issue(const(ubyte)[] tail, ref OracleIssue output) @safe pure nothrow @nogc
{
    copyBytes(tail[0 .. 32], output.receipt.response[]);
    static foreach (i, field; [
        "nonce", "createdSlot", "expirySlot", "fee", "responseRent",
        "registryTopup", "debit", "payerRemaining"
    ])
        __traits(getMember, output.receipt, field) = number(tail, 32 + i * 8);
    output.openingBalance = number(tail, 96);
    output.funded = number(tail, 104);
}

private void closure(const(ubyte)[] wire, ref OracleCloseObservation output) @safe pure nothrow @nogc
{
    const tail = wire[tailAt .. $];
    output.slot = number(wire, 1);
    output.receipt.refunded = number(tail, 0);
    output.receipt.payerBalance = number(tail, 8);
    ref OracleObservation evidence = output.receipt.evidence;
    evidence.disposition = cast(OracleDisposition) tail[16];
    evidence.outcome = tail[17];
    evidence.httpStatus = cast(ushort) number!2(tail, 18);
    evidence.fulfilledSlot = number(tail, 24);
    evidence.received = cast(uint) number!4(tail, 32);
    evidence.total = cast(uint) number!4(tail, 36);
    copyBytes(tail[40 .. 72], evidence.digest[]);
    copyBytes(tail[72 .. 104], evidence.fulfiller[]);
}

pragma(inline, false)
private ulong transition(const(ubyte)[] wire, ref Context context, ref ubyte effects)
@system nothrow @nogc
{
    Result!(Plan!OracleIntent) result;
    switch (wire[0])
    {
    case 8:
        OracleActionContext bound;
        actionContext(wire, context, bound);
        prepareCommittedOracleQuestion(bound, context.view.wire, result);
        break;
    case 1:
        prepareOracleIntent(context.core, context.journal, context.view, result);
        break;
    case 2:
        OracleIssue observed;
        issue(wire[tailAt .. $], observed);
        issueOracleIntent(context.core, context.journal, context.view, observed, result);
        break;
    case 3:
        OracleCloseObservation observed;
        closure(wire, observed);
        if (!allZero(wire[tailAt + 20 .. tailAt + 24]))
            return OracleIntentStatus.shape;
        closeOracleIntent(context.core, context.journal, context.view, observed, result);
        break;
    case 4:
        abandonOracleIntent(context.core, context.journal, context.view, number(wire, 1), result);
        break;
    default:
        return 0;
    }
    return result.match!((ref const SlonError error) => error.detail, (ref const Plan!OracleIntent plan) {
        if (plan.effectCount != 1 || plan.effects[0].tag != FxTag.persistOracleIntent)
            return cast(ulong) OracleIntentStatus.shape;
        effects = plan.effectCount;
        context.view.state = plan.state;
        return 0UL;
    });
}

pragma(inline, false)
private ulong summary(ubyte mode, ulong slot, ref const Context context, ubyte[] output)
@system nothrow @nogc
{
    copyBytes(context.view.state.id[], output[0 .. 32]);
    output[72] = context.view.state.phase;
    output[73] = 255;
    if (mode == 5)
    {
        ubyte[32] commitment;
        if (!oracleTerminalHash(context.view, context.program, commitment))
            return OracleIntentStatus.hash;
        Result!Instruction result;
        oracleIntentSettlement(context.core, context.journal, context.view, commitment, result);
        return result.match!((ref const SlonError error) => error.detail, (ref const Instruction value) {
            if (value.settlementVerified || value.recoveryVerified || value.settlement
                .resourcesReleased)
                return cast(ulong) OracleIntentStatus.shape;
            copyBytes(commitment[], output[32 .. 64]);
            put64(output, 64, value.settlement.spent);
            output[73] = value.op;
            return 0UL;
        });
    }
    if (mode == 6)
    {
        Result!OracleExpectation result;
        oracleIntentExpectation(context.view, slot, result);
        return result.match!((ref const SlonError error) => error.detail, (ref const OracleExpectation value) {
            put64(output, 80, value.createdSlot);
            return 0UL;
        });
    }
    return 0;
}

private ulong run(ubyte[] bytes, ref const Frame frame, ubyte[] output) @system nothrow @nogc
{
    Context context = void;
    copyBytes(bytes[frame.programOffset .. frame.programOffset + 32], context.program[]);
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    auto status = load(wire, context);
    if (status != 0)
        return status;
    OracleIntentView previous = context.view;
    status = transition(wire, context, output[74]);
    if (status != 0)
        return status;
    status = summary(wire[0], number(wire, 1), context, output);
    if (status != 0)
        return status;
    const at = frame.accounts[0].dataOffset;
    if (wire[0] >= 2 && wire[0] <= 4)
        return cast(ulong) rewriteOracleIntent(previous, context.view.state,
                bytes[at .. at + oracleIntentBytes]);
    return cast(ulong) encodeOracleIntent(context.view.state, context.view.wire, bytes[at .. at + oracleIntentBytes]);
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    if (runtimeExtent(input, extent) != DecodeStatus.ok)
        return OracleIntentStatus.shape;
    Frame frame;
    auto bytes = input[0 .. extent];
    if (decodeFrame(bytes, EnvelopeProfile.standard, frame) != DecodeStatus.ok)
        return OracleIntentStatus.shape;
    if (frame.count != 1 || frame.accounts[0].dataLength != oracleIntentBytes || !frame.accounts[0]
            .writable)
        return OracleIntentStatus.shape;
    ubyte[88] output;
    const status = run(bytes, frame, output[]);
    return status == 0 ? sol_set_return_data(output.ptr, output.length) : status;
}
