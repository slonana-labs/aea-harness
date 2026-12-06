/// Immutable retained advice and rejected-response evidence. Account authority is
/// established by the enclosing onchain interpreter, never these pure codecs.
module aea.decision_record;

import aea.bytes;
import aea.decision;
import aea.decision_codec;
import aea.json : JsonStatus;
import aea.slonad;
import aea.state : allZero;

@safe pure nothrow @nogc:

enum size_t decisionRecordBytes = 1024, decisionRecordHeader = 352;

struct DecisionMeta
{
    ubyte[32] agent, journal, question, questionId, response, bodyHash, policy, profile;
    ulong nonce, policyEpoch, retainedSlot, fulfilledSlot, storageDebit, parseStatus;
    DecisionFormat format;
    DecisionPermission permission;
}

struct RetainedDecision
{
package(aea):
    DecisionMeta meta;
    Decision advice;
}

static assert((Result!RetainedDecision).sizeof <= 1024);

private enum string[] keys = [
    "agent", "journal", "question", "questionId", "response", "bodyHash", "policy", "profile"
];
private enum string[] numbers = [
    "nonce", "policyEpoch", "retainedSlot", "fulfilledSlot", "storageDebit", "parseStatus"
];

private ulong get(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (i * 8);
    return value;
}

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (i * 8));
}

private bool rejection(ulong status)
{
    if (status >= JsonStatus.shape && status <= JsonStatus.missing)
        return true;
    return status >= DecisionStatus.shape && status <= DecisionStatus.format;
}

private bool validMeta(ref const DecisionMeta meta)
{
    if (meta.permission > DecisionPermission.exactReadChoice)
        return false;
    static foreach (name; keys)
        if (allZero(__traits(getMember, meta, name)[]))
            return false;
    if (meta.nonce == 0 || meta.policyEpoch == 0 || meta.fulfilledSlot == 0)
        return false;
    if (meta.retainedSlot < meta.fulfilledSlot || meta.format > DecisionFormat.quotedObject)
        return false;
    return meta.parseStatus == 0 || rejection(meta.parseStatus);
}

private bool valid(ref const RetainedDecision record)
{
    if (!validMeta(record.meta))
        return false;
    if (record.meta.parseStatus != 0)
        return record.advice == Decision.init;
    if (!validDecision(record.advice))
        return false;
    return record.advice.nonce == record.meta.nonce && record.advice.policyEpoch == record.meta
        .policyEpoch;
}

/// Metadata comes from authenticated question/response/account observations.
/// A malformed answer becomes durable rejection evidence, never a usable proposal.
void retainDecision(ref const DecisionMeta meta, ref const Result!Decision parsed,
        ref Result!RetainedDecision output)
{
    if (!validMeta(meta) || meta.parseStatus != 0)
    {
        fail(ErrKind.badState, DecisionStatus.record, output);
        return;
    }
    parsed.match!((ref const SlonError error) {
        if (error.kind != ErrKind.badInstruction && error.kind != ErrKind.capacity)
        {
            fail(error, output);
            return;
        }
        RetainedDecision next;
        next.meta = meta;
        next.meta.parseStatus = error.detail;
        if (!valid(next))
            fail(ErrKind.badState, DecisionStatus.record, output);
        else
            ok(next, output);
    }, (ref const Decision advice) {
        RetainedDecision next;
        next.meta = meta;
        next.advice = advice;
        if (!valid(next))
            fail(ErrKind.badState, DecisionStatus.binding, output);
        else
            ok(next, output);
    });
}

private void header(ref const DecisionMeta meta, ref ubyte[decisionRecordHeader] bytes)
{
    bytes[] = 0;
    static foreach (i, ch; "AEAHARN2")
        bytes[i] = ch;
    bytes[8] = 2;
    bytes[10] = 10;
    bytes[12] = 64;
    put!4(bytes[], 16, decisionRecordBytes - 64);
    put!8(bytes[], 20, 1);
    copyBytes(meta.agent[], bytes[28 .. 60]);
    static foreach (i, name; keys[1 .. $])
        copyBytes(__traits(getMember, meta, name)[], bytes[64 + i * 32 .. 96 + i * 32]);
    static foreach (i, name; numbers)
        put!8(bytes[], 288 + i * 8, __traits(getMember, meta, name));
    bytes[336] = meta.format;
    bytes[337] = meta.permission;
}

DecisionStatus encodeRetainedDecision(ref const RetainedDecision record, ubyte[] output)
{
    if (output.length != decisionRecordBytes || !valid(record))
        return DecisionStatus.record;
    ubyte[decisionRecordHeader] metadata;
    header(record.meta, metadata);
    ubyte[decisionBytes] advice;
    if (record.meta.parseStatus == 0 && encodeDecision(record.advice, advice[]) != DecisionStatus.ok)
        return DecisionStatus.record;
    copyBytes(metadata[], output[0 .. decisionRecordHeader]);
    copyBytes(advice[], output[decisionRecordHeader .. $]);
    return DecisionStatus.ok;
}

/// A rejected record intentionally exposes no advice alternative.
void retainedAdvice(ref const RetainedDecision record, ref Result!Decision output)
{
    if (!valid(record))
        fail(ErrKind.badState, DecisionStatus.record, output);
    else if (record.meta.parseStatus != 0)
        fail(ErrKind.badInstruction, record.meta.parseStatus, output);
    else
        ok(record.advice, output);
}

void readRetainedDecision(const(ubyte)[] bytes, ref Result!RetainedDecision output)
{
    if (bytes.length != decisionRecordBytes)
    {
        fail(ErrKind.badState, DecisionStatus.record, output);
        return;
    }
    RetainedDecision next;
    copyBytes(bytes[28 .. 60], next.meta.agent[]);
    static foreach (i, name; keys[1 .. $])
        copyBytes(bytes[64 + i * 32 .. 96 + i * 32], __traits(getMember, next.meta, name)[]);
    static foreach (i, name; numbers)
        __traits(getMember, next.meta, name) = get!8(bytes, 288 + i * 8);
    next.meta.format = cast(DecisionFormat) bytes[336];
    next.meta.permission = cast(DecisionPermission) bytes[337];
    ubyte[decisionRecordHeader] canonical;
    header(next.meta, canonical);
    if (!equalBytes(bytes[0 .. decisionRecordHeader], canonical[]) || !validMeta(next.meta))
    {
        fail(ErrKind.badState, DecisionStatus.record, output);
        return;
    }
    if (next.meta.parseStatus != 0)
    {
        if (!allZero(bytes[decisionRecordHeader .. $]))
            fail(ErrKind.badState, DecisionStatus.record, output);
        else
            ok(next, output);
        return;
    }
    Result!Decision parsed;
    readDecision(bytes[decisionRecordHeader .. $], parsed);
    retainDecision(next.meta, parsed, output);
}
