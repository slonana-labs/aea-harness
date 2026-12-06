/// Canonical owned advice bytes; structural validity is not policy admission.
module aea.decision_codec;

import aea.bytes;
import aea.decision;
import aea.descriptor : ValueType;
import aea.slonad;
import aea.state : allZero;

@safe pure nothrow @nogc:

enum size_t decisionBytes = 672;

private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void put(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private bool validPayload(ref const Decision value)
{
    if (value.kind > DecisionKind.proposeSwarm)
        return false;
    const target = !allZero(value.target[]), reference = !allZero(value.reference[]);
    final switch (value.kind)
    {
    case DecisionKind.invalid:
        return false;
    case DecisionKind.wait:
        return !target && !reference && value.argumentCount == 0;
    case DecisionKind.inspect:
        return target && !reference && value.argumentCount == 0;
    case DecisionKind.call:
        return target && !reference;
    case DecisionKind.offer:
        return target && reference;
    case DecisionKind.proposeSwarm:
        return target && reference && value.argumentCount == 0;
    }
}

private bool validArguments(ref const Decision value)
{
    if (value.argumentCount > 16 || value.argumentLength > 256)
        return false;
    size_t at;
    foreach (i; 0 .. 16)
    {
        const type = value.types[i];
        if (i >= value.argumentCount)
        {
            if (type != ValueType.invalid)
                return false;
            continue;
        }
        const width = decisionWidth(type);
        if (width == 0 || width > value.argumentLength - at)
            return false;
        if (type == ValueType.boolean && value.arguments[at] > 1)
            return false;
        at += width;
    }
    return at == value.argumentLength && allZero(value.arguments[at .. $]);
}

private bool validEvidence(ref const Decision value)
{
    if (value.evidenceCount > 4)
        return false;
    foreach (i; 0 .. 4)
    {
        const empty = allZero(value.evidence[i][]);
        if (empty != (i >= value.evidenceCount))
            return false;
        if (empty)
            continue;
        foreach (j; 0 .. i)
            if (equalBytes(value.evidence[i][], value.evidence[j][]))
                return false;
    }
    return true;
}

package(aea) bool validDecision(ref const Decision value)
{
    if (value.binding.nonce == 0 || value.binding.policyEpoch == 0 || allZero(value.binding
            .candidates[]))
        return false;
    if (value.reasonLength == 0 || value.reasonLength > 128)
        return false;
    if (!reasonValid(value.reason[0 .. value.reasonLength]) || !allZero(value.reason[value
            .reasonLength .. $]))
        return false;
    return validPayload(value) && validArguments(value) && validEvidence(value);
}

/// No output writes occur on failure. The wire is not compiler struct layout.
DecisionStatus encodeDecision(ref const Decision value, ubyte[] output)
{
    if (output.length != decisionBytes || !validDecision(value))
        return DecisionStatus.record;
    ubyte[decisionBytes] bytes;
    bytes[0] = 1;
    bytes[1] = value.kind;
    bytes[2] = value.argumentCount;
    bytes[3] = value.evidenceCount;
    put!2(bytes[], 4, value.reasonLength);
    put!2(bytes[], 6, value.argumentLength);
    put!8(bytes[], 8, value.binding.nonce);
    put!8(bytes[], 16, value.binding.policyEpoch);
    copyBytes(value.binding.candidates[], bytes[24 .. 56]);
    copyBytes(value.target[], bytes[56 .. 88]);
    copyBytes(value.reference[], bytes[88 .. 120]);
    foreach (i; 0 .. 16)
        bytes[120 + i] = value.types[i];
    copyBytes(value.arguments[], bytes[136 .. 392]);
    copyBytes(value.reason[], bytes[392 .. 520]);
    foreach (i; 0 .. 4)
        copyBytes(value.evidence[i][], bytes[520 + i * 32 .. 552 + i * 32]);
    copyBytes(bytes[], output);
    return DecisionStatus.ok;
}

void readDecision(const(ubyte)[] bytes, ref Result!Decision output)
{
    if (bytes.length != decisionBytes || bytes[0] != 1 || !allZero(bytes[648 .. $]))
    {
        fail(ErrKind.badState, DecisionStatus.record, output);
        return;
    }
    Decision value;
    value.kind = cast(DecisionKind) bytes[1];
    value.argumentCount = bytes[2];
    value.evidenceCount = bytes[3];
    value.reasonLength = cast(ushort) number!2(bytes, 4);
    value.argumentLength = cast(ushort) number!2(bytes, 6);
    value.binding.nonce = number!8(bytes, 8);
    value.binding.policyEpoch = number!8(bytes, 16);
    copyBytes(bytes[24 .. 56], value.binding.candidates[]);
    copyBytes(bytes[56 .. 88], value.target[]);
    copyBytes(bytes[88 .. 120], value.reference[]);
    foreach (i; 0 .. 16)
        value.types[i] = cast(ValueType) bytes[120 + i];
    copyBytes(bytes[136 .. 392], value.arguments[]);
    copyBytes(bytes[392 .. 520], value.reason[]);
    foreach (i; 0 .. 4)
        copyBytes(bytes[520 + i * 32 .. 552 + i * 32], value.evidence[i][]);
    if (!validDecision(value))
        fail(ErrKind.badState, DecisionStatus.record, output);
    else
        ok(value, output);
}
