/// Owned model proposals. Parsing never grants execution or spending authority.
module aea.decision;

import aea.bytes;
import aea.decision_values;
import aea.descriptor : ValueType;
import aea.json;
import aea.json_unicode;
import aea.slonad;
import aea.state : allZero;

@safe pure nothrow @nogc:

enum DecisionStatus : ulong
{
    ok,
    shape = 1160,
    schema,
    binding,
    arguments,
    capacity,
    text,
    format,
    record,
    hash,
    phase,
    temporal,
    budget,
}

enum DecisionKind : ubyte
{
    invalid,
    wait,
    call,
    inspect,
    offer,
    proposeSwarm,
}

/// A profile selects one exact representation; no heuristic content search.
enum DecisionFormat : ubyte
{
    object,
    quotedObject,
}

struct DecisionBinding
{
    ulong nonce, policyEpoch;
    ubyte[32] candidates;
}

/// Fixed owned values. Target/reference semantics depend on the total kind tag.
/// No raw instructions, accounts, signatures, prices or proof flags are accepted.
struct Decision
{
package(aea):
    DecisionBinding binding;
    ubyte[32] target, reference;
    ValueType[16] types;
    ubyte[256] arguments;
    ubyte[128] reason;
    ubyte[32][4] evidence;
    ushort argumentLength, reasonLength;
    ubyte argumentCount, evidenceCount;
    DecisionKind kind;
public:
@safe pure nothrow @nogc:
    DecisionKind tag() const
    {
        return kind;
    }

    ulong nonce() const
    {
        return binding.nonce;
    }

    ulong policyEpoch() const
    {
        return binding.policyEpoch;
    }
}

static assert((Result!Decision).sizeof <= 1024);

package(aea) size_t decisionWidth(ValueType type)
{
    if (type > ValueType.pubkey)
        return 0;
    final switch (type)
    {
    case ValueType.invalid:
        return 0;
    case ValueType.boolean:
    case ValueType.u8:
        return 1;
    case ValueType.u16:
        return 2;
    case ValueType.u32:
        return 4;
    case ValueType.u64:
    case ValueType.i64:
        return 8;
    case ValueType.pubkey:
        return 32;
    }
}

private ValueType argumentType(ref const JsonView view, size_t object)
{
    ubyte[8] name;
    size_t written;
    if (!stringField!"type"(view, object, name[], written))
        return ValueType.invalid;
    const text = name[0 .. written];
    static foreach (pair; [
            ["bool", "boolean"], ["u8", "u8"], ["u16", "u16"],
            ["u32", "u32"], ["u64", "u64"], ["i64", "i64"], ["pubkey", "pubkey"]
        ])
        if (textIs!(pair[0])(text))
            return __traits(getMember, ValueType, pair[1]);
    return ValueType.invalid;
}

private bool argumentValue(ref const JsonView view, size_t index, ValueType type, ubyte[] output)
{
    ulong number;
    if (type == ValueType.pubkey)
    {
        ubyte[32] key;
        if (!identity(view, index, key, false))
            return false;
        copyBytes(key[], output);
        return true;
    }
    if (type == ValueType.boolean)
    {
        bool value;
        if (booleanValue(view, index, value) != JsonStatus.ok)
            return false;
        number = value ? 1 : 0;
    }
    else if (type == ValueType.i64)
    {
        if (!signedValue(view, index, number))
            return false;
    }
    else if (!decimalValue(view, index, number))
        return false;
    if (output.length < 8 && number >= (1UL << (output.length * 8)))
        return false;
    foreach (i; 0 .. output.length)
        output[i] = cast(ubyte)(number >> (i * 8));
    return true;
}

private DecisionStatus arguments(ref const JsonView view, ref Decision next)
{
    size_t index;
    JsonNode array;
    if (member!"args"(view, 0, index) != JsonStatus.ok || !view.node(index, array)
            || array.kind != JsonKind.array)
        return DecisionStatus.arguments;
    size_t at = index + 1;
    while (at < array.next)
    {
        JsonNode value;
        if (!view.node(at, value) || !fieldCount(view, at, 2))
            return DecisionStatus.arguments;
        const type = argumentType(view, at);
        const width = decisionWidth(type);
        if (width == 0)
            return DecisionStatus.arguments;
        if (next.argumentCount == 16 || width > 256 - next.argumentLength)
            return DecisionStatus.capacity;
        size_t field;
        if (member!"value"(view, at, field) != JsonStatus.ok)
            return DecisionStatus.arguments;
        auto bytes = next.arguments[next.argumentLength .. next.argumentLength + width];
        if (!argumentValue(view, field, type, bytes))
            return DecisionStatus.arguments;
        next.types[next.argumentCount++] = type;
        next.argumentLength += width;
        at = value.next;
    }
    return DecisionStatus.ok;
}

package(aea) bool reasonValid(const(ubyte)[] text)
{
    size_t at;
    while (at < text.length)
    {
        const ch = text[at];
        if (ch < 0x20 || ch == 0x7f)
            return false;
        if (ch == '"' || ch == '\\')
        {
            ++at;
            continue;
        }
        uint point;
        if (!jsonPoint(text, at, point))
            return false;
    }
    return text.length != 0;
}

private DecisionStatus explanation(ref const JsonView view, ref Decision next)
{
    size_t written;
    if (!stringField!"reason"(view, 0, next.reason[], written)
            || !reasonValid(next.reason[0 .. written]))
        return DecisionStatus.text;
    next.reasonLength = cast(ushort) written;
    size_t index;
    JsonNode array;
    if (member!"evidence"(view, 0, index) != JsonStatus.ok || !view.node(index, array)
            || array.kind != JsonKind.array)
        return DecisionStatus.schema;
    size_t at = index + 1;
    while (at < array.next)
    {
        if (next.evidenceCount == 4)
            return DecisionStatus.capacity;
        JsonNode value;
        ubyte[32] id;
        if (!view.node(at, value) || !identity(view, at, id))
            return DecisionStatus.schema;
        foreach (i; 0 .. next.evidenceCount)
            if (equalBytes(id[], next.evidence[i][]))
                return DecisionStatus.schema;
        next.evidence[next.evidenceCount++] = id;
        at = value.next;
    }
    return DecisionStatus.ok;
}

private DecisionKind kind(ref const JsonView view)
{
    ubyte[16] name;
    size_t written;
    if (!stringField!"decision"(view, 0, name[], written))
        return DecisionKind.invalid;
    const text = name[0 .. written];
    static foreach (pair; [
            ["wait", "wait"], ["call", "call"], ["inspect", "inspect"],
            ["offer", "offer"], ["propose_swarm", "proposeSwarm"]
        ])
        if (textIs!(pair[0])(text))
            return __traits(getMember, DecisionKind, pair[1]);
    return DecisionKind.invalid;
}

private DecisionStatus payload(ref const JsonView view, ref Decision next)
{
    if (next.kind > DecisionKind.proposeSwarm)
        return DecisionStatus.schema;
    final switch (next.kind)
    {
    case DecisionKind.invalid:
        return DecisionStatus.schema;
    case DecisionKind.wait:
        return fieldCount(view, 0, 7) ? DecisionStatus.ok : DecisionStatus.schema;
    case DecisionKind.inspect:
        if (!fieldCount(view, 0, 8) || !identityField!"capability_id"(view, next.target))
            return DecisionStatus.schema;
        return DecisionStatus.ok;
    case DecisionKind.call:
        if (!fieldCount(view, 0, 9) || !identityField!"capability_id"(view, next.target))
            return DecisionStatus.schema;
        return arguments(view, next);
    case DecisionKind.offer:
        if (!fieldCount(view, 0, 10) || !identityField!"job_id"(view, next.target)
                || !identityField!"capability_id"(view, next.reference))
            return DecisionStatus.schema;
        return arguments(view, next);
    case DecisionKind.proposeSwarm:
        if (!fieldCount(view, 0, 9) || !identityField!"goal_id"(view, next.target)
                || !identityField!"agreement_id"(view, next.reference))
            return DecisionStatus.schema;
        return DecisionStatus.ok;
    }
}

private DecisionStatus normalize(ref const JsonView view, ref const DecisionBinding expected,
        ref Decision next)
{
    size_t index;
    ulong schemaVersion;
    if (member!"v"(view, 0, index) != JsonStatus.ok
            || unsignedNumber(view, index, schemaVersion) != JsonStatus.ok || schemaVersion != 1)
        return DecisionStatus.schema;
    if (!decimalField!"request_nonce"(view, next.binding.nonce)
            || !decimalField!"policy_epoch"(view, next.binding.policyEpoch)
            || !identityField!"candidate_set_hash"(view, next.binding.candidates))
        return DecisionStatus.schema;
    if (next.binding != expected)
        return DecisionStatus.binding;
    next.kind = kind(view);
    const explained = explanation(view, next);
    return explained == DecisionStatus.ok ? payload(view, next) : explained;
}

/// Binding must come from an authenticated retained question, never model text.
void parseDecision(const(ubyte)[] input, ref const DecisionBinding expected, ref Result!Decision output)
{
    if (expected.nonce == 0 || expected.policyEpoch == 0 || allZero(expected.candidates[]))
    {
        fail(ErrKind.badState, DecisionStatus.binding, output);
        return;
    }
    Result!JsonView parsed;
    parseJson(input, parsed);
    parsed.match!((ref const SlonError error) { fail(error, output); }, (ref const JsonView view) {
        Decision next;
        const status = normalize(view, expected, next);
        if (status != DecisionStatus.ok)
            fail(ErrKind.badInstruction, status, output);
        else
            ok(next, output);
    });
}

private bool whitespace(ubyte ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

/// Decode exactly one quoted JSON object. Native JSON-path extraction preserves
/// leaf quotes; this profile unwraps once and never searches an outer response.
private void quoted(const(ubyte)[] input, ref const DecisionBinding expected, ref Result!Decision output)
{
    size_t start, end = input.length;
    while (start < end && whitespace(input[start]))
        ++start;
    while (end > start && whitespace(input[end - 1]))
        --end;
    if (end - start < 2 || input[start] != '"' || input[end - 1] != '"')
    {
        fail(ErrKind.badInstruction, DecisionStatus.format, output);
        return;
    }
    const text = input[start + 1 .. end - 1];
    ubyte[1024] decoded = void;
    size_t at, written;
    while (at < text.length)
    {
        uint point;
        if (!jsonPoint(text, at, point))
        {
            fail(ErrKind.badInstruction, JsonStatus.unicode, output);
            return;
        }
        if (pointWidth(point) > decoded.length - written)
        {
            fail(ErrKind.capacity, DecisionStatus.capacity, output);
            return;
        }
        writePoint(point, decoded[], written);
    }
    parseDecision(decoded[0 .. written], expected, output);
}

void decodeDecision(const(ubyte)[] response, DecisionFormat format, ref const DecisionBinding expected,
        ref Result!Decision output)
{
    if (response.length > 4096)
    {
        fail(ErrKind.capacity, DecisionStatus.capacity, output);
        return;
    }
    if (format > DecisionFormat.quotedObject)
    {
        fail(ErrKind.badInstruction, DecisionStatus.format, output);
        return;
    }
    final switch (format)
    {
    case DecisionFormat.object:
        parseDecision(response, expected, output);
        return;
    case DecisionFormat.quotedObject:
        quoted(response, expected, output);
        return;
    }
}
