/// Controller-committed choices. Model selection never supplies account authority.
module aea.decision_choice;

import aea.bytes;
import aea.decision;
import aea.decision_record;
import aea.descriptor;
import aea.hashing;
import aea.slonad;
import aea.state;

enum size_t choiceHeaderBytes = 128, choiceBytes = 608, choiceLimit = 4;

enum ChoiceStatus : ulong
{
    ok,
    shape = 1180,
    binding,
    authority,
    policy,
    stale,
    selection,
    arguments,
    hash,
    address,
}

/// Borrowed immutable instruction preimage, authenticated by the retained decision.
struct ChoiceView
{
private:
    const(ubyte)[] raw;
    ubyte selected;
public:
@safe pure nothrow @nogc:
    void entry(ref const(ubyte)[] output) const
    {
        output = null;
        if (raw.length == 0)
            return;
        const start = choiceHeaderBytes + selected * choiceBytes;
        output = raw[start .. start + choiceBytes];
    }

    void goal(ref ubyte[32] output) const
    {
        output[] = 0;
        if (raw.length)
            copyBytes(raw[80 .. 112], output[]);
    }
}

@safe pure nothrow @nogc
private ulong number(size_t width)(const(ubyte)[] bytes, size_t at)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (i * 8);
    return value;
}

@safe pure nothrow @nogc
private ChoiceStatus arguments(const(ubyte)[] entry)
{
    const count = entry[73], length = number!2(entry, 74);
    if (count > 16 || length > 255)
        return ChoiceStatus.arguments;
    if (!allZero(entry[80 + count .. 96]) || !allZero(entry[96 + length .. 352]))
        return ChoiceStatus.shape;
    size_t at;
    foreach (i; 0 .. count)
    {
        const type = cast(ValueType) entry[80 + i];
        const width = decisionWidth(type);
        if (width == 0 || width > length - at)
            return ChoiceStatus.arguments;
        if (type == ValueType.boolean && entry[96 + at] > 1)
            return ChoiceStatus.arguments;
        at += width;
    }
    return at == length ? ChoiceStatus.ok : ChoiceStatus.arguments;
}

@safe pure nothrow @nogc
private ChoiceStatus entryShape(const(ubyte)[] entry)
{
    if (allZero(entry[0 .. 32]) || allZero(entry[32 .. 64]) || number!8(entry, 64) == 0)
        return ChoiceStatus.shape;
    if (entry[72] > 4 || !allZero(entry[76 .. 80]))
        return ChoiceStatus.shape;
    const count = entry[72];
    if (!allZero(entry[352 + count * 64 .. $]))
        return ChoiceStatus.shape;
    foreach (i; 0 .. count)
        foreach (j; 0 .. i)
            if (equalBytes(entry[352 + i * 64 .. 384 + i * 64], entry[352 + j * 64 .. 384 + j * 64]))
                return ChoiceStatus.binding;
    return arguments(entry);
}

@safe pure nothrow @nogc
private ChoiceStatus manifest(const(ubyte)[] bytes, ubyte selected)
{
    if (bytes.length < choiceHeaderBytes || bytes.length > choiceHeaderBytes + choiceLimit * choiceBytes)
        return ChoiceStatus.shape;
    static foreach (i, ch; "AEACHO01")
        if (bytes[i] != ch)
            return ChoiceStatus.shape;
    const count = bytes[9];
    if (bytes[8] != 1 || count == 0 || count > choiceLimit || selected >= count)
        return ChoiceStatus.shape;
    if (bytes.length != choiceHeaderBytes + count * choiceBytes || !allZero(bytes[10 .. 16]))
        return ChoiceStatus.shape;
    if (allZero(bytes[80 .. 112]))
        return ChoiceStatus.binding;
    foreach (i; 0 .. count)
    {
        const at = choiceHeaderBytes + i * choiceBytes;
        const status = entryShape(bytes[at .. at + choiceBytes]);
        if (status != ChoiceStatus.ok)
            return status;
        foreach (j; 0 .. i)
        {
            const old = choiceHeaderBytes + j * choiceBytes;
            if (equalBytes(bytes[at .. at + 32], bytes[old .. old + 32]))
                return ChoiceStatus.selection;
        }
    }
    return ChoiceStatus.ok;
}

@safe pure nothrow @nogc
private ChoiceStatus authority(ref const Core core, ref const RetainedDecision record, ulong slot)
{
    if (record.meta.permission != DecisionPermission.exactReadChoice || record.meta.parseStatus != 0)
        return ChoiceStatus.authority;
    if (record.advice.tag() != DecisionKind.call)
        return ChoiceStatus.selection;
    if (core.phase != Phase.idle || core.mode != Mode.active)
        return ChoiceStatus.authority;
    if (core.archivedSequence != record.meta.nonce || core.nextSequence == 0)
        return ChoiceStatus.stale;
    if (core.nextSequence - 1 != record.meta.nonce || slot < record.meta.retainedSlot)
        return ChoiceStatus.stale;
    if (record.meta.policyEpoch != core.policyEpoch || !equalBytes(record.meta.policy[], core
            .policyHash[]))
        return ChoiceStatus.policy;
    if (!equalBytes(record.meta.agent[], core.agent[]) || !equalBytes(record.meta.journal[], core
            .journal[]))
        return ChoiceStatus.binding;
    return ChoiceStatus.ok;
}

@safe pure nothrow @nogc
private ChoiceStatus bind(const(ubyte)[] bytes, ref const RetainedDecision record)
{
    if (!equalBytes(bytes[16 .. 48], record.meta.agent[]) || !equalBytes(bytes[48 .. 80], record.meta
            .policy[]))
        return ChoiceStatus.binding;
    if (number!8(bytes, 112) != record.meta.nonce || number!8(bytes, 120) != record.meta.policyEpoch)
        return ChoiceStatus.binding;
    return ChoiceStatus.ok;
}

/// Preimage hash is scoped to this program; the controller commits it before inference.
bool choiceHash(const(ubyte)[] bytes, ref const ubyte[32] program, ref ubyte[32] output)
@system nothrow @nogc
{
    output[] = 0;
    if (bytes.length > choiceHeaderBytes + choiceLimit * choiceBytes || allZero(program[]))
        return false;
    ubyte[48] prefix;
    static foreach (i, ch; "AEA-H2-CHOICES1")
        prefix[i] = ch;
    copyBytes(program[], prefix[16 .. 48]);
    const input = HashInput(prefix[], bytes, null);
    return hashParts(input, output);
}

struct ChoiceContext
{
    Core core;
    ubyte[32] program;
    ulong slot;
    ubyte selected;
}

/// Caller first authenticates the immutable decision account and canonical PDA.
void authenticateChoice(const(ubyte)[] bytes, ref const ChoiceContext context,
        ref const RetainedDecision record, ref Result!ChoiceView output) @system nothrow @nogc
{
    auto status = authority(context.core, record, context.slot);
    if (status == ChoiceStatus.ok)
        status = manifest(bytes, context.selected);
    if (status == ChoiceStatus.ok)
        status = bind(bytes, record);
    if (status != ChoiceStatus.ok)
    {
        fail(ErrKind.unauthorized, status, output);
        return;
    }
    ubyte[32] digest;
    if (!choiceHash(bytes, context.program, digest))
    {
        fail(ErrKind.badState, ChoiceStatus.hash, output);
        return;
    }
    if (!equalBytes(digest[], record.advice.binding.candidates[]))
    {
        fail(ErrKind.unauthorized, ChoiceStatus.binding, output);
        return;
    }
    ChoiceView next;
    next.raw = bytes;
    next.selected = context.selected;
    ok(next, output);
}

@safe pure nothrow @nogc
ChoiceStatus bindChoice(ref const ChoiceView choice, ref const Decision advice, ref const ToolClaim claim)
{
    const(ubyte)[] entry;
    choice.entry(entry);
    if (entry.length != choiceBytes || !equalBytes(entry[0 .. 32], advice.target[]))
        return ChoiceStatus.selection;
    if (entry[73] != advice.argumentCount || number!2(entry, 74) != advice.argumentLength)
        return ChoiceStatus.arguments;
    if (!equalBytes(entry[96 .. 96 + advice.argumentLength], advice.arguments[0 .. advice
            .argumentLength]))
        return ChoiceStatus.arguments;
    size_t argument;
    foreach (i; 0 .. claim.count)
    {
        ClaimField field;
        claim.field(i, field);
        if (field.use != FieldUse.argument)
            continue;
        if (argument >= advice.argumentCount || field.type != advice.types[argument])
            return ChoiceStatus.arguments;
        if (entry[80 + argument] != field.type)
            return ChoiceStatus.arguments;
        ++argument;
    }
    return argument == advice.argumentCount ? ChoiceStatus.ok : ChoiceStatus.arguments;
}

@safe pure nothrow @nogc
void choiceReadVerifier(ref ubyte[32] output)
{
    output[] = 0;
    static foreach (i, ch; "AEA-H2-CHOICE-READ1")
        output[i] = ch;
}
