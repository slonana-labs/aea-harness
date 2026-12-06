/// Owned MCP claims. Normalization grants no dispatch, signer or debit authority.
module aea.descriptor;

import aea.bytes : equalBytes, copyBytes;
import aea.json;
import aea.slonad;

@safe pure nothrow @nogc:

enum DescriptorStatus : ulong
{
    ok,
    shape = 780,
    unsupported,
    capacity,
    conflict,
    identifier,
    price,
    incomplete,
}

enum ValueType : ubyte
{
    invalid,
    boolean,
    u8,
    u16,
    u32,
    u64,
    i64,
    pubkey
}

enum FieldUse : ubyte
{
    argument,
    account,
    returned
}

enum AccountBinding : ubyte
{
    dynamic,
    payer,
    treasury,
    system,
    literal
}

struct ClaimField
{
    ushort offset;
    ubyte length;
    ValueType type;
    FieldUse use;
    ubyte flags; // bit 0 writable, bit 1 signer; claims, never privileges.
}

struct AccountClaim
{
    ubyte[32] key;
    AccountBinding binding;
}

/// Fixed owned storage. Construction is private; successful parsing is still
/// untrusted evidence. No caller can turn this type into an executable Plan.
struct ToolClaim
{
private:
    ClaimField[32] fields;
    AccountClaim[8] accounts;
    ubyte[352] text;
    ubyte[32] payee;
    ulong price;
    ulong dispatch;
    ushort used;
    ubyte fieldCount, accountCount, argumentCount, returnCount, nameLength, opcode;
    bool hasPrice, hasPayee, hasOpcode, gatewayVersion;
    ubyte declarations; // p=1, a=2, args=4, ret=8; absence is not an empty layout.

public:
@safe pure nothrow @nogc:
    ulong fee() const
    {
        return price;
    }

    bool feeKnown() const
    {
        return hasPrice;
    }

    bool payeeKnown() const
    {
        return hasPayee;
    }

    ulong nameHash() const
    {
        return dispatch;
    }

    bool walletOpcodeKnown() const
    {
        return hasOpcode;
    }

    ubyte walletOpcode() const
    {
        return opcode;
    }

    bool versioned() const
    {
        return gatewayVersion;
    }

    ubyte layoutDeclarations() const
    {
        return declarations;
    }

    bool argumentsKnown() const
    {
        return (declarations & 5) != 0;
    }

    bool returnsKnown() const
    {
        return (declarations & 8) != 0;
    }

    size_t count() const
    {
        return fieldCount;
    }

    size_t accountTotal() const
    {
        return accountCount;
    }

    size_t argumentTotal() const
    {
        return argumentCount;
    }

    size_t returnTotal() const
    {
        return returnCount;
    }

    bool field(size_t index, ref ClaimField output) const
    {
        output = ClaimField.init;
        if (index >= fieldCount)
            return false;
        output = fields[index];
        return true;
    }

    bool account(size_t index, ref AccountClaim output) const
    {
        output = AccountClaim.init;
        if (index >= accountCount)
            return false;
        output = accounts[index];
        return true;
    }

    bool name(ubyte[] output) const
    {
        return copyBytes(text[0 .. nameLength], output);
    }

    size_t nameSize() const
    {
        return nameLength;
    }

    bool fieldName(size_t index, ubyte[] output) const
    {
        if (index >= fieldCount)
            return false;
        const f = fields[index];
        return copyBytes(text[f.offset .. f.offset + f.length], output);
    }

    bool paymentKey(ubyte[] output) const
    {
        if (!hasPayee)
            return false;
        return copyBytes(payee[], output);
    }
}

static assert(ToolClaim.sizeof < 1000);
static assert((Result!ToolClaim).sizeof <= 1024);

private bool equals(string expected)(const(ubyte)[] value)
{
    if (value.length != expected.length)
        return false;
    static foreach (i, ch; expected)
        if (value[i] != ch)
            return false;
    return true;
}

private bool suffix(string ending)(const(ubyte)[] value)
{
    if (value.length < ending.length)
        return false;
    return equals!ending(value[$ - ending.length .. $]);
}

private bool identifier(const(ubyte)[] value, size_t limit)
{
    if (value.length == 0 || value.length > limit)
        return false;
    foreach (ch; value)
    {
        if (ch >= 'a' && ch <= 'z')
            continue;
        if (ch >= '0' && ch <= '9')
            continue;
        switch (ch)
        {
        case '_':
        case '.':
        case '/':
        case '-':
            break;
        default:
            return false;
        }
    }
    return true;
}

private ulong hashName(const(ubyte)[] name)
{
    ulong hash = 0xcbf29ce484222325UL;
    foreach (ch; name)
        hash = (hash ^ ch) * 0x100000001b3UL;
    return hash;
}

private DescriptorStatus textValue(ref const JsonView view, size_t index,
        ubyte[] output, ref size_t written)
{
    const status = stringValue(view, index, output, written);
    if (status == JsonStatus.ok)
        return DescriptorStatus.ok;
    return status == JsonStatus.shortOutput ? DescriptorStatus.capacity : DescriptorStatus.shape;
}

private bool objectAt(ref const JsonView view, size_t index)
{
    JsonNode node;
    return view.node(index, node) && node.kind == JsonKind.object;
}

/// Reject unknown structural properties rather than silently discarding a
/// possible constraint. Human descriptions are ignored after JSON validation.
private DescriptorStatus properties(string[] allowed)(ref const JsonView view, size_t index)
{
    if (!objectAt(view, index))
        return DescriptorStatus.shape;
    JsonNode node;
    view.node(index, node);
    const end = node.next;
    size_t at = index + 1;
    while (at < end)
    {
        ubyte[32] key = void;
        size_t length;
        const status = textValue(view, at, key[], length);
        if (status != DescriptorStatus.ok)
            return status;
        bool known;
        static foreach (name; allowed)
            known = known || equals!name(key[0 .. length]);
        if (!known)
            return DescriptorStatus.unsupported;
        if (!view.node(at + 1, node))
            return DescriptorStatus.shape;
        at = node.next;
    }
    return DescriptorStatus.ok;
}

private DescriptorStatus decimal(const(ubyte)[] input, ref ulong output)
{
    if (input.length == 0)
        return DescriptorStatus.price;
    ulong value;
    foreach (ch; input)
    {
        if (ch < '0' || ch > '9')
            return DescriptorStatus.price;
        const digit = ch - '0';
        if (value > (ulong.max - digit) / 10)
            return DescriptorStatus.price;
        value = value * 10 + digit;
    }
    output = value;
    return DescriptorStatus.ok;
}

private int hex(ubyte ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    return -1;
}

private bool keyValue(const(ubyte)[] value, ref ubyte[32] output)
{
    if (value.length != 64)
        return false;
    foreach (i; 0 .. 32)
    {
        const high = hex(value[2 * i]), low = hex(value[2 * i + 1]);
        if (high < 0 || low < 0)
            return false;
        output[i] = cast(ubyte)((high << 4) | low);
    }
    return true;
}

private DescriptorStatus payment(ref const JsonView view, ref ToolClaim claim)
{
    size_t index;
    ubyte[64] text = void;
    size_t length;
    if (member!"fee"(view, 0, index) == JsonStatus.ok)
    {
        claim.hasPrice = true;
        JsonNode node;
        view.node(index, node);
        if (node.kind == JsonKind.number)
        {
            if (unsignedNumber(view, index, claim.price) != JsonStatus.ok)
                return DescriptorStatus.price;
        }
        else
        {
            if (textValue(view, index, text[0 .. 20], length) != DescriptorStatus.ok)
                return DescriptorStatus.price;
            if (decimal(text[0 .. length], claim.price) != DescriptorStatus.ok)
                return DescriptorStatus.price;
        }
    }
    if (member!"pay"(view, 0, index) == JsonStatus.ok)
    {
        if (textValue(view, index, text[], length) != DescriptorStatus.ok)
            return DescriptorStatus.price;
        if (!keyValue(text[0 .. length], claim.payee))
            return DescriptorStatus.price;
        claim.hasPayee = true;
    }
    if (claim.price != 0 && !claim.hasPayee)
        return DescriptorStatus.price;
    return DescriptorStatus.ok;
}

private DescriptorStatus root(ref const JsonView view, ref ToolClaim claim)
{
    const status = properties!(["v", "name", "detail", "fee", "pay", "tools"])(view, 0);
    if (status != DescriptorStatus.ok)
        return status;
    size_t index, length;
    ubyte[32] text = void;
    if (member!"v"(view, 0, index) == JsonStatus.ok)
    {
        if (textValue(view, index, text[], length) != DescriptorStatus.ok)
            return DescriptorStatus.shape;
        if (!equals!"2024-11-05"(text[0 .. length]))
            return DescriptorStatus.unsupported;
        claim.gatewayVersion = true;
    }
    if (member!"name"(view, 0, index) == JsonStatus.ok)
    {
        JsonNode node;
        if (!view.node(index, node) || node.kind != JsonKind.string)
            return DescriptorStatus.shape;
    }
    if (member!"detail"(view, 0, index) == JsonStatus.ok)
    {
        if (textValue(view, index, text[], length) != DescriptorStatus.ok)
            return DescriptorStatus.shape;
        if (!equals!"tools/detail"(text[0 .. length]))
            return DescriptorStatus.unsupported;
    }
    return payment(view, claim);
}

private struct ToolIdentity
{
    ubyte[16] name;
    ulong dispatch;
    ubyte length, opcode;
    bool hasOpcode;
}

private DescriptorStatus toolName(ref const JsonView view, size_t tool, ref ToolIdentity claim)
{
    size_t index, length;
    if (member!"n"(view, tool, index) != JsonStatus.ok)
        return DescriptorStatus.shape;
    const status = textValue(view, index, claim.name[], length);
    if (status != DescriptorStatus.ok)
        return status;
    if (!identifier(claim.name[0 .. length], 16))
        return DescriptorStatus.identifier;
    claim.length = cast(ubyte) length;
    claim.dispatch = hashName(claim.name[0 .. length]);
    if (claim.dispatch == 0xf36aea2738a2b315UL || claim.dispatch == 0xf3ffb0ee861dbad8UL)
        return DescriptorStatus.conflict;
    if (member!"d"(view, tool, index) != JsonStatus.ok)
        return DescriptorStatus.ok;
    ubyte[2] opcode = void;
    if (textValue(view, index, opcode[], length) != DescriptorStatus.ok)
        return DescriptorStatus.shape;
    if (length == 0)
        return DescriptorStatus.shape;
    uint value;
    foreach (ch; opcode[0 .. length])
    {
        const digit = ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : hex(ch);
        if (digit < 0)
            return DescriptorStatus.shape;
        value = value * 16 + digit;
    }
    claim.opcode = cast(ubyte) value;
    claim.hasOpcode = true;
    return DescriptorStatus.ok;
}

private DescriptorStatus selectTool(ref const JsonView view, size_t ordinal, ref size_t selected)
{
    selected = size_t.max;
    size_t index;
    if (member!"tools"(view, 0, index) != JsonStatus.ok)
        return DescriptorStatus.shape;
    JsonNode node;
    if (!view.node(index, node) || node.kind != JsonKind.array)
        return DescriptorStatus.shape;
    const end = node.next;
    ulong[24] hashes;
    ushort[24] opcodes;
    size_t count, at = index + 1;
    while (at < end)
    {
        if (count == hashes.length)
            return DescriptorStatus.capacity;
        if (!objectAt(view, at))
            return DescriptorStatus.shape;
        ToolIdentity identity;
        const status = toolName(view, at, identity);
        if (status != DescriptorStatus.ok)
            return status;
        const opcode = identity.hasOpcode ? identity.opcode : 256;
        foreach (i; 0 .. count)
        {
            if (hashes[i] == identity.dispatch)
                return DescriptorStatus.conflict;
            if (opcode != 256 && opcodes[i] == opcode)
                return DescriptorStatus.conflict;
        }
        hashes[count] = identity.dispatch;
        opcodes[count] = cast(ushort) opcode;
        if (count == ordinal)
            selected = at;
        ++count;
        view.node(at, node);
        at = node.next;
    }
    return selected == size_t.max ? DescriptorStatus.incomplete : DescriptorStatus.ok;
}

private ValueType typeOf(const(ubyte)[] value)
{
    if (equals!"bool"(value))
        return ValueType.boolean;
    if (equals!"u8"(value))
        return ValueType.u8;
    if (equals!"u16"(value))
        return ValueType.u16;
    if (equals!"u32"(value))
        return ValueType.u32;
    if (equals!"u64"(value))
        return ValueType.u64;
    if (equals!"i64"(value))
        return ValueType.i64;
    if (equals!"pubkey"(value))
        return ValueType.pubkey;
    return ValueType.invalid;
}

private DescriptorStatus append(ref ToolClaim claim, const(ubyte)[] name, ref const ClaimField field)
{
    if (!identifier(name, 32))
        return DescriptorStatus.identifier;
    if (name.length > claim.text.length - claim.used)
        return DescriptorStatus.capacity;
    if (claim.fieldCount == claim.fields.length)
        return DescriptorStatus.capacity;
    if (field.use > FieldUse.returned)
        return DescriptorStatus.shape;
    final switch (field.use)
    {
    case FieldUse.argument:
        if (claim.argumentCount == 16)
            return DescriptorStatus.capacity;
        ++claim.argumentCount;
        break;
    case FieldUse.account:
        if (claim.accountCount == 8)
            return DescriptorStatus.capacity;
        ++claim.accountCount;
        break;
    case FieldUse.returned:
        if (claim.returnCount == 8)
            return DescriptorStatus.capacity;
        ++claim.returnCount;
        break;
    }
    foreach (old; claim.fields[0 .. claim.fieldCount])
    {
        if (old.use != field.use)
            continue;
        if (equalBytes(claim.text[old.offset .. old.offset + old.length], name))
            return DescriptorStatus.conflict;
    }
    ClaimField next = field;
    next.offset = claim.used;
    next.length = cast(ubyte) name.length;
    copyBytes(name, claim.text[claim.used .. $]);
    claim.used += cast(ushort) name.length;
    claim.fields[claim.fieldCount++] = next;
    return DescriptorStatus.ok;
}

private void roleOf(const(ubyte)[] name, ref ClaimField field)
{
    field.use = FieldUse.account;
    if (suffix!"_sw"(name))
        field.flags = 3;
    else if (suffix!"_s"(name))
        field.flags = 2;
    else if (suffix!"_w"(name))
        field.flags = 1;
    else if (suffix!"_r"(name))
        field.flags = 0;
    else
        field.use = FieldUse.argument;
}

private DescriptorStatus parameterType(ref const JsonView view, size_t index, ref ValueType output)
{
    JsonNode node;
    view.node(index, node);
    if (node.kind == JsonKind.object)
    {
        const status = properties!(["t", "d"])(view, index);
        if (status != DescriptorStatus.ok)
            return status;
        size_t type;
        if (member!"t"(view, index, type) != JsonStatus.ok)
            return DescriptorStatus.shape;
        index = type;
    }
    ubyte[8] text = void;
    size_t length;
    if (textValue(view, index, text[], length) != DescriptorStatus.ok)
        return DescriptorStatus.unsupported;
    output = typeOf(text[0 .. length]);
    return output == ValueType.invalid ? DescriptorStatus.unsupported : DescriptorStatus.ok;
}

private DescriptorStatus parameters(ref const JsonView view, size_t tool, ref ToolClaim claim)
{
    size_t index;
    if (member!"p"(view, tool, index) != JsonStatus.ok)
        return DescriptorStatus.incomplete;
    if (!objectAt(view, index))
        return DescriptorStatus.shape;
    claim.declarations |= 1;
    JsonNode node;
    view.node(index, node);
    const end = node.next;
    size_t at = index + 1;
    while (at < end)
    {
        ubyte[32] name = void;
        size_t length;
        auto status = textValue(view, at, name[], length);
        if (status != DescriptorStatus.ok)
            return status;
        ClaimField field;
        status = parameterType(view, at + 1, field.type);
        if (status != DescriptorStatus.ok)
            return status;
        roleOf(name[0 .. length], field);
        if (field.use == FieldUse.account && field.type != ValueType.pubkey)
            return DescriptorStatus.conflict;
        status = append(claim, name[0 .. length], field);
        if (status != DescriptorStatus.ok)
            return status;
        view.node(at + 1, node);
        at = node.next;
    }
    return DescriptorStatus.ok;
}

private size_t delimiter(const(ubyte)[] input, ubyte separator)
{
    foreach (i, ch; input)
        if (ch == separator)
            return i;
    return input.length;
}

private size_t fieldAt(ref const ToolClaim claim, FieldUse use, size_t ordinal)
{
    size_t count;
    foreach (i; 0 .. claim.fieldCount)
    {
        if (claim.fields[i].use != use)
            continue;
        if (count++ == ordinal)
            return i;
    }
    return size_t.max;
}

private DescriptorStatus typedItem(const(ubyte)[] item, ref ToolClaim claim,
        ref const ClaimField field, size_t ordinal)
{
    const colon = delimiter(item, ':');
    if (colon == item.length)
        return DescriptorStatus.shape;
    const name = item[0 .. colon];
    ClaimField next = field;
    next.type = typeOf(item[colon + 1 .. $]);
    if (next.type == ValueType.invalid)
        return DescriptorStatus.unsupported;
    if (ordinal == size_t.max)
        return append(claim, name, next);
    const at = fieldAt(claim, field.use, ordinal);
    if (at == size_t.max)
        return DescriptorStatus.conflict;
    const old = claim.fields[at];
    if (old.type != next.type)
        return DescriptorStatus.conflict;
    return equalBytes(claim.text[old.offset .. old.offset + old.length], name)
        ? DescriptorStatus.ok : DescriptorStatus.conflict;
}

private DescriptorStatus typedList(const(ubyte)[] input, ref ToolClaim claim, FieldUse use, bool merge)
{
    size_t at, count;
    while (at < input.length)
    {
        const end = at + delimiter(input[at .. $], ',');
        const field = ClaimField(0, 0, ValueType.invalid, use);
        const status = typedItem(input[at .. end], claim, field, merge ? count : size_t.max);
        if (status != DescriptorStatus.ok)
            return status;
        ++count;
        at = end + 1;
        if (at == input.length)
            return DescriptorStatus.shape;
    }
    if (merge && count != claim.argumentCount)
        return DescriptorStatus.conflict;
    return DescriptorStatus.ok;
}

private DescriptorStatus accountItem(const(ubyte)[] input, ref AccountClaim rule, ref ubyte flags)
{
    const colon = delimiter(input, ':');
    const role = input[0 .. colon];
    if (equals!"payer"(role))
        rule.binding = AccountBinding.payer;
    else if (equals!"treasury"(role))
        rule.binding = AccountBinding.treasury;
    else if (equals!"system"(role))
        rule.binding = AccountBinding.system;
    else
    {
        rule.binding = AccountBinding.literal;
        if (!keyValue(role, rule.key))
            return DescriptorStatus.identifier;
    }
    size_t at = colon;
    while (at < input.length)
    {
        if (input[at++] != ':')
            return DescriptorStatus.shape;
        const start = at;
        while (at < input.length && input[at] != ':')
        {
            ubyte bit;
            switch (input[at++])
            {
            case 'w':
                bit = 1;
                break;
            case 's':
                bit = 2;
                break;
            default:
                return DescriptorStatus.shape;
            }
            if ((flags & bit) != 0)
                return DescriptorStatus.conflict;
            flags |= bit;
        }
        if (at == start)
            return DescriptorStatus.shape;
    }
    return DescriptorStatus.ok;
}

private DescriptorStatus accountList(const(ubyte)[] input, ref ToolClaim claim, bool merge)
{
    size_t at, count;
    while (at < input.length)
    {
        if (count == 8)
            return DescriptorStatus.capacity;
        const end = at + delimiter(input[at .. $], ',');
        AccountClaim rule;
        ubyte flags;
        auto status = accountItem(input[at .. end], rule, flags);
        if (status != DescriptorStatus.ok)
            return status;
        if (merge)
        {
            const index = fieldAt(claim, FieldUse.account, count);
            if (index == size_t.max)
                return DescriptorStatus.conflict;
            if (claim.fields[index].flags != flags)
                return DescriptorStatus.conflict;
            if (!roleConsistent(claim, index, rule.binding))
                return DescriptorStatus.conflict;
        }
        else
        {
            // Compact-only account identities are positional, not invented names.
            if (claim.fieldCount == claim.fields.length)
                return DescriptorStatus.capacity;
            claim.fields[claim.fieldCount++] = ClaimField(0, 0, ValueType.pubkey, FieldUse.account, flags);
            ++claim.accountCount;
        }
        claim.accounts[count++] = rule;
        at = end + 1;
        if (at == input.length)
            return DescriptorStatus.shape;
    }
    return count == claim.accountCount ? DescriptorStatus.ok : DescriptorStatus.conflict;
}

private bool roleConsistent(ref const ToolClaim claim, size_t index, AccountBinding binding)
{
    const field = claim.fields[index];
    const full = claim.text[field.offset .. field.offset + field.length];
    const name = full[0 .. $ - (field.flags == 3 ? 3 : 2)];
    if (equals!"payer"(name))
        return binding == AccountBinding.payer;
    if (equals!"treasury"(name))
        return binding == AccountBinding.treasury;
    if (equals!"system"(name))
        return binding == AccountBinding.system;
    return true;
}

private DescriptorStatus compact(string key)(ref const JsonView view, size_t tool, ref ToolClaim claim, bool merge)
{
    size_t index;
    if (member!key(view, tool, index) != JsonStatus.ok)
        return DescriptorStatus.ok;
    ubyte[768] text = void;
    size_t length;
    const status = textValue(view, index, text[], length);
    if (status != DescriptorStatus.ok)
        return status;
    static if (key.length == 1)
    {
        claim.declarations |= 2;
        return accountList(text[0 .. length], claim, merge);
    }
    else static if (key[0] == 'r')
    {
        claim.declarations |= 8;
        return typedList(text[0 .. length], claim, FieldUse.returned, false);
    }
    else
    {
        claim.declarations |= 4;
        return typedList(text[0 .. length], claim, FieldUse.argument, merge);
    }
}

private DescriptorStatus normalize(ref const JsonView view, size_t ordinal, ref ToolClaim claim)
{
    auto status = root(view, claim);
    if (status != DescriptorStatus.ok)
        return status;
    size_t tool;
    status = selectTool(view, ordinal, tool);
    if (status != DescriptorStatus.ok)
        return status;
    status = properties!(["n", "d", "desc", "a", "args", "ret", "p"])(view, tool);
    if (status != DescriptorStatus.ok)
        return status;
    ToolIdentity identity;
    status = toolName(view, tool, identity);
    if (status != DescriptorStatus.ok)
        return status;
    copyBytes(identity.name[0 .. identity.length], claim.text[]);
    claim.nameLength = identity.length;
    claim.used = identity.length;
    claim.opcode = identity.opcode;
    claim.hasOpcode = identity.hasOpcode;
    claim.dispatch = identity.dispatch;
    status = parameters(view, tool, claim);
    const modern = status == DescriptorStatus.ok;
    if (!modern && status != DescriptorStatus.incomplete)
        return status;
    size_t index;
    if (!modern && member!"a"(view, tool, index) != JsonStatus.ok)
        return DescriptorStatus.incomplete;
    status = compact!"a"(view, tool, claim, modern);
    if (status != DescriptorStatus.ok)
        return status;
    status = compact!"args"(view, tool, claim, modern);
    if (status != DescriptorStatus.ok)
        return status;
    return compact!"ret"(view, tool, claim, false);
}

/// Call after verified return-data provenance and strict JSON parsing. Outputs
/// only owned claims. Executable pinning, dispatch profile, account binding,
/// budget admission and raw descriptor hashing remain independent requirements.
void normalizeTool(ref const JsonView view, size_t ordinal, ref Result!ToolClaim output)
{
    ToolClaim claim;
    const status = normalize(view, ordinal, claim);
    if (status != DescriptorStatus.ok)
    {
        fail(ErrKind.badInstruction, status, output);
        return;
    }
    ok(claim, output);
}

/// An index reference selects a description request, never an executable action.
struct DetailReference
{
    ubyte[16] name;
    ubyte length, opcode;
}

void selectDetail(ref const JsonView view, size_t ordinal, ref Result!DetailReference output)
{
    ToolClaim envelope;
    auto status = root(view, envelope);
    size_t index;
    if (status == DescriptorStatus.ok && member!"detail"(view, 0, index) != JsonStatus.ok)
        status = DescriptorStatus.incomplete;
    size_t selected;
    if (status == DescriptorStatus.ok)
        status = selectTool(view, ordinal, selected);
    if (status == DescriptorStatus.ok)
        status = properties!(["n", "d", "desc", "a", "args", "ret", "p"])(view, selected);
    ToolIdentity identity;
    if (status == DescriptorStatus.ok)
        status = toolName(view, selected, identity);
    if (status == DescriptorStatus.ok && !identity.hasOpcode)
        status = DescriptorStatus.incomplete;
    if (status != DescriptorStatus.ok)
    {
        fail(ErrKind.badState, status, output);
        return;
    }
    const reference = DetailReference(identity.name, identity.length, identity.opcode);
    ok(reference, output);
}

enum size_t claimRecordBytes = 1024;

private ulong claimNumber(const(ubyte)[] bytes, size_t at, size_t width)
{
    ulong value;
    foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

private void claimPut(ubyte[] bytes, size_t position, ulong value, size_t width)
{
    foreach (i; 0 .. width)
        bytes[position + i] = cast(ubyte)(value >> (8 * i));
}

/// Fixed canonical storage for an owned normalized claim; no authority is encoded.
DescriptorStatus encodeToolClaim(ref const ToolClaim claim, ubyte[] output)
{
    if (output.length != claimRecordBytes || claim.nameLength == 0)
        return DescriptorStatus.shape;
    ubyte[claimRecordBytes] encoded = void;
    clearClaimHalf(encoded, 0);
    clearClaimHalf(encoded, 512);
    static foreach (i, ch; "AEACLM01")
        encoded[i] = ch;
    encoded[8] = 1;
    encoded[16] = cast(ubyte)((claim.hasPrice ? 1 : 0) | (claim.hasPayee ? 2 : 0)
            | (claim.hasOpcode ? 4 : 0) | (claim.gatewayVersion ? 8 : 0));
    encoded[17] = claim.opcode;
    encoded[18] = claim.fieldCount;
    encoded[19] = claim.accountCount;
    encoded[20] = claim.argumentCount;
    encoded[21] = claim.returnCount;
    encoded[22] = claim.nameLength;
    encoded[23] = claim.declarations;
    claimPut(encoded[], 24, claim.price, 8);
    claimPut(encoded[], 32, claim.dispatch, 8);
    copyBytes(claim.payee[], encoded[40 .. 72]);
    copyBytes(claim.text[0 .. claim.nameLength], encoded[72 .. $]);
    size_t at = 72 + claim.nameLength;
    foreach (field; claim.fields[0 .. claim.fieldCount])
    {
        encoded[at++] = field.type;
        encoded[at++] = field.use;
        encoded[at++] = field.flags;
        encoded[at++] = field.length;
        copyBytes(claim.text[field.offset .. field.offset + field.length], encoded[at .. $]);
        at += field.length;
    }
    foreach (account; claim.accounts[0 .. claim.accountCount])
    {
        encoded[at++] = account.binding;
        copyBytes(account.key[], encoded[at .. at + 32]);
        at += 32;
    }
    claimPut(encoded[], 10, at, 2);
    copyBytes(encoded[], output);
    return DescriptorStatus.ok;
}

pragma(inline, false)
private void clearClaimHalf(ref ubyte[claimRecordBytes] bytes, size_t offset)
{
    bytes[offset .. offset + 512] = 0;
}

private bool zeroClaimBytes(const(ubyte)[] bytes)
{
    foreach (value; bytes)
        if (value != 0)
            return false;
    return true;
}

private DescriptorStatus claimHeader(const(ubyte)[] bytes, ref ToolClaim claim)
{
    if (bytes[16] > 15 || bytes[23] > 15 || (bytes[23] & 3) == 0)
        return DescriptorStatus.shape;
    claim.hasPrice = (bytes[16] & 1) != 0;
    claim.hasPayee = (bytes[16] & 2) != 0;
    claim.hasOpcode = (bytes[16] & 4) != 0;
    claim.gatewayVersion = (bytes[16] & 8) != 0;
    claim.opcode = bytes[17];
    claim.nameLength = bytes[22];
    claim.declarations = bytes[23];
    claim.price = claimNumber(bytes, 24, 8);
    claim.dispatch = claimNumber(bytes, 32, 8);
    copyBytes(bytes[40 .. 72], claim.payee[]);
    if (claim.nameLength > 16 || !identifier(bytes[72 .. 72 + claim.nameLength], 16))
        return DescriptorStatus.identifier;
    copyBytes(bytes[72 .. 72 + claim.nameLength], claim.text[]);
    claim.used = claim.nameLength;
    if (claim.dispatch != hashName(claim.text[0 .. claim.nameLength]))
        return DescriptorStatus.conflict;
    if (claim.dispatch == 0xf36aea2738a2b315UL || claim.dispatch == 0xf3ffb0ee861dbad8UL)
        return DescriptorStatus.conflict;
    return claimPresence(claim);
}

private DescriptorStatus claimPresence(ref const ToolClaim claim)
{
    if (!claim.hasOpcode && claim.opcode != 0)
        return DescriptorStatus.shape;
    if (!claim.hasPrice && claim.price != 0)
        return DescriptorStatus.price;
    if (!claim.hasPayee && !zeroClaimBytes(claim.payee[]))
        return DescriptorStatus.price;
    if (claim.price != 0 && !claim.hasPayee)
        return DescriptorStatus.price;
    if (!claim.argumentsKnown && claim.argumentCount != 0)
        return DescriptorStatus.shape;
    if (!claim.returnsKnown && claim.returnCount != 0)
        return DescriptorStatus.shape;
    return DescriptorStatus.ok;
}

private DescriptorStatus storedField(const(ubyte)[] bytes, ref size_t at, ref ToolClaim claim)
{
    if (at > bytes.length || bytes.length - at < 4)
        return DescriptorStatus.shape;
    ClaimField field;
    field.type = cast(ValueType) bytes[at++];
    field.use = cast(FieldUse) bytes[at++];
    field.flags = bytes[at++];
    field.length = bytes[at++];
    if (field.type < ValueType.boolean || field.type > ValueType.pubkey || field.use > FieldUse
            .returned)
        return DescriptorStatus.shape;
    if (field.flags > 3 || field.length > bytes.length - at)
        return DescriptorStatus.shape;
    if (field.use == FieldUse.account ? field.type != ValueType.pubkey : field.flags != 0)
        return DescriptorStatus.shape;
    const name = bytes[at .. at + field.length];
    if ((claim.declarations & 1) && field.use != FieldUse.returned)
    {
        ClaimField inferred;
        roleOf(name, inferred);
        if (inferred.use != field.use || inferred.flags != field.flags)
            return DescriptorStatus.conflict;
    }
    const status = appendStored(claim, name, field);
    at += field.length;
    return status;
}

private DescriptorStatus appendStored(ref ToolClaim claim, const(ubyte)[] name, ref const ClaimField field)
{
    if (field.use != FieldUse.account || name.length != 0)
        return append(claim, name, field);
    // Compact-only roles are positional. They intentionally have no invented name.
    if ((claim.declarations & 3) != 2)
        return DescriptorStatus.identifier;
    if (claim.accountCount == 8 || claim.fieldCount == claim.fields.length)
        return DescriptorStatus.capacity;
    claim.fields[claim.fieldCount++] = field;
    ++claim.accountCount;
    return DescriptorStatus.ok;
}

private DescriptorStatus storedAccounts(const(ubyte)[] bytes, ref size_t at, ref ToolClaim claim)
{
    foreach (i; 0 .. claim.accountCount)
    {
        if (at > bytes.length || bytes.length - at < 33)
            return DescriptorStatus.shape;
        ref AccountClaim rule = claim.accounts[i];
        rule.binding = cast(AccountBinding) bytes[at++];
        copyBytes(bytes[at .. at + 32], rule.key[]);
        at += 32;
        if (rule.binding > AccountBinding.literal)
            return DescriptorStatus.shape;
        if (rule.binding != AccountBinding.literal && !zeroClaimBytes(rule.key[]))
            return DescriptorStatus.shape;
    }
    return DescriptorStatus.ok;
}

/// Reconstruct owned fields, enforce canonical padding and clear output on failure.
DescriptorStatus decodeToolClaim(const(ubyte)[] bytes, ref ToolClaim output)
{
    output = ToolClaim.init;
    if (bytes.length != claimRecordBytes || bytes[18] > 32)
        return DescriptorStatus.shape;
    ToolClaim claim;
    auto status = claimHeader(bytes, claim);
    if (status != DescriptorStatus.ok)
        return status;
    const size_t end = cast(size_t) claimNumber(bytes, 10, 2);
    size_t at = 72 + claim.nameLength;
    if (end < at || end > bytes.length)
        return DescriptorStatus.shape;
    foreach (i; 0 .. bytes[18])
    {
        status = storedField(bytes[0 .. end], at, claim);
        if (status != DescriptorStatus.ok)
            return status;
    }
    if (claim.accountCount != bytes[19] || claim.argumentCount != bytes[20] || claim.returnCount != bytes[21])
        return DescriptorStatus.shape;
    status = storedAccounts(bytes[0 .. end], at, claim);
    if (status != DescriptorStatus.ok)
        return status;
    if (at != end || claimPresence(claim) != DescriptorStatus.ok)
        return DescriptorStatus.shape;
    ubyte[claimRecordBytes] canonical = void;
    if (encodeToolClaim(claim, canonical[]) != DescriptorStatus.ok)
        return DescriptorStatus.shape;
    if (!equalBytes(bytes, canonical[]))
        return DescriptorStatus.shape;
    output = claim;
    return DescriptorStatus.ok;
}
