/// Bounded JSON syntax boundary. Parsed text remains untrusted capability data.
module aea.json;

import aea.json_unicode;
import aea.slonad;

@safe pure nothrow @nogc:

enum size_t jsonBytes = 1024;
// Maximum packed tape retaining Result!JsonView within one 1 KiB value.
enum size_t jsonNodes = 163;
enum size_t jsonDepth = 8;
enum size_t jsonKeyComparisons = 256;

enum JsonStatus : ulong
{
    ok,
    shape = 760,
    unicode,
    duplicate,
    limit,
    type,
    overflow,
    shortOutput,
    overlap,
    missing,
}

enum JsonKind : ubyte
{
    invalid,
    object,
    array,
    key,
    string,
    number,
    boolean,
    nullValue,
}

struct JsonNode
{
align(1):
    ushort start, end;
    ubyte next;
    JsonKind kind;
    ubyte parent = 255;
}

static assert(jsonNodes < ubyte.max);
static assert(JsonNode.sizeof == 7);

/// Internal tape packs bounded offsets and kind into one word. Public node
/// values keep their ordinary fields; no caller-controlled bitfields enter it.
private struct PackedNode
{
align(1):
    uint coordinates;
    ubyte next;
    ubyte parent = 255;

@safe pure nothrow @nogc:

    this(ref const JsonNode value)
    {
        coordinates = value.start | (cast(uint) value.end << 11) | (cast(uint) value.kind << 22);
        next = value.next;
        parent = value.parent;
    }

    @property ushort start() const
    {
        return cast(ushort)(coordinates & 2047);
    }

    @property ushort end() const
    {
        return cast(ushort)((coordinates >> 11) & 2047);
    }

    @property void end(ushort value)
    {
        coordinates = (coordinates & ~(2047U << 11)) | (cast(uint) value << 11);
    }

    @property JsonKind kind() const
    {
        return cast(JsonKind)(coordinates >> 22);
    }
}

static assert(jsonBytes <= 2047);
static assert(PackedNode.sizeof == 6);

/// Opaque token tape borrowing immutable-for-the-duration caller bytes. A caller
/// must reparse after any backing-buffer mutation or external CPI. No authority
/// may be persisted from a view; admission must construct its own bounded values.
struct JsonView
{
private:
    const(ubyte)[] input;
    PackedNode[jsonNodes] nodes;
    ushort used;

public:
@safe pure nothrow @nogc:
    size_t count() const
    {
        return used;
    }

    bool node(size_t index, ref JsonNode output) const
    {
        output = JsonNode.init;
        if (index >= used)
            return false;
        ref const PackedNode node = nodes[index];
        output = JsonNode(node.start, node.end, node.next, node.kind, node.parent);
        return true;
    }
}

static assert((Result!JsonView).sizeof <= 1024);

private enum Stage : ubyte
{
    firstKey,
    key,
    colon,
    objectValue,
    objectComma,
    firstValue,
    arrayValue,
    arrayComma,
}

private struct Level
{
    ushort node;
    Stage stage;
}

private struct Parser
{
    JsonView[] tape;
    ref JsonView view() @safe pure nothrow @nogc
    {
        return tape[0];
    }

    size_t at;
    Level[jsonDepth] levels;
    ubyte depth;
    uint[] keyHashes;
    size_t comparisons = jsonKeyComparisons;
}

private void whitespace(ref Parser p)
{
    while (p.at < p.view.input.length) switch (p.view.input[p.at])
    {
    case ' ':
    case '\t':
    case '\r':
    case '\n':
        ++p.at;
        break;
    default:
        return;
    }
}

private enum Equality : ubyte
{
    different,
    equal,
    limit
}

private Equality equalStrings(const(ubyte)[] a, const(ubyte)[] b, ref size_t remaining)
{
    size_t x, y;
    while (x < a.length && y < b.length)
    {
        if (remaining == 0)
            return Equality.limit;
        --remaining;
        uint left, right;
        if (!jsonPoint(a, x, left) || !jsonPoint(b, y, right))
            return Equality.different;
        if (left != right)
            return Equality.different;
    }
    return x == a.length && y == b.length ? Equality.equal : Equality.different;
}

private JsonStatus repeatedKey(ref Parser p, size_t start, ubyte parent, uint hash)
{
    foreach (size_t i; 0 .. p.view.used)
    {
        ref const PackedNode old = p.view.nodes[i];
        if (old.parent != parent || old.kind != JsonKind.key)
            continue;
        if (p.keyHashes[i] != hash)
            continue;
        const equality = equalStrings(p.view.input[old.start + 1 .. old.end - 1],
                p.view.input[start + 1 .. p.at - 1], p.comparisons);
        if (equality == Equality.limit)
            return JsonStatus.limit;
        if (equality == Equality.equal)
            return JsonStatus.duplicate;
    }
    return JsonStatus.ok;
}

private JsonStatus scalar(ref Parser p, JsonKind kind, size_t start, ubyte parent)
{
    if (p.view.used >= jsonNodes)
        return JsonStatus.limit;
    const index = p.view.used++;
    const value = JsonNode(cast(ushort) start, cast(ushort) p.at, cast(ubyte) p.view.used, kind, parent);
    p.view.nodes[index] = PackedNode(value);
    return JsonStatus.ok;
}

private JsonStatus stringValue(ref Parser p, JsonKind kind, ubyte parent)
{
    const start = p.at++;
    uint hash = 0x811c9dc5;
    while (p.at < p.view.input.length)
    {
        if (p.view.input[p.at] == '"')
        {
            ++p.at;
            if (kind == JsonKind.key)
            {
                const status = repeatedKey(p, start, parent, hash);
                if (status != JsonStatus.ok)
                    return status;
                if (p.view.used >= jsonNodes)
                    return JsonStatus.limit;
                p.keyHashes[p.view.used] = hash;
            }
            return scalar(p, kind, start, parent);
        }
        uint value;
        if (!jsonPoint(p.view.input, p.at, value))
            return JsonStatus.unicode;
        hash = (hash ^ value) * 0x01000193;
    }
    return JsonStatus.shape;
}

private bool digit(ubyte value)
{
    return value >= '0' && value <= '9';
}

private bool digits(ref Parser p)
{
    const start = p.at;
    while (p.at < p.view.input.length && digit(p.view.input[p.at]))
        ++p.at;
    return p.at != start;
}

private bool numberTail(ref Parser p)
{
    if (p.at < p.view.input.length && p.view.input[p.at] == '.')
    {
        ++p.at;
        if (!digits(p))
            return false;
    }
    if (p.at >= p.view.input.length)
        return true;
    if (p.view.input[p.at] != 'e' && p.view.input[p.at] != 'E')
        return true;
    ++p.at;
    if (p.at < p.view.input.length)
        if (p.view.input[p.at] == '+' || p.view.input[p.at] == '-')
            ++p.at;
    return digits(p);
}

private JsonStatus numberValue(ref Parser p, ubyte parent)
{
    const start = p.at;
    if (p.view.input[p.at] == '-')
        ++p.at;
    if (p.at >= p.view.input.length)
        return JsonStatus.shape;
    if (p.view.input[p.at] == '0')
        ++p.at;
    else if (!digits(p))
        return JsonStatus.shape;
    if (!numberTail(p))
        return JsonStatus.shape;
    return scalar(p, JsonKind.number, start, parent);
}

private JsonStatus literal(string word, JsonKind kind)(ref Parser p, ubyte parent)
{
    const start = p.at;
    if (word.length > p.view.input.length - p.at)
        return JsonStatus.shape;
    static foreach (i, ch; word)
        if (p.view.input[p.at + i] != ch)
            return JsonStatus.shape;
    p.at += word.length;
    return scalar(p, kind, start, parent);
}

private JsonStatus container(ref Parser p, JsonKind kind, ubyte parent)
{
    if (p.depth >= jsonDepth || p.view.used >= jsonNodes)
        return JsonStatus.limit;
    const index = p.view.used++;
    const value = JsonNode(cast(ushort) p.at++, 0, 0, kind, parent);
    p.view.nodes[index] = PackedNode(value);
    p.levels[p.depth++] = Level(index, kind == JsonKind.object ? Stage.firstKey : Stage.firstValue);
    return JsonStatus.ok;
}

private JsonStatus value(ref Parser p, ubyte parent)
{
    whitespace(p);
    if (p.at >= p.view.input.length)
        return JsonStatus.shape;
    switch (p.view.input[p.at])
    {
    case '{':
        return container(p, JsonKind.object, parent);
    case '[':
        return container(p, JsonKind.array, parent);
    case '"':
        return stringValue(p, JsonKind.string, parent);
    case 't':
        return literal!("true", JsonKind.boolean)(p, parent);
    case 'f':
        return literal!("false", JsonKind.boolean)(p, parent);
    case 'n':
        return literal!("null", JsonKind.nullValue)(p, parent);
    default:
        return numberValue(p, parent);
    }
}

private JsonStatus close(ref Parser p)
{
    ref PackedNode node = p.view.nodes[p.levels[p.depth - 1].node];
    node.end = cast(ushort)++p.at;
    node.next = cast(ubyte) p.view.used;
    --p.depth;
    return JsonStatus.ok;
}

private JsonStatus key(ref Parser p)
{
    ref Level level = p.levels[p.depth - 1];
    if (p.view.input[p.at] != '"')
        return JsonStatus.shape;
    level.stage = Stage.colon;
    return stringValue(p, JsonKind.key, cast(ubyte) level.node);
}

private JsonStatus comma(ref Parser p, ubyte terminator, Stage next)
{
    if (p.view.input[p.at] == terminator)
        return close(p);
    if (p.view.input[p.at] != ',')
        return JsonStatus.shape;
    ++p.at;
    p.levels[p.depth - 1].stage = next;
    return JsonStatus.ok;
}

private JsonStatus step(ref Parser p)
{
    whitespace(p);
    if (p.at >= p.view.input.length)
        return JsonStatus.shape;
    ref Level level = p.levels[p.depth - 1];
    if (level.stage > Stage.arrayComma)
        return JsonStatus.shape;
    final switch (level.stage)
    {
    case Stage.firstKey:
        return p.view.input[p.at] == '}' ? close(p) : key(p);
    case Stage.key:
        return key(p);
    case Stage.colon:
        if (p.view.input[p.at++] != ':')
            return JsonStatus.shape;
        level.stage = Stage.objectValue;
        return JsonStatus.ok;
    case Stage.objectValue:
        level.stage = Stage.objectComma;
        return value(p, cast(ubyte) level.node);
    case Stage.objectComma:
        return comma(p, '}', Stage.key);
    case Stage.firstValue:
        if (p.view.input[p.at] == ']')
            return close(p);
        goto case Stage.arrayValue;
    case Stage.arrayValue:
        level.stage = Stage.arrayComma;
        return value(p, cast(ubyte) level.node);
    case Stage.arrayComma:
        return comma(p, ']', Stage.arrayValue);
    }
}

void parseJson(const(ubyte)[] input, ref Result!JsonView output)
{
    if (input.length > jsonBytes)
    {
        fail(ErrKind.capacity, JsonStatus.limit, output);
        return;
    }
    // Separate bounded aggregates avoid unsupported >1 KiB SBF initialization.
    // Only the parser borrows this hash scratch; no scratch pointer escapes.
    uint[jsonNodes] hashes;
    JsonView[1] views;
    Parser parser;
    parser.tape = views[];
    parser.keyHashes = hashes[];
    parser.view.input = input;
    auto status = value(parser, 255);
    while (status == JsonStatus.ok && parser.depth != 0)
        status = step(parser);
    whitespace(parser);
    if (status == JsonStatus.ok && parser.at != input.length)
        status = JsonStatus.shape;
    if (status != JsonStatus.ok)
    {
        fail(status == JsonStatus.limit ? ErrKind.capacity : ErrKind.badInstruction, status, output);
        return;
    }
    ok(views[0], output);
}

private bool bounds(ref const JsonView view, size_t index, ref JsonNode node)
{
    if (!view.node(index, node))
        return false;
    if (node.start >= node.end || node.end > view.input.length)
        return false;
    return node.next > index && node.next <= view.used;
}

private bool stringBounds(ref const JsonView view, size_t index, ref JsonNode node)
{
    if (!bounds(view, index, node))
        return false;
    if (node.kind != JsonKind.string && node.kind != JsonKind.key)
        return false;
    if (node.end - node.start < 2)
        return false;
    return view.input[node.start] == '"' && view.input[node.end - 1] == '"';
}

private bool asciiEqual(const(ubyte)[] input, const(char)[] key)
{
    size_t at;
    foreach (ch; key)
    {
        if (ch > 0x7f)
            return false;
        uint point;
        if (!jsonPoint(input, at, point) || point != ch)
            return false;
    }
    return at == input.length;
}

/// Schema field lookup compares decoded keys. Unknown fields remain visible to
/// callers through the token tape; a higher-level schema decides whether allowed.
JsonStatus member(ref const JsonView view, size_t object, const(char)[] key, ref size_t index)
{
    index = size_t.max;
    JsonNode parent;
    if (!bounds(view, object, parent) || parent.kind != JsonKind.object)
        return JsonStatus.type;
    size_t at = object + 1;
    while (at < parent.next)
    {
        JsonNode name, child;
        if (!stringBounds(view, at, name) || name.kind != JsonKind.key)
            return JsonStatus.shape;
        if (at + 1 >= parent.next || !bounds(view, at + 1, child))
            return JsonStatus.shape;
        if (name.parent != object || child.parent != object || child.next > parent.next)
            return JsonStatus.shape;
        if (asciiEqual(view.input[name.start + 1 .. name.end - 1], key))
        {
            index = at + 1;
            return JsonStatus.ok;
        }
        at = child.next;
    }
    return JsonStatus.missing;
}

/// Literal schema lookups use immediate stack bytes on SBF, without rodata pointers.
JsonStatus member(string key)(ref const JsonView view, size_t object, ref size_t index)
{
    char[key.length] text = void;
    static foreach (i, ch; key)
        text[i] = ch;
    return member(view, object, text[], index);
}

private JsonStatus magnitude(const(ubyte)[] input, ref ulong value, ref bool negative)
{
    value = 0;
    negative = false;
    size_t at;
    if (input.length != 0 && input[0] == '-')
    {
        negative = true;
        ++at;
    }
    if (at == input.length)
        return JsonStatus.type;
    if (input[at] == '0' && input.length - at != 1)
        return JsonStatus.type;
    foreach (ch; input[at .. $])
    {
        if (!digit(ch))
            return JsonStatus.type;
        const n = cast(ulong)(ch - '0');
        if (value > (ulong.max - n) / 10)
            return JsonStatus.overflow;
        value = value * 10 + n;
    }
    return JsonStatus.ok;
}

JsonStatus unsignedNumber(ref const JsonView view, size_t index, ref ulong output)
{
    output = 0;
    JsonNode node;
    if (!bounds(view, index, node) || node.kind != JsonKind.number)
        return JsonStatus.type;
    ulong value;
    bool negative;
    const status = magnitude(view.input[node.start .. node.end], value, negative);
    if (status != JsonStatus.ok)
        return status;
    if (negative)
        return JsonStatus.type;
    output = value;
    return JsonStatus.ok;
}

JsonStatus signedNumber(ref const JsonView view, size_t index, ref long output)
{
    output = 0;
    JsonNode node;
    if (!bounds(view, index, node) || node.kind != JsonKind.number)
        return JsonStatus.type;
    ulong value;
    bool negative;
    const status = magnitude(view.input[node.start .. node.end], value, negative);
    if (status != JsonStatus.ok)
        return status;
    const ulong limit = negative ? cast(ulong) long.max + 1 : long.max;
    if (value > limit)
        return JsonStatus.overflow;
    if (negative && value == cast(ulong) long.max + 1)
        output = long.min;
    else
        output = negative ? -cast(long) value : cast(long) value;
    return JsonStatus.ok;
}

private bool literalEquals(string text)(const(ubyte)[] input)
{
    if (input.length != text.length)
        return false;
    static foreach (i, ch; text)
        if (input[i] != ch)
            return false;
    return true;
}

JsonStatus booleanValue(ref const JsonView view, size_t index, ref bool output)
{
    output = false;
    JsonNode node;
    if (!bounds(view, index, node) || node.kind != JsonKind.boolean)
        return JsonStatus.type;
    const input = view.input[node.start .. node.end];
    if (literalEquals!"true"(input))
    {
        output = true;
        return JsonStatus.ok;
    }
    return literalEquals!"false"(input) ? JsonStatus.ok : JsonStatus.type;
}

private bool overlaps(const(ubyte)[] a, const(ubyte)[] b) @trusted
{
    if (a.length == 0 || b.length == 0)
        return false;
    const size_t x = cast(size_t) a.ptr, y = cast(size_t) b.ptr;
    return x <= y ? y - x < a.length : x - y < b.length;
}

/// Decode once to size/validate, then emit. Error leaves output bytes unchanged.
/// Reject overlap with any source bytes, including text outside this token.
JsonStatus stringValue(ref const JsonView view, size_t index, ubyte[] output, ref size_t written)
{
    written = 0;
    JsonNode node;
    if (!stringBounds(view, index, node))
        return JsonStatus.type;
    const input = view.input[node.start + 1 .. node.end - 1];
    size_t at, size;
    while (at < input.length)
    {
        uint point;
        if (!jsonPoint(input, at, point))
            return JsonStatus.unicode;
        size += pointWidth(point);
    }
    if (size > output.length)
        return JsonStatus.shortOutput;
    if (overlaps(view.input, output))
        return JsonStatus.overlap;
    at = 0;
    while (at < input.length)
    {
        uint point;
        if (!jsonPoint(input, at, point))
            return JsonStatus.unicode;
        writePoint(point, output, written);
    }
    return JsonStatus.ok;
}
