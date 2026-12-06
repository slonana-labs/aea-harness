/// Strict scalar readers for model advice; decoded values confer no authority.
module aea.decision_values;

import aea.json;
import aea.state : allZero;

@safe pure nothrow @nogc:

package(aea) bool textIs(string expected)(const(ubyte)[] text)
{
    if (text.length != expected.length)
        return false;
    static foreach (i, ch; expected)
        if (text[i] != ch)
            return false;
    return true;
}

package(aea) bool decimal(const(ubyte)[] text, ref ulong output)
{
    output = 0;
    if (text.length == 0 || text.length > 20)
        return false;
    if (text.length > 1 && text[0] == '0')
        return false;
    ulong value;
    foreach (ch; text)
    {
        if (ch < '0' || ch > '9')
            return false;
        const digit = cast(ulong)(ch - '0');
        if (value > (ulong.max - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    output = value;
    return true;
}

package(aea) bool decimalValue(ref const JsonView view, size_t index, ref ulong output)
{
    output = 0;
    ubyte[20] text;
    size_t written;
    return stringValue(view, index, text[], written) == JsonStatus.ok
        && decimal(text[0 .. written], output);
}

package(aea) bool signedValue(ref const JsonView view, size_t index, ref ulong output)
{
    output = 0;
    ubyte[20] buffer;
    size_t written;
    if (stringValue(view, index, buffer[], written) != JsonStatus.ok || written == 0)
        return false;
    const text = buffer[0 .. written];
    const negative = text[0] == '-';
    ulong magnitude;
    if (!decimal(text[negative ? 1 : 0 .. $], magnitude))
        return false;
    const limit = negative ? cast(ulong) long.max + 1 : cast(ulong) long.max;
    if (magnitude > limit || (negative && magnitude == 0))
        return false;
    output = negative ? 0UL - magnitude : magnitude;
    return true;
}

private bool nibble(ubyte ch, ref ubyte value)
{
    if (ch >= '0' && ch <= '9')
        value = cast(ubyte)(ch - '0');
    else if (ch >= 'a' && ch <= 'f')
        value = cast(ubyte)(ch - 'a' + 10);
    else
        return false;
    return true;
}

/// Canonical lowercase hex: no base58 ambiguity, whitespace or truncation.
package(aea) bool identity(ref const JsonView view, size_t index, ref ubyte[32] output,
        bool nonzero = true)
{
    output[] = 0;
    ubyte[64] text;
    size_t written;
    if (stringValue(view, index, text[], written) != JsonStatus.ok || written != text.length)
        return false;
    ubyte[32] value;
    foreach (i; 0 .. 32)
    {
        ubyte high, low;
        if (!nibble(text[i * 2], high) || !nibble(text[i * 2 + 1], low))
            return false;
        value[i] = cast(ubyte)(high * 16 + low);
    }
    if (nonzero && allZero(value[]))
        return false;
    output = value;
    return true;
}

package(aea) bool stringField(string name)(ref const JsonView view, size_t object,
        ubyte[] output, ref size_t written)
{
    size_t index;
    written = 0;
    if (member!name(view, object, index) != JsonStatus.ok)
        return false;
    return stringValue(view, index, output, written) == JsonStatus.ok;
}

package(aea) bool identityField(string name)(ref const JsonView view, ref ubyte[32] output)
{
    size_t index;
    return member!name(view, 0, index) == JsonStatus.ok && identity(view, index, output);
}

package(aea) bool decimalField(string name)(ref const JsonView view, ref ulong output)
{
    size_t index;
    return member!name(view, 0, index) == JsonStatus.ok && decimalValue(view, index, output);
}

/// Count direct fields; the JSON parser already rejects decoded duplicate keys.
package(aea) bool fieldCount(ref const JsonView view, size_t object, size_t expected)
{
    JsonNode parent;
    if (!view.node(object, parent) || parent.kind != JsonKind.object)
        return false;
    size_t count, at = object + 1;
    while (at < parent.next)
    {
        JsonNode name, value;
        if (!view.node(at, name) || !view.node(at + 1, value))
            return false;
        if (name.kind != JsonKind.key || name.parent != object || value.parent != object)
            return false;
        if (value.next <= at + 1 || value.next > parent.next)
            return false;
        ++count;
        at = value.next;
    }
    return count == expected;
}
