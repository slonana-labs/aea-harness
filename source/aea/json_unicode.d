/// Strict Unicode scalar decoding for JSON strings. No allocation or normalization.
module aea.json_unicode;

@safe pure nothrow @nogc:

private bool hexQuad(const(ubyte)[] input, ref size_t at, ref uint value)
{
    value = 0;
    if (at > input.length || input.length - at < 4)
        return false;
    foreach (i; 0 .. 4)
    {
        const ch = input[at++];
        uint digit;
        if (ch >= '0' && ch <= '9')
            digit = ch - '0';
        else if (ch >= 'a' && ch <= 'f')
            digit = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F')
            digit = ch - 'A' + 10;
        else
            return false;
        value = value * 16 + digit;
    }
    return true;
}

private bool unicodeEscape(const(ubyte)[] input, ref size_t at, ref uint value)
{
    if (!hexQuad(input, at, value))
        return false;
    if (value < 0xd800 || value > 0xdfff)
        return true;
    if (value > 0xdbff)
        return false;
    if (at > input.length || input.length - at < 6)
        return false;
    if (input[at] != '\\' || input[at + 1] != 'u')
        return false;
    at += 2;
    uint low;
    if (!hexQuad(input, at, low))
        return false;
    if (low < 0xdc00 || low > 0xdfff)
        return false;
    value = 0x10000 + (value - 0xd800) * 1024 + low - 0xdc00;
    return true;
}

private bool escape(const(ubyte)[] input, ref size_t at, ref uint value)
{
    if (at >= input.length)
        return false;
    const ch = input[at++];
    switch (ch)
    {
    case '"':
    case '\\':
    case '/':
        value = ch;
        return true;
    case 'b':
        value = 8;
        return true;
    case 'f':
        value = 12;
        return true;
    case 'n':
        value = 10;
        return true;
    case 'r':
        value = 13;
        return true;
    case 't':
        value = 9;
        return true;
    case 'u':
        return unicodeEscape(input, at, value);
    default:
        return false;
    }
}

private bool utf8(const(ubyte)[] input, ref size_t at, ubyte lead, ref uint value)
{
    size_t trailing;
    uint minimum;
    if (lead >= 0xc2 && lead <= 0xdf)
    {
        trailing = 1;
        minimum = 0x80;
        value = lead & 0x1f;
    }
    else if (lead >= 0xe0 && lead <= 0xef)
    {
        trailing = 2;
        minimum = 0x800;
        value = lead & 0x0f;
    }
    else if (lead >= 0xf0 && lead <= 0xf4)
    {
        trailing = 3;
        minimum = 0x10000;
        value = lead & 7;
    }
    else
        return false;
    if (at > input.length || trailing > input.length - at)
        return false;
    foreach (i; 0 .. trailing)
    {
        const ch = input[at++];
        if ((ch & 0xc0) != 0x80)
            return false;
        value = (value << 6) | (ch & 0x3f);
    }
    if (value < minimum || value > 0x10ffff)
        return false;
    return value < 0xd800 || value > 0xdfff;
}

/// Decode one character within a JSON string's content, excluding its quotes.
/// On failure cursor/value are scratch and must not be consumed.
bool jsonPoint(const(ubyte)[] input, ref size_t at, ref uint value)
{
    if (at >= input.length)
        return false;
    const ch = input[at++];
    if (ch == '\\')
        return escape(input, at, value);
    if (ch < 0x20 || ch == '"')
        return false;
    if (ch < 0x80)
    {
        value = ch;
        return true;
    }
    return utf8(input, at, ch, value);
}

size_t pointWidth(uint value)
{
    if (value < 0x80)
        return 1;
    if (value < 0x800)
        return 2;
    if (value < 0x10000)
        return 3;
    return 4;
}

/// Caller supplies a validated scalar and sufficient output capacity.
void writePoint(uint value, ubyte[] output, ref size_t at)
{
    const width = pointWidth(value);
    if (at > output.length || width > output.length - at)
        return;
    if (width == 1)
    {
        output[at++] = cast(ubyte) value;
        return;
    }
    const uint mask = width == 2 ? 0xc0 : width == 3 ? 0xe0 : 0xf0;
    output[at++] = cast(ubyte)(mask | (value >> (6 * (width - 1))));
    foreach_reverse (i; 0 .. width - 1)
        output[at++] = cast(ubyte)(0x80 | ((value >> (6 * i)) & 0x3f));
}
