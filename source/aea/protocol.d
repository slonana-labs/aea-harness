/// Source-pinned timer/oracle wire codecs. Successful encoding is not CPI authority.
module aea.protocol;
import aea.bytes;

@safe pure nothrow @nogc:

enum size_t maxTimerWire = 379;
enum size_t maxOracleWire = 4740;
enum WireStatus : ulong
{
    ok = 0,
    malformed = 300,
    invalid = 301,
    shortOutput = 302,
    overlap = 303
}

struct TimerRequest
{
    ubyte[32] program;
    ulong firstSlot;
    ulong period;
    ulong computeBudget;
    const(ubyte)[] accounts; // concatenated 32-byte keys, at most eight
    const(ubyte)[] callback;
}

struct OracleRequest
{
    ulong nonce;
    ubyte method;
    const(ubyte)[] url;
    const(ubyte)[] post;
    const(ubyte)[] path;
    uint maxResponse;
    ulong expirySlots;
    ubyte[32] callback;
    ulong fee;
}

private struct Reader
{
@safe pure nothrow @nogc:
    const(ubyte)[] bytes;
    size_t at;
    bool ok = true;
    bool take(size_t n, ref size_t offset)
    {
        if (!ok)
            return false;
        if (at > bytes.length)
        {
            ok = false;
            return false;
        }
        if (n > bytes.length - at)
        {
            ok = false;
            return false;
        }
        offset = at;
        at += n;
        return true;
    }

    ulong number(size_t n)
    {
        size_t offset;
        if (n > 8 || !take(n, offset))
        {
            ok = false;
            return 0;
        }
        ulong v;
        foreach (size_t i; 0 .. n)
            v |= cast(ulong) bytes[offset + i] << (i * 8);
        return v;
    }
}

private void put(ubyte[] output, size_t at, ulong value, size_t width)
{
    foreach (size_t i; 0 .. width)
        output[at + i] = cast(ubyte)(value >> (8 * i));
}

// Address comparison only: no pointer dereference or pointer construction. The
// subtraction form avoids wraparound when testing overlap of valid D slices.
private bool overlaps(const(ubyte)[] a, const(ubyte)[] b) @trusted
{
    if (a.length == 0 || b.length == 0)
        return false;
    const size_t x = cast(size_t) a.ptr;
    const size_t y = cast(size_t) b.ptr;
    return x <= y ? y - x < a.length : x - y < b.length;
}

WireStatus validateTimer(ref const TimerRequest r)
{
    if (r.accounts.length % 32 != 0 || r.accounts.length > 256)
        return WireStatus.invalid;
    if (r.callback.length > 64)
        return WireStatus.invalid;
    if (r.computeBudget == 0 || r.computeBudget > 1_000_000)
        return WireStatus.invalid;
    return WireStatus.ok;
}

WireStatus decodeTimer(const(ubyte)[] bytes, ref TimerRequest result)
{
    result = TimerRequest.init;
    if (bytes.length < 59 || bytes[0] != 0)
        return WireStatus.malformed;
    if (bytes[57] > 8 || bytes[58] > 64)
        return WireStatus.invalid;
    const size_t keys = cast(size_t) bytes[57] * 32;
    const size_t callback = bytes[58];
    if (bytes.length != 59 + keys + callback)
        return WireStatus.malformed;
    TimerRequest r;
    copyBytes(bytes[1 .. 33], r.program[]);
    Reader reader = Reader(bytes, 33);
    r.firstSlot = reader.number(8);
    r.period = reader.number(8);
    r.computeBudget = reader.number(8);
    r.accounts = bytes[59 .. 59 + keys];
    r.callback = bytes[59 + keys .. $];
    const WireStatus status = validateTimer(r);
    if (status != WireStatus.ok)
        return status;
    result = r;
    return WireStatus.ok;
}

WireStatus encodeTimer(ref const TimerRequest r, ubyte[] output, ref size_t written)
{
    written = 0;
    const WireStatus status = validateTimer(r);
    if (status != WireStatus.ok)
        return status;
    const size_t size = 59 + r.accounts.length + r.callback.length;
    if (output.length < size)
        return WireStatus.shortOutput;
    if (overlaps(output[0 .. size], r.accounts) || overlaps(output[0 .. size], r.callback))
        return WireStatus.overlap;
    output[0] = 0;
    copyBytes(r.program[], output[1 .. 33]);
    put(output, 33, r.firstSlot, 8);
    put(output, 41, r.period, 8);
    put(output, 49, r.computeBudget, 8);
    output[57] = cast(ubyte)(r.accounts.length / 32);
    output[58] = cast(ubyte) r.callback.length;
    copyBytes(r.accounts, output[59 .. 59 + r.accounts.length]);
    copyBytes(r.callback, output[59 + r.accounts.length .. size]);
    written = size;
    return WireStatus.ok;
}

private bool startsWith(string prefix)(const(ubyte)[] bytes)
{
    if (bytes.length < prefix.length)
        return false;
    static foreach (i, expected; prefix)
        if (bytes[i] != expected)
            return false;
    return true;
}

WireStatus validateOracle(ref const OracleRequest r)
{
    switch (r.method)
    {
    case 0:
        if (r.post.length != 0)
            return WireStatus.invalid;
        break;
    case 1:
        break;
    default:
        return WireStatus.invalid;
    }
    if (r.url.length == 0 || r.url.length > 512)
        return WireStatus.invalid;
    if (r.post.length > 4096 || r.path.length > 64)
        return WireStatus.invalid;
    if (r.maxResponse == 0 || r.maxResponse > 16_384)
        return WireStatus.invalid;
    if (r.expirySlots < 20 || r.expirySlots > 3000)
        return WireStatus.invalid;
    if (r.fee < 100_000)
        return WireStatus.invalid;
    if (!startsWith!"http://"(r.url) && !startsWith!"https://"(r.url))
        return WireStatus.invalid;
    foreach (b; r.url)
        if (b <= 0x20 || b == 0x7f)
            return WireStatus.invalid;
    return WireStatus.ok;
}

WireStatus decodeOracle(const(ubyte)[] bytes, ref OracleRequest result)
{
    result = OracleRequest.init;
    Reader reader = Reader(bytes);
    if (reader.number(1) != 0)
        return WireStatus.malformed;
    OracleRequest r;
    r.nonce = reader.number(8);
    r.method = cast(ubyte) reader.number(1);
    size_t offset;
    const size_t url = cast(size_t) reader.number(2);
    if (url > 512)
        return WireStatus.invalid;
    if (!reader.take(url, offset))
        return WireStatus.malformed;
    r.url = bytes[offset .. offset + url];
    const size_t post = cast(size_t) reader.number(2);
    if (post > 4096)
        return WireStatus.invalid;
    if (!reader.take(post, offset))
        return WireStatus.malformed;
    r.post = bytes[offset .. offset + post];
    const size_t path = cast(size_t) reader.number(2);
    if (path > 64)
        return WireStatus.invalid;
    if (!reader.take(path, offset))
        return WireStatus.malformed;
    r.path = bytes[offset .. offset + path];
    r.maxResponse = cast(uint) reader.number(4);
    r.expirySlots = reader.number(8);
    if (!reader.take(32, offset))
        return WireStatus.malformed;
    copyBytes(bytes[offset .. offset + 32], r.callback[]);
    r.fee = reader.number(8);
    if (!reader.ok || reader.at != bytes.length)
        return WireStatus.malformed;
    const WireStatus status = validateOracle(r);
    if (status != WireStatus.ok)
        return status;
    result = r;
    return WireStatus.ok;
}

WireStatus encodeOracle(ref const OracleRequest r, ubyte[] output, ref size_t written)
{
    written = 0;
    const WireStatus status = validateOracle(r);
    if (status != WireStatus.ok)
        return status;
    const size_t size = 68 + r.url.length + r.post.length + r.path.length;
    if (output.length < size)
        return WireStatus.shortOutput;
    static foreach (name; ["url", "post", "path"])
        if (overlaps(output[0 .. size], __traits(getMember, r, name)))
            return WireStatus.overlap;
    output[0] = 0;
    put(output, 1, r.nonce, 8);
    output[9] = r.method;
    size_t at = 10;
    put(output, at, r.url.length, 2);
    at += 2;
    copyBytes(r.url, output[at .. at + r.url.length]);
    at += r.url.length;
    put(output, at, r.post.length, 2);
    at += 2;
    copyBytes(r.post, output[at .. at + r.post.length]);
    at += r.post.length;
    put(output, at, r.path.length, 2);
    at += 2;
    copyBytes(r.path, output[at .. at + r.path.length]);
    at += r.path.length;
    put(output, at, r.maxResponse, 4);
    at += 4;
    put(output, at, r.expirySlots, 8);
    at += 8;
    copyBytes(r.callback[], output[at .. at + 32]);
    at += 32;
    put(output, at, r.fee, 8);
    written = size;
    return WireStatus.ok;
}

WireStatus encodeCancel(ulong timerId, ubyte[] output, ref size_t written)
{
    written = 0;
    if (timerId == 0)
        return WireStatus.invalid;
    if (output.length < 9)
        return WireStatus.shortOutput;
    output[0] = 1;
    put(output, 1, timerId, 8);
    written = 9;
    return WireStatus.ok;
}

WireStatus encodeClose(ubyte[] output, ref size_t written)
{
    written = 0;
    if (output.length < 1)
        return WireStatus.shortOutput;
    output[0] = 4;
    written = 1;
    return WireStatus.ok;
}
