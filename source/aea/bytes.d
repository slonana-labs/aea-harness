/// Explicit bounded byte operations with no D runtime or libc dependency.
module aea.bytes;
@safe pure nothrow @nogc:

bool equalBytes(const(ubyte)[] a, const(ubyte)[] b)
{
    if (a.length != b.length)
        return false;
    uint difference;
    foreach (size_t i; 0 .. a.length)
        difference |= a[i] ^ b[i];
    return difference == 0;
}

/// Returns false without writes if output is short. Caller prevents overlap.
bool copyBytes(const(ubyte)[] input, ubyte[] output)
{
    if (output.length < input.length)
        return false;
    foreach (size_t i; 0 .. input.length)
        output[i] = input[i];
    return true;
}
