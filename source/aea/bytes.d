/// Explicit bounded byte operations with no D runtime or libc dependency.
module aea.bytes;
@safe pure nothrow @nogc:

bool equalBytes(const(ubyte)[] a, const(ubyte)[] b)
{
    if (a.length != b.length)
        return false;
    // Two views of the same bytes are equal. Immutability across CPI needs an
    // independently retained hash; comparing an alias cannot establish it.
    if (a.ptr == b.ptr)
        return true;
    uint difference;
    size_t i;
    // Bounded byte groups avoid alignment assumptions and reduce SBF loop cost.
    while (a.length - i >= 32)
    {
        static foreach (j; 0 .. 32)
            difference |= a[i + j] ^ b[i + j];
        i += 32;
    }
    foreach (size_t tail; i .. a.length)
        difference |= a[tail] ^ b[tail];
    return difference == 0;
}

/// Returns false without writes if output is short. Caller prevents overlap.
bool copyBytes(const(ubyte)[] input, ubyte[] output)
{
    if (output.length < input.length)
        return false;
    size_t i;
    while (input.length - i >= 32)
    {
        static foreach (j; 0 .. 32)
            output[i + j] = input[i + j];
        i += 32;
    }
    foreach (size_t tail; i .. input.length)
        output[tail] = input[tail];
    return true;
}
