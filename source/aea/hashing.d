/// Runtime SHA-256 boundary. Descriptors use the documented C pointer/length ABI.
module aea.hashing;

extern (C) struct HashSlice
{
    const(ubyte)* data;
    ulong length;
}

static assert(HashSlice.sizeof == 16 && HashSlice.length.offsetof == 8);
extern (C) ulong sol_sha256(const(HashSlice)* slices, ulong count, ubyte* output) nothrow @nogc;

struct HashInput
{
    const(ubyte)[] prefix;
    const(ubyte)[] body;
    const(ubyte)[] tail;
}

/// A failed syscall cannot expose a partially written digest to the caller.
bool hashParts(scope ref const HashInput input, ref ubyte[32] output) @system nothrow @nogc
{
    HashSlice[3] descriptors;
    descriptors[0] = HashSlice(input.prefix.ptr, input.prefix.length);
    descriptors[1] = HashSlice(input.body.ptr, input.body.length);
    descriptors[2] = HashSlice(input.tail.ptr, input.tail.length);
    ubyte[32] staged;
    if (sol_sha256(descriptors.ptr, descriptors.length, staged.ptr) != 0)
        return false;
    output = staged;
    return true;
}
