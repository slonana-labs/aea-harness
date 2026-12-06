/// Read-only registry discovery probe; no persisted cursor or tool admission.
module registry_entry;

import aea.loader;
import aea.registry_input;
import aea.runtime_input;

extern (C) void sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    ubyte[registryOutputBytes] output;
    size_t length;
    const status = readRegistryEnvelope(input[0 .. extent], output, length);
    if (status == 0)
        sol_set_return_data(output.ptr, length);
    return status;
}
