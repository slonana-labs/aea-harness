/// Account-backed maintenance/admin entrypoint. Feature admission and funded
/// initialization remain disabled until their authenticated adapters exist.
module harness;

import aea.loader;
import aea.persistence;
import aea.runtime_input;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    return runPersistedInstruction(input[0 .. extent]);
}
