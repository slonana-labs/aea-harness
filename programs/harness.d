/// Funded creation, durable discovery and maintenance/admin. Paid execution and dynamic
/// tool admission remain disabled until their authenticated adapters exist.
module harness;

import aea.loader;
import aea.persistence;
import aea.runtime_input;
import aea.creation;
import aea.discovery_input;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    auto bytes = input[0 .. extent];
    Frame frame;
    const decoded = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    if (frame.instructionLength == 0)
        return runPersistedInstruction(bytes);
    switch (bytes[frame.instructionOffset])
    {
    case 0:
        return runCreateInstruction(bytes);
    case 3:
        return runDiscoveryInstruction(bytes);
    default:
        return runPersistedInstruction(bytes);
    }
}
