/// Funded creation and maintenance/admin entrypoint. Paid execution and dynamic
/// tool admission remain disabled until their authenticated adapters exist.
module harness;

import aea.loader;
import aea.persistence;
import aea.runtime_input;
import aea.creation;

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
    if (frame.instructionLength != 0 && bytes[frame.instructionOffset] == 0)
        return runCreateInstruction(bytes);
    return runPersistedInstruction(bytes);
}
