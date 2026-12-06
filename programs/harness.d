/// Funded creation, durable discovery and maintenance/admin. Paid execution and dynamic
/// tool execution remain disabled until their authenticated adapters exist.
module harness;

import aea.loader;
import aea.persistence;
import aea.runtime_input;
import aea.creation;
import aea.discovery_input;
import aea.mcp;
import aea.probe_input;
import aea.capability_input;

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
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    const hash = selector(wire);
    if (hash == toolsList || hash == toolsDetail)
        return describe(wire, frame.count);
    CommandView command;
    if (!commandView(wire, command))
        return runPersistedInstruction(bytes);
    switch (command.opcode)
    {
    case 0:
        return runCreateInstruction(bytes);
    case 3:
        return runDiscoveryInstruction(bytes);
    case 4:
        return runProbeInstruction(bytes);
    case 0x3c:
        return runCapabilityInstruction(bytes);
    default:
        return runPersistedInstruction(bytes);
    }
}
