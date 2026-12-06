/// Onchain MCP discovery and authenticated obligation reads.
module kernel;

import aea.job_mcp : CommandView, commandView, describe, selector, toolsList, toolsDetail;
import aea.job_read : readJob;
import aea.job_state : JobStatus;
import aea.job_wire : KernelOp, JobWire, decodeJobWire;
import aea.slonad : Result, SlonError, match;
import aea.loader;
import aea.runtime_input : runtimeExtent;

private ulong run(const(ubyte)[] bytes, ref const JobWire wire) @system nothrow @nogc
{
    switch (wire.opcode)
    {
    case KernelOp.status:
        return readJob(bytes, false);
    case KernelOp.result:
        return readJob(bytes, true);
    default:
        return JobStatus.shape;
    }
}

private ulong dispatch(const(ubyte)[] bytes, ref const Frame frame) @system nothrow @nogc
{
    const instruction = bytes[frame.instructionOffset .. frame.programOffset];
    switch (selector(instruction))
    {
    case toolsList:
    case toolsDetail:
        return describe(instruction, frame.count);
    default:
        CommandView command;
        if (!commandView(instruction, command))
            return JobStatus.shape;
        Result!JobWire decoded;
        decodeJobWire(command.opcode, command.wire[1 .. $], decoded);
        return decoded.match!((ref const SlonError error) => error.detail,
                (ref const JobWire wire) => run(bytes, wire));
    }
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const measured = runtimeExtent(input, extent);
    if (measured != DecodeStatus.ok)
        return measured;
    const bytes = input[0 .. extent];
    Frame frame;
    const parsed = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    return parsed == DecodeStatus.ok ? dispatch(bytes, frame) : cast(ulong) parsed;
}
