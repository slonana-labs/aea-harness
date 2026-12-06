/// Public obligation kernel: authenticated service, custody and remedies.
module kernel;

import aea.job_paid_mcp : CommandView, commandView, describe, selector, toolsList, toolsDetail;
import aea.job_offer : offerJob;
import aea.job_transition : transitionJob;
import aea.job_read : readJob;
import aea.job_state : JobStatus;
import aea.job_wire : KernelOp, JobWire, decodeJobWire;
import aea.slonad : Result, SlonError, match;
import aea.loader;
import aea.runtime_input : kernelRuntimeExtent;

private ulong run(ubyte[] bytes, ref const JobWire wire) @system nothrow @nogc
{
    switch (wire.opcode)
    {
    case KernelOp.offer:
        return offerJob(bytes, wire.offer);
    case KernelOp.accept:
    case KernelOp.submit:
    case KernelOp.pay:
    case KernelOp.expire:
    case KernelOp.cancel:
    case KernelOp.declareFailure:
    case KernelOp.sweep:
        return transitionJob(bytes, wire.command);
    case KernelOp.status:
        return readJob(bytes, false);
    case KernelOp.result:
        return readJob(bytes, true);
    default:
        return JobStatus.shape;
    }
}

private ulong dispatch(ubyte[] bytes, ref const Frame frame) @system nothrow @nogc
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
    const measured = kernelRuntimeExtent(input, extent);
    if (measured != DecodeStatus.ok)
        return measured;
    auto bytes = input[0 .. extent];
    Frame frame;
    const parsed = decodeKernelFrame(bytes, EnvelopeProfile.standard, frame);
    return parsed == DecodeStatus.ok ? dispatch(bytes, frame) : cast(ulong) parsed;
}
