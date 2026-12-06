/// Test-only typed readonly adapter. No public admission or persistent completion.
module probes.tool_entry;

import aea.account_layout;
import aea.capability;
import aea.capability_hash;
import aea.capability_record;
import aea.descriptor;
import aea.loader;
import aea.probe : sol_set_return_data;
import aea.runtime_input;
import aea.slonad;
import aea.snapshot;
import aea.state;
import aea.tool_call;
import aea.tool_invoke;

ulong toolQuery(ubyte[] bytes) @system nothrow @nogc
{
    AccountLayout layout;
    if (captureLayout(bytes, EnvelopeProfile.standard, layout) != DecodeStatus.ok)
        return ToolStatus.shape;
    ref const Frame frame = layout.original;
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    if (wire.length != 2977 || wire[0] > 1)
        return ToolStatus.shape;
    CapabilityMeta meta;
    ToolClaim claim;
    if (decodeCapability(wire[1 .. 1537], meta, claim) != CapabilityStatus.ok)
        return ToolStatus.shape;
    if (!verifyCapabilityHashes(meta, claim))
        return ToolStatus.identity;
    ReadContext context;
    if (decodeCore(wire[1537 .. 1889], context.core) != StateStatus.ok)
        return ToolStatus.shape;
    if (inspectSnapshot(wire[1889 .. $], context.snapshot) != SnapshotStatus.ok)
        return ToolStatus.shape;
    Result!ReadCall result;
    prepareReadCall(meta, claim, context, result);
    return result.match!((SlonError e) => e.detail, (ref const ReadCall call) {
        if (wire[0] == 0)
        {
            ubyte ready = 1;
            return sol_set_return_data(&ready, 1);
        }
        ReadOutput output = void;
        const status = interpretReadCall(bytes, layout, call, output);
        if (status != 0)
            return status;
        return sol_set_return_data(output.data.ptr, output.length);
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    return status == DecodeStatus.ok ? toolQuery(input[0 .. extent]) : cast(ulong) status;
}
