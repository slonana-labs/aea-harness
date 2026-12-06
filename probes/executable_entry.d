/// Test-only loader-account fingerprint. No CPI, persistence or authority grant.
module probes.executable_entry;

import aea.bytes;
import aea.executable;
import aea.loader;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

ulong executableQuery(const(ubyte)[] bytes, ubyte[] output) @system nothrow @nogc
{
    Frame frame;
    if (decodeFrame(bytes, EnvelopeProfile.standard, frame) != DecodeStatus.ok)
        return ExecutableStatus.shape;
    if (frame.instructionLength != 2 && frame.instructionLength != 34)
        return ExecutableStatus.shape;
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    Result!ExecutableView view;
    inspectExecutable(bytes, wire[0], wire[1], view);
    return view.match!((SlonError e) => e.detail, (ref const ExecutableView value) {
        Result!CodeIdentity pinned;
        pinExecutable(value, pinned);
        return pinned.match!((SlonError e) => e.detail, (ref const CodeIdentity identity) {
            if (wire.length == 34 && !equalBytes(wire[2 .. 34], identity.digest[]))
                return cast(ulong) ExecutableStatus.stale;
            return cast(ulong) encodeIdentity(identity, output);
        });
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = runtimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    ubyte[192] output;
    const result = executableQuery(input[0 .. extent], output[]);
    if (result != 0)
        return result;
    return sol_set_return_data(output.ptr, output.length);
}
