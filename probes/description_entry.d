/// Test-only adapter probe with fixed synthetic candidate/loader bindings.
module description_entry;

import aea.account_layout;
import aea.loader;
import aea.probe;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto bytes = input[0 .. extent];
    AccountLayout layout;
    const captured = captureLayout(bytes, EnvelopeProfile.standard, layout);
    if (captured != DecodeStatus.ok)
        return cast(ulong) captured;
    const instruction = bytes[layout.original.instructionOffset .. layout.original.programOffset];
    if (instruction.length != 2)
        return ProbeStatus.shape;
    ProbeRequest request;
    request.program[] = 2;
    request.owner[] = 9;
    request.targetIndex = 1;
    request.method = cast(ProbeMethod) instruction[0];
    request.opcode = instruction[1];
    Result!ProbeCall planned;
    prepareProbe(request, planned);
    return planned.match!((SlonError error) => error.detail, (ref const ProbeCall call) {
        ProbeOutput output = void;
        output.data[] = 165;
        const status = interpretProbe(bytes, layout, call, output);
        if (status != 0)
        {
            if (output.receipt.length != 0)
                return 750UL;
            foreach (value; output.data)
                if (value != 165)
                    return 751UL;
            return status;
        }
        return sol_set_return_data(output.data.ptr, output.receipt.length);
    });
}
