/// Test-only descriptor normalization; never authorizes a tool call.
module probes.descriptor_entry;

import aea.bytes : copyBytes;
import aea.descriptor;
import aea.json;
import aea.loader;
import aea.runtime_input;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

@safe pure nothrow @nogc
private void put(ulong value, ubyte[] output)
{
    foreach (i; 0 .. output.length)
        output[i] = cast(ubyte)(value >> (8 * i));
}

/// Explicit test encoding, not a persistent account ABI. Caller supplies 1024
/// bytes; no pointers, padding or compiler struct representation are published.
@safe pure nothrow @nogc
ulong encodeClaim(ref const ToolClaim claim, ubyte[] output, ref size_t written)
{
    written = 0;
    if (output.length < 1024)
        return DescriptorStatus.capacity;
    output[0] = cast(ubyte)((claim.feeKnown ? 1 : 0) | (claim.payeeKnown ? 2 : 0)
            | (
                claim.walletOpcodeKnown ? 4 : 0) | (claim.versioned ? 8 : 0));
    output[1] = claim.walletOpcode;
    output[2] = cast(ubyte) claim.count;
    output[3] = cast(ubyte) claim.accountTotal;
    output[4] = cast(ubyte) claim.argumentTotal;
    output[5] = cast(ubyte) claim.returnTotal;
    output[6] = cast(ubyte) claim.nameSize;
    output[7] = claim.layoutDeclarations;
    put(claim.fee, output[8 .. 16]);
    put(claim.nameHash, output[16 .. 24]);
    output[24 .. 56] = 0;
    claim.paymentKey(output[24 .. 56]);
    claim.name(output[56 .. $]);
    size_t at = 56 + claim.nameSize;
    foreach (i; 0 .. claim.count)
    {
        ClaimField field;
        if (!claim.field(i, field))
            return DescriptorStatus.shape;
        output[at++] = field.type;
        output[at++] = field.use;
        output[at++] = field.flags;
        output[at++] = field.length;
        claim.fieldName(i, output[at .. $]);
        at += field.length;
    }
    foreach (i; 0 .. claim.accountTotal)
    {
        AccountClaim rule;
        if (!claim.account(i, rule))
            return DescriptorStatus.shape;
        output[at++] = rule.binding;
        copyBytes(rule.key[], output[at .. $]);
        at += 32;
    }
    written = at;
    return 0;
}

@safe pure nothrow @nogc
ulong descriptorQuery(ref const JsonView view, ubyte ordinal, ubyte[] output, ref size_t written)
{
    written = 0;
    Result!ToolClaim result;
    normalizeTool(view, ordinal, result);
    return result.match!((SlonError error) => error.detail, (ref const ToolClaim claim) {
        return encodeClaim(claim, output, written);
    });
}

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const decoded = runtimeExtent(input, extent);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    auto bytes = input[0 .. extent];
    Frame frame;
    const status = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    if (frame.count != 0 || frame.instructionLength == 0)
        return DescriptorStatus.shape;
    Result!JsonView result;
    parseJson(bytes[frame.instructionOffset + 1 .. frame.programOffset], result);
    return result.match!((SlonError error) => error.detail, (ref const JsonView view) {
        ubyte[1024] output = void;
        size_t written;
        const queried = descriptorQuery(view, bytes[frame.instructionOffset], output[], written);
        if (queried != 0)
            return queried;
        return sol_set_return_data(output.ptr, written);
    });
}
