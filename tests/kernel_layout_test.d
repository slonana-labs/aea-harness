module kernel_layout_test;

import aea.account_layout;
import aea.cpi : CpiRequest, CpiStatus, preflight;
import aea.loader;
import aea.runtime_input;
import host.elf : little, writeLE;
import std.stdio : writeln;

private ubyte[] record(ubyte key, size_t length, bool writable)
{
    auto bytes = new ubyte[96 + length + reallocBytes + (8 - length % 8) % 8];
    bytes[0] = 255;
    bytes[2] = cast(ubyte) writable;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = 42;
    writeLE(bytes, 80, length, 8);
    return bytes;
}

private ubyte[] envelope(size_t count, size_t largeIndex, size_t length,
        EnvelopeProfile profile = EnvelopeProfile.standard, size_t duplicateIndex = size_t.max,
        ubyte duplicateTarget = 0)
{
    auto bytes = little(count);
    size_t[maxAccounts] offsets;
    foreach (i; 0 .. count)
    {
        if (i == duplicateIndex)
        {
            offsets[i] = offsets[duplicateTarget];
            bytes ~= little(duplicateTarget);
        }
        else
        {
            offsets[i] = bytes.length;
            bytes ~= record(cast(ubyte)(i + 1), i == largeIndex ? length : i == 0 ? 7 : 0, i == 0);
        }
    }
    bytes ~= little(3) ~ cast(ubyte[])[0, 1, 2] ~ new ubyte[32];
    if (profile == EnvelopeProfile.slonanaPointers)
    {
        bytes ~= new ubyte[(8 - bytes.length % 8) % 8];
        foreach (i; 0 .. count)
            bytes ~= little(inputVmBase + offsets[i]);
    }
    return bytes;
}

private size_t admissionChecks()
{
    size_t checks;
    foreach (count; [5, 6, 7])
        foreach (size_t index; 0 .. count)
        {
            const bytes = envelope(count, index, maxAccountData + 1);
            const wanted = count == 6 && index == 4 ? DecodeStatus.ok : DecodeStatus.limit;
            Frame frame;
            assert(decodeKernelFrame(bytes, EnvelopeProfile.standard, frame) == wanted);
            if (wanted == DecodeStatus.ok)
                assert(frame.accounts[4].dataLength == maxAccountData + 1);
            else
                assert(frame == Frame.init);
            assert(decodeFrame(bytes, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
            assert(frame == Frame.init);
            size_t extent = 123;
            assert(kernelRuntimeExtent(bytes.ptr, extent) == wanted);
            assert(extent == (wanted == DecodeStatus.ok ? bytes.length : 0));
            assert(runtimeExtent(bytes.ptr, extent) == DecodeStatus.limit && extent == 0);
            checks += 4;
        }
    foreach (profile; [EnvelopeProfile.standard, EnvelopeProfile.slonanaPointers])
    {
        const bytes = envelope(6, 4, maxKernelProgramData, profile);
        Frame frame;
        assert(decodeKernelFrame(bytes, profile, frame) == DecodeStatus.ok);
        assert(frame.accounts[4].dataLength == maxKernelProgramData);
        assert(frame.count == 6 && frame.accounts[4].canonicalIndex == 4);
        size_t extent;
        assert(kernelRuntimeExtent(bytes.ptr, extent) == DecodeStatus.ok && extent == frame.baseEnd);
        assert(bytes.length <= maxKernelInputBytes);
        foreach (at; [
                size_t(0), 7, frame.accounts[4].recordOffset + 87,
                frame.accounts[4].dataOffset, frame.accounts[4].rentOffset, frame.baseEnd - 1
            ])
        {
            Frame rejected;
            assert(decodeKernelFrame(bytes[0 .. at], profile, rejected) == DecodeStatus.truncated);
            assert(rejected == Frame.init);
            ++checks;
        }
        checks += 2;
    }
    return checks;
}

private size_t refreshChecks()
{
    size_t checks;
    foreach (profile; [EnvelopeProfile.standard, EnvelopeProfile.slonanaPointers])
    {
        auto bytes = envelope(6, 4, maxKernelProgramData, profile);
        AccountLayout layout;
        assert(captureLayout(bytes, profile, layout) == DecodeStatus.limit);
        assert(layout == AccountLayout.init);
        assert(captureKernelLayout(bytes, profile, layout) == DecodeStatus.ok);
        assert(layout.bounds == BoundsProfile.kernel && layout.profile == profile);
        Frame current;
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);
        assert(current == layout.original);
        const jobLengthAt = layout.original.accounts[0].recordOffset + 80;
        writeLE(bytes, jobLengthAt, 1280, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);
        assert(current.accounts[0].dataLength == 1280);
        assert(current.accounts[4] == layout.original.accounts[4]);
        assert(current.programOffset == layout.original.programOffset);

        CpiRequest request;
        assert(preflight(bytes, layout, request, current) == CpiStatus.ok);
        assert(current.accounts[4].dataLength == maxKernelProgramData);
        request.count = 1;
        request.accounts[0].index = 4;
        request.accounts[0].key[] = 5;
        request.accounts[0].owner[] = 42;
        request.accounts[0].writable = true;
        assert(preflight(bytes, layout, request, current) == CpiStatus.privilege);
        assert(current == Frame.init);

        const pdLengthAt = layout.original.accounts[4].recordOffset + 80;
        writeLE(bytes, pdLengthAt, maxKernelProgramData - 1, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.binding && current == Frame.init);
        writeLE(bytes, pdLengthAt, maxKernelProgramData + 1, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.limit && current == Frame.init);
        writeLE(bytes, pdLengthAt, ulong.max, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.limit && current == Frame.init);
        writeLE(bytes, pdLengthAt, maxKernelProgramData, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);

        auto wrongPolicy = layout;
        wrongPolicy.bounds = BoundsProfile.standard;
        assert(refreshFrame(bytes, wrongPolicy, current) == DecodeStatus.malformed && current == Frame
                .init);
        wrongPolicy.bounds = cast(BoundsProfile) 255;
        assert(refreshFrame(bytes, wrongPolicy, current) == DecodeStatus.malformed && current == Frame
                .init);
        foreach (offset; [
                layout.original.accounts[4].keyOffset, layout.original.accounts[4].recordOffset + 2
            ])
        {
            bytes[offset] ^= 1;
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.binding && current == Frame
                    .init);
            bytes[offset] ^= 1;
            ++checks;
        }
        if (profile == EnvelopeProfile.slonanaPointers)
        {
            bytes[$ - 1] ^= 1;
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.malformed);
            assert(current == Frame.init);
            ++checks;
        }
        checks += 13;
    }
    return checks;
}

private size_t limitChecks()
{
    auto bytes = envelope(6, 4, maxKernelProgramData);
    Frame original;
    assert(decodeKernelFrame(bytes, EnvelopeProfile.standard, original) == DecodeStatus.ok);
    const at = original.accounts[4].recordOffset;
    Frame frame;
    size_t extent;
    foreach (length; [maxKernelProgramData + 1UL, ulong.max])
    {
        writeLE(bytes, at + 80, length, 8);
        assert(decodeKernelFrame(bytes, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
        assert(frame == Frame.init);
        assert(kernelRuntimeExtent(bytes.ptr, extent) == DecodeStatus.limit && extent == 0);
    }
    const oversized = new ubyte[maxKernelInputBytes + 1];
    assert(decodeKernelFrame(oversized, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
    assert(frame == Frame.init);
    AccountLayout layout;
    assert(captureKernelLayout(oversized, EnvelopeProfile.standard, layout) == DecodeStatus.limit);
    assert(layout == AccountLayout.init);

    const enlargedAlias = envelope(6, 4, maxAccountData + 1, EnvelopeProfile.standard, 5, 4);
    assert(decodeKernelFrame(enlargedAlias, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
    assert(kernelRuntimeExtent(enlargedAlias.ptr, extent) == DecodeStatus.limit && extent == 0);
    const ordinaryAlias = envelope(6, 4, maxAccountData, EnvelopeProfile.standard, 5, 4);
    assert(captureKernelLayout(ordinaryAlias, EnvelopeProfile.standard, layout) == DecodeStatus.ok);
    assert(refreshFrame(ordinaryAlias, layout, frame) == DecodeStatus.ok);
    assert(frame.accounts[5].canonicalIndex == 4 && frame.accounts[5].dataLength == maxAccountData);
    assert(kernelRuntimeExtent(null, extent) == DecodeStatus.truncated && extent == 0);
    // No read occurs: the initial span would wrap the address space.
    assert(kernelRuntimeExtent(cast(const(ubyte)*)(size_t.max - 3), extent) == DecodeStatus.limit);
    assert(extent == 0);
    assert(decodeKernelFrame(null, cast(EnvelopeProfile) 255, frame) == DecodeStatus.malformed);
    return 13;
}

private size_t defaultChecks()
{
    size_t checks;
    foreach (profile; [EnvelopeProfile.standard, EnvelopeProfile.slonanaPointers])
        foreach (count; 0 .. maxAccounts + 1)
        {
            const bytes = envelope(count, 4, 17, profile);
            Frame standard, kernel;
            assert(decodeFrame(bytes, profile, standard) == DecodeStatus.ok);
            assert(decodeKernelFrame(bytes, profile, kernel) == DecodeStatus.ok);
            assert(standard == kernel);
            AccountLayout ordinaryLayout, kernelLayout;
            assert(captureLayout(bytes, profile, ordinaryLayout) == DecodeStatus.ok);
            assert(captureKernelLayout(bytes, profile, kernelLayout) == DecodeStatus.ok);
            assert(ordinaryLayout.bounds == BoundsProfile.standard);
            assert(kernelLayout.bounds == BoundsProfile.kernel);
            assert(refreshFrame(bytes, ordinaryLayout, standard) == DecodeStatus.ok);
            assert(refreshFrame(bytes, kernelLayout, kernel) == DecodeStatus.ok && standard == kernel);
            size_t ordinaryExtent, kernelExtent;
            assert(runtimeExtent(bytes.ptr, ordinaryExtent) == DecodeStatus.ok);
            assert(kernelRuntimeExtent(bytes.ptr, kernelExtent) == DecodeStatus.ok);
            assert(ordinaryExtent == kernelExtent && ordinaryExtent == standard.baseEnd);
            checks += 6;
        }
    return checks;
}

int main()
{
    const checks = admissionChecks() + refreshChecks() + limitChecks() + defaultChecks();
    writeln("PASS ", checks, " kernel layout checks; bounded ProgramData and preserved CPI policy");
    return 0;
}
