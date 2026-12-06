module worker_bounds_test;

import aea.account_layout;
import aea.cpi : CpiRequest, CpiStatus, preflight;
import aea.loader;
import aea.runtime_input;
import host.elf : little, writeLE;
import std.stdio : writeln;

private ubyte[] envelope(size_t count, size_t largeRole, size_t length,
        bool duplicate = false, bool pointers = false)
{
    auto bytes = new ubyte[8];
    writeLE(bytes, 0, count, 8);
    size_t[] offsets;
    foreach (i; 0 .. count)
    {
        if (duplicate && i == count - 1)
        {
            offsets ~= offsets[largeRole];
            bytes ~= [cast(ubyte) largeRole, 0, 0, 0, 0, 0, 0, 0];
            continue;
        }
        const dataLength = i == largeRole ? length : 0;
        const at = bytes.length;
        offsets ~= at;
        bytes.length += 96 + dataLength + 10_240 + (8 - dataLength % 8) % 8;
        bytes[at] = 255;
        bytes[at + 8 .. at + 40] = cast(ubyte)(i + 1);
        writeLE(bytes, at + 80, dataLength, 8);
    }
    bytes ~= little(1) ~ [cast(ubyte) 0x10] ~ new ubyte[32];
    if (pointers)
    {
        bytes ~= new ubyte[(8 - bytes.length % 8) % 8];
        foreach (offset; offsets)
            bytes ~= little(inputVmBase + offset);
    }
    return bytes;
}

int main()
{
    size_t checks;
    foreach (count; 1 .. 10)
        foreach (role; 0 .. count)
        {
            const bytes = envelope(count, role, maxAccountData + 1);
            const permitted = (count == 7 || count == 9) && role == 4;
            Frame frame;
            const expected = permitted ? DecodeStatus.ok : DecodeStatus.limit;
            assert(decodeWorkerFrame(bytes, EnvelopeProfile.standard, frame) == expected);
            size_t extent;
            assert(workerRuntimeExtent(bytes.ptr, extent) == expected);
            assert(extent == (permitted ? bytes.length : 0));
            assert(decodeFrame(bytes, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
            assert(runtimeExtent(bytes.ptr, extent) == DecodeStatus.limit && extent == 0);
            ++checks;
        }
    foreach (count; [7UL, 9UL])
        foreach (length; [0UL, maxAccountData, maxAccountData + 1, maxKernelProgramData])
        {
            auto bytes = envelope(count, 4, length);
            AccountLayout layout;
            assert(captureWorkerLayout(bytes, EnvelopeProfile.standard, layout) == DecodeStatus.ok);
            assert(layout.bounds == BoundsProfile.worker);
            Frame refreshed;
            assert(refreshFrame(bytes, layout, refreshed) == DecodeStatus.ok);
            assert(refreshed.accounts[4].dataLength == length);
            const at = layout.original.accounts[4].recordOffset;
            writeLE(bytes, at + 80, length + 1, 8);
            assert(refreshFrame(bytes, layout, refreshed) != DecodeStatus.ok);
            ++checks;
        }
    foreach (count; [7UL, 9UL])
    {
        auto oversized = envelope(count, 4, maxKernelProgramData + 1);
        Frame frame;
        assert(decodeWorkerFrame(oversized, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
        size_t extent;
        assert(workerRuntimeExtent(oversized.ptr, extent) == DecodeStatus.limit && extent == 0);
        const aliased = envelope(count, 4, maxAccountData + 1, true);
        assert(decodeWorkerFrame(aliased, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
        assert(workerRuntimeExtent(aliased.ptr, extent) == DecodeStatus.limit && extent == 0);
        ++checks;
    }
    foreach (pointers; [false, true])
    {
        const bytes = envelope(9, 4, maxKernelProgramData, false, pointers);
        const profile = pointers ? EnvelopeProfile.slonanaPointers : EnvelopeProfile.standard;
        AccountLayout layout;
        assert(captureWorkerLayout(bytes, profile, layout) == DecodeStatus.ok);
        Frame current;
        CpiRequest request;
        assert(preflight(bytes, layout, request, current) == CpiStatus.ok);
        assert(current.accounts[4].dataLength == maxKernelProgramData);
        request.count = 1;
        request.accounts[0].index = 4;
        request.accounts[0].key[] = 5;
        request.accounts[0].writable = true;
        assert(preflight(bytes, layout, request, current) == CpiStatus.privilege);
        checks += 4;
    }
    const kernel = envelope(6, 4, maxKernelProgramData);
    Frame frame;
    assert(decodeKernelFrame(kernel, EnvelopeProfile.standard, frame) == DecodeStatus.ok);
    assert(decodeWorkerFrame(kernel, EnvelopeProfile.standard, frame) == DecodeStatus.limit);
    size_t extent;
    assert(kernelRuntimeExtent(kernel.ptr, extent) == DecodeStatus.ok && extent == kernel.length);
    assert(workerRuntimeExtent(null, extent) == DecodeStatus.truncated && extent == 0);
    assert(workerRuntimeExtent(cast(const(ubyte)*)(size_t.max - 3), extent) == DecodeStatus.limit);
    const normal = envelope(9, 4, 0);
    foreach (length; [0UL, 7UL, 95UL, normal[1 .. $].length])
        assert(decodeWorkerFrame(normal[0 .. length], EnvelopeProfile.standard, frame) != DecodeStatus
                .ok);
    writeln("PASS ", checks + 9, " worker role bounds, pointer spans and CPI layout preservation checks");
    return 0;
}
