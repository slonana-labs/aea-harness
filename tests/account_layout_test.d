module account_layout_test;
import aea.loader;
import aea.account_layout;
import host.elf : little, writeLE;
import std.stdio : writeln;

ubyte[] unique(ubyte key, size_t size, ubyte flags)
{
    auto b = new ubyte[96 + size + 10_240 + (8 - size % 8) % 8];
    b[0] = 255;
    b[1] = flags & 1;
    b[2] = (flags >> 1) & 1;
    b[3] = (flags >> 2) & 1;
    b[8 .. 40] = key;
    b[40 .. 72] = 42;
    writeLE(b, 80, size, 8);
    return b;
}

ubyte[] envelope(bool pointers)
{
    auto b = little(4) ~ unique(1, 7, 2) ~ unique(2, 9, 3) ~ little(0) ~ unique(3, 0,
            0) ~ little(2) ~ cast(ubyte[])[1, 2] ~ new ubyte[32];
    if (pointers)
    {
        b ~= new ubyte[(8 - b.length % 8) % 8];
        foreach (offset; [8UL, 8UL + 10_344, 8UL, 8UL + 10_344 + 10_352 + 8])
            b ~= little(0x400000000UL + offset);
    }
    return b;
}

int main()
{
    size_t cases;
    foreach (pointers; [false, true])
    {
        auto original = envelope(pointers);
        AccountLayout layout;
        assert(captureLayout(original, pointers ? EnvelopeProfile.slonanaPointers
                : EnvelopeProfile.standard, layout) == DecodeStatus.ok);
        Frame current;
        foreach (size; [0UL, 1, 7, 8, 64, 10_247])
        {
            auto bytes = original.dup;
            writeLE(bytes, layout.original.accounts[0].recordOffset + 80, size, 8);
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);
            assert(current.accounts[0].dataLength == size && current.accounts[2].dataLength == size);
            assert(current.accounts[1].recordOffset == layout.original.accounts[1].recordOffset);
            assert(current.instructionOffset == layout.original.instructionOffset);
            // Repeated refresh always uses the entry allocation, never a prior resize.
            writeLE(bytes, layout.original.accounts[0].recordOffset + 80, 10_247, 8);
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);
            writeLE(bytes, layout.original.accounts[0].recordOffset + 80, 10_248, 8);
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.limit && current == Frame
                    .init);
            cases++;
        }
        foreach (at; [
            0UL, 9, 10, 11, 16, layout.original.programOffset,
            layout.original.instructionOffset - 8
        ])
        {
            auto bytes = original.dup;
            bytes[at] ^= 1;
            assert(refreshFrame(bytes, layout, current) != DecodeStatus.ok && current == Frame.init);
            cases++;
        }
        auto bytes = original.dup;
        writeLE(bytes, layout.original.accounts[3].recordOffset + 80, 1, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.binding);
        cases++;
        // Owner and lamports changes are exposed to application postconditions.
        bytes = original.dup;
        bytes[48 .. 80] = 99;
        writeLE(bytes, 80, 123, 8);
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.ok);
        cases++;
        const extent = original.length;
        assert(extent > 0);
        foreach (end; [0UL, 7, extent - 1])
        {
            assert(refreshFrame(original[0 .. end], layout, current) != DecodeStatus.ok && current == Frame
                    .init);
            cases++;
        }
        bytes = original.dup;
        const duplicate = layout.original.accounts[1].rentOffset + 8;
        bytes[duplicate] = 1;
        assert(refreshFrame(bytes, layout, current) == DecodeStatus.aliasing);
        cases++;
        if (pointers)
        {
            bytes = original.dup;
            bytes[$ - 1] ^= 1;
            assert(refreshFrame(bytes, layout, current) == DecodeStatus.malformed);
            cases++;
        }
    }
    writeln("PASS ", cases, " account-layout refresh cases; resize, aliases, flags, identity and immutable offsets");
    return 0;
}
