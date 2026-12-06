module aea.bytes_test;

import aea.bytes;
import aea.state : allZero;
import std.stdio : writeln;

void main()
{
    size_t checks;
    // Different slice alignments, empty input, every group boundary and tail.
    foreach (size_t alignment; 0 .. 8)
        foreach (size_t length; 0 .. 66)
        {
            auto backing = new ubyte[length + 16];
            backing[] = 255;
            auto bytes = backing[alignment .. alignment + length];
            bytes[] = 0;
            auto expected = new ubyte[length];
            assert(allZero(bytes) && equalBytes(bytes, expected));
            foreach (size_t i; 0 .. length)
                bytes[i] = cast(ubyte)(i * 37 + 1);
            auto destination = new ubyte[length + 16];
            destination[] = 255;
            assert(copyBytes(bytes, destination[7 .. 7 + length]));
            assert(destination[7 .. 7 + length] == bytes);
            assert(destination[6] == 255 && destination[7 + length] == 255);
            foreach (size_t capacity; 0 .. length)
            {
                auto before = destination.dup;
                assert(!copyBytes(bytes, destination[7 .. 7 + capacity]));
                assert(destination == before);
                ++checks;
            }
            bytes[] = 0;
            assert(!equalBytes(bytes, new ubyte[length + 1]));
            ++checks;
            foreach (size_t position; 0 .. length)
            {
                foreach (ubyte bit; [cast(ubyte) 1, cast(ubyte) 128, cast(ubyte) 255])
                {
                    bytes[position] = bit;
                    assert(!allZero(bytes) && !equalBytes(bytes, expected));
                    expected[position] = bit;
                    assert(equalBytes(bytes, expected));
                    expected[position] = 0;
                    ++checks;
                }
                bytes[position] = 0;
            }
            assert(allZero(bytes) && equalBytes(bytes, expected));
        }
    // Account-sized scans include the last complete group and final byte.
    foreach (size_t length; [1088, 1440, 9136])
    {
        auto bytes = new ubyte[length];
        auto expected = bytes.dup;
        assert(allZero(bytes) && equalBytes(bytes, expected));
        foreach (size_t position; [0, length / 2, length - 8, length - 1])
        {
            bytes[position] = 255;
            assert(!allZero(bytes) && !equalBytes(bytes, expected));
            bytes[position] = 0;
            ++checks;
        }
    }
    writeln("PASS ", checks, " bounded byte-scan checks; alignment, tails and account lengths");
}
