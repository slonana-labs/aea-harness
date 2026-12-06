/// Shared commitment for retained list/detail evidence.
module aea.probe_hash;

import aea.bytes;
import aea.hashing;
import aea.probe_state;

bool probeResponseHash(ref const ProbeAttempt attempt, const(ubyte)[] bytes, ref ubyte[32] digest)
@system nothrow @nogc
{
    ubyte[128] prefix;
    static foreach (i, ch; "AEA-H2-PROBE1")
        prefix[i] = ch;
    copyBytes(attempt.agent[], prefix[16 .. 48]);
    static foreach (i; 0 .. 8)
        prefix[48 + i] = cast(ubyte)(attempt.nonce >> (8 * i));
    prefix[56] = attempt.method;
    prefix[57] = attempt.opcode;
    copyBytes(attempt.code.program[], prefix[64 .. 96]);
    copyBytes(attempt.code.digest[], prefix[96 .. 128]);
    const input = HashInput(prefix[], bytes, null);
    return hashParts(input, digest);
}
