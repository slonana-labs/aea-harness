module job_wire_test;

import aea.job : JobOp;
import aea.job_state : JobStatus;
import aea.job_wire;
import aea.slonad;
import std.stdio : writeln;

private void put(ubyte[] bytes, size_t at, ulong value, size_t width)
{
    foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ubyte[] framed(ubyte[] payload)
{
    auto bytes = new ubyte[payload.length + 3];
    bytes[0] = 1;
    put(bytes, 1, payload.length, 2);
    bytes[3 .. $] = payload;
    return bytes;
}

private JobWire accepted(ubyte opcode, const(ubyte)[] arguments)
{
    const before = arguments.dup;
    Result!JobWire result;
    decodeJobWire(opcode, arguments, result);
    assert(arguments == before);
    return result.match!((ref const SlonError _) {
        assert(false, "unexpected rejection");
        return JobWire.init;
    },
            (ref const JobWire value) => value);
}

private void rejected(ubyte opcode, const(ubyte)[] arguments)
{
    const before = arguments.dup;
    Result!JobWire result;
    const stale = JobWire(KernelOp.result);
    ok(stale, result);
    decodeJobWire(opcode, arguments, result);
    result.match!((ref const SlonError error) {
        assert(error.kind == ErrKind.badInstruction && error.detail == JobStatus.shape);
    }, (ref const JobWire _) { assert(false, "unexpected acceptance"); });
    assert(arguments == before);
}

int main()
{
    size_t checks;
    foreach (ubyte opcode; 8 .. 10)
    {
        const value = accepted(opcode, null);
        assert(cast(ubyte) value.opcode == opcode && value.command == typeof(value.command).init);
        rejected(opcode, [cast(ubyte) 1]);
        rejected(opcode, [cast(ubyte) 1, 0, 0]);
        checks += 3;
    }
    foreach (opcode; 10 .. 256)
    {
        rejected(cast(ubyte) opcode, null);
        ++checks;
    }
    foreach (ubyte opcode; 0 .. 8)
    {
        rejected(opcode, null);
        rejected(opcode, [cast(ubyte) 1]);
        rejected(opcode, [cast(ubyte) 1, 0]);
        checks += 3;
    }
    foreach (ubyte opcode; [1, 3, 4, 5, 6, 7])
    {
        auto payload = new ubyte[40];
        put(payload, 0, 0xfedcba9876543210UL, 8);
        foreach (i; 8 .. 40)
            payload[i] = cast(ubyte) i;
        const wire = framed(payload);
        const value = accepted(opcode, wire);
        assert(cast(ubyte) value.command.op == opcode);
        assert(value.command.revision == 0xfedcba9876543210UL);
        assert(value.command.termsHash[] == payload[8 .. 40]);
        assert(value.command.result.length == 0 && value.offer == JobOffer.init);
        foreach (length; 0 .. wire.length)
        {
            rejected(opcode, wire[0 .. length]);
            ++checks;
        }
        rejected(opcode, wire ~ cast(ubyte) 0);
        auto badVersion = wire.dup;
        badVersion[0] = 2;
        rejected(opcode, badVersion);
        checks += 3;
    }
    foreach (count; 1 .. 9)
    {
        const inputLength = 3 + count * 40;
        auto payload = new ubyte[146 + inputLength];
        foreach (i; 0 .. 6)
            put(payload, i * 8, 0x0102030405060708UL + i, 8);
        foreach (i; 48 .. 144)
            payload[i] = cast(ubyte) i;
        put(payload, 144, inputLength, 2);
        payload[146] = 1;
        payload[148] = cast(ubyte) count;
        const wire = framed(payload);
        const value = accepted(0, wire);
        assert(value.opcode == KernelOp.offer && value.offer.nonce == 0x0102030405060708UL);
        assert(value.offer.price == value.offer.nonce + 1 && value.offer.acceptBy == value.offer
                .nonce + 2);
        assert(value.offer.deliverBy == value.offer.nonce + 3);
        assert(value.offer.maximumRent == value.offer.nonce + 4 && value.offer.maximumDebit == value
                .offer.nonce + 5);
        assert(value.offer.worker[] == payload[48 .. 80]);
        assert(value.offer.beneficiary[] == payload[80 .. 112] && value.offer.refund[] == payload[112 .. 144]);
        assert(value.offer.input == payload[146 .. $] && value.offer.input.ptr == wire.ptr + 149);
        foreach (length; 0 .. wire.length)
        {
            rejected(0, wire[0 .. length]);
            ++checks;
        }
        rejected(0, framed(payload ~ cast(ubyte) 0));
        auto badLength = payload.dup;
        put(badLength, 144, inputLength + 1, 2);
        rejected(0, framed(badLength));
        checks += 3;

        const outputLength = inputLength + 24;
        auto submission = new ubyte[42 + outputLength];
        put(submission, 0, ulong.max, 8);
        submission[8 .. 40] = 91;
        put(submission, 40, outputLength, 2);
        submission[42 .. $] = 42;
        const submitted = framed(submission);
        const decoded = accepted(2, submitted);
        assert(decoded.command.op == JobOp.submit && decoded.command.revision == ulong.max);
        assert(decoded.command.termsHash[] == submission[8 .. 40]);
        assert(decoded.command.result == submission[42 .. $]);
        assert(decoded.command.result.ptr == submitted.ptr + 45);
        foreach (length; 0 .. submitted.length)
        {
            rejected(2, submitted[0 .. length]);
            ++checks;
        }
        rejected(2, framed(submission ~ cast(ubyte) 0));
        auto wrongLength = submission.dup;
        put(wrongLength, 40, outputLength - 1, 2);
        rejected(2, framed(wrongLength));
        checks += 3;
    }
    // Fully framed out-of-range/unaligned aggregates: outer length is correct.
    foreach (length; [0, 3, 42, 44, 322, 324, 363])
    {
        auto payload = new ubyte[146 + length];
        put(payload, 144, length, 2);
        rejected(0, framed(payload));
        ++checks;
    }
    foreach (length; [0, 27, 66, 68, 346, 348, 387])
    {
        auto payload = new ubyte[42 + length];
        put(payload, 40, length, 2);
        rejected(2, framed(payload));
        ++checks;
    }
    writeln("PASS ", checks, " public job wire checks");
    return 0;
}
