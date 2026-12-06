module protocol_test;
import aea.loader;
import aea.bytes;
import aea.protocol;
import aea.runtime_input;
import std.file : readText;
import std.string : split, strip;
import std.conv : to;
import std.stdio : writeln;

ubyte[] unhex(string s)
{
    if (s == "-")
        return [];
    assert(s.length % 2 == 0);
    auto result = new ubyte[s.length / 2];
    foreach (i; 0 .. result.length)
        result[i] = to!ubyte(s[i * 2 .. i * 2 + 2], 16);
    return result;
}

ulong number(const(ubyte)[] bytes)
{
    ulong v;
    foreach (i, b; bytes)
        v |= cast(ulong) b << (8 * i);
    return v;
}

void append64(ref ubyte[] output, ulong value)
{
    foreach (i; 0 .. 8)
        output ~= cast(ubyte)(value >> (8 * i));
}

ubyte[] describe(const(ubyte)[] bytes, ref Frame f)
{
    ubyte[] result = [cast(ubyte) f.count];
    foreach (i; 0 .. f.count)
    {
        ref AccountView a = f.accounts[i];
        result ~= a.canonicalIndex;
        result ~= cast(ubyte)(a.signer | (a.writable << 1) | (a.executable << 2));
        result ~= bytes[a.keyOffset .. a.keyOffset + 32];
        result ~= bytes[a.ownerOffset .. a.ownerOffset + 32];
        append64(result, a.dataLength);
        append64(result, number(bytes[a.lamportsOffset .. a.lamportsOffset + 8]));
    }
    return result;
}

void checkViews(const(ubyte)[] bytes, ref Frame frame)
{
    foreach (i; 0 .. frame.count)
    {
        ref AccountView a = frame.accounts[i];
        Binding binding;
        binding.index = cast(ubyte) i;
        binding.key[] = bytes[a.keyOffset .. a.keyOffset + 32];
        binding.owner[] = bytes[a.ownerOffset .. a.ownerOffset + 32];
        binding.signer = a.signer;
        binding.writable = a.writable;
        binding.executable = a.executable;
        assert(checkBinding(bytes, frame, binding) == DecodeStatus.ok);
        binding.key[0] ^= 1;
        assert(checkBinding(bytes, frame, binding) == DecodeStatus.binding);
        binding.key[0] ^= 1;
        binding.owner[31] ^= 1;
        assert(checkBinding(bytes, frame, binding) == DecodeStatus.binding);
        binding.owner[31] ^= 1;
        binding.executable = !a.executable;
        assert(checkBinding(bytes, frame, binding) == DecodeStatus.binding);
        binding.executable = a.executable;
        if (!a.signer)
        {
            binding.signer = true;
            assert(checkBinding(bytes, frame, binding) == DecodeStatus.binding);
            binding.signer = false;
        }
        if (!a.writable)
        {
            binding.writable = true;
            assert(checkBinding(bytes, frame, binding) == DecodeStatus.binding);
            binding.writable = false;
        }
        foreach (j; 0 .. frame.count)
        {
            ubyte[2] roles = [cast(ubyte) i, cast(ubyte) j];
            const expected = a.canonicalIndex == frame.accounts[j].canonicalIndex
                ? DecodeStatus.aliasing : DecodeStatus.ok;
            assert(distinctAccounts(frame, roles[]) == expected);
        }
    }
    Binding absent;
    absent.index = cast(ubyte) frame.count;
    assert(checkBinding(bytes, frame, absent) == DecodeStatus.binding);
    ubyte[1] role = [cast(ubyte) frame.count];
    assert(distinctAccounts(frame, role[]) == DecodeStatus.binding);
}
// Inspect each parsed field as well as round-tripping it, so swapped fields in
// both encoder and decoder cannot accidentally validate each other.
void timerFields(const(ubyte)[] b, ref TimerRequest r)
{
    assert(r.program[] == b[1 .. 33]);
    assert(r.firstSlot == number(b[33 .. 41]));
    assert(r.period == number(b[41 .. 49]));
    assert(r.computeBudget == number(b[49 .. 57]));
    const end = 59 + cast(size_t) b[57] * 32;
    assert(r.accounts == b[59 .. end]);
    assert(r.callback == b[end .. $]);
}

void oracleFields(const(ubyte)[] b, ref OracleRequest r)
{
    assert(r.nonce == number(b[1 .. 9]));
    assert(r.method == b[9]);
    size_t p = 10;
    foreach (field; [r.url, r.post, r.path])
    {
        const n = cast(size_t) number(b[p .. p + 2]);
        p += 2;
        assert(field == b[p .. p + n]);
        p += n;
    }
    assert(r.maxResponse == number(b[p .. p + 4]));
    p += 4;
    assert(r.expirySlots == number(b[p .. p + 8]));
    p += 8;
    assert(r.callback[] == b[p .. p + 32]);
    p += 32;
    assert(r.fee == number(b[p .. p + 8]));
}

int main(string[] args)
{
    assert(args.length == 2);
    ubyte[3] tiny = [1, 2, 3];
    ubyte[2] small = [9, 9];
    assert(!copyBytes(tiny[], small[]) && small == [9, 9]);
    size_t cases, capacities;
    foreach (line; readText(args[1]).strip.split("\n"))
    {
        const fields = line.split("\t");
        assert(fields.length == 5);
        const kind = fields[0], name = fields[1];
        auto input = unhex(fields[2]), expected = unhex(fields[4]);
        const wanted = to!ulong(fields[3]);
        if (kind == "frame" || kind == "pointers")
        {
            Frame f;
            f.count = 9;
            f.programOffset = 123;
            const profile = kind == "frame" ? EnvelopeProfile.standard : EnvelopeProfile
                .slonanaPointers;
            const status = decodeFrame(input, profile, f);
            assert(cast(ulong) status == wanted, name);
            if (status == DecodeStatus.ok)
            {
                assert(describe(input, f) == expected, name);
                checkViews(input, f);
                size_t extent;
                assert(runtimeExtent(input.ptr, extent) == DecodeStatus.ok);
                assert(extent == f.baseEnd);
            }
            else
                assert(f == Frame.init, name ~ " stale frame");
        }
        else
        {
            TimerRequest t;
            OracleRequest o;
            auto output = new ubyte[maxOracleWire + 16];
            output[] = 0xa5;
            auto untouched = output.dup;
            size_t written = 999;
            WireStatus status;
            if (kind == "timer")
            {
                t.computeBudget = 99;
                status = decodeTimer(input, t);
            }
            else if (kind == "oracle")
            {
                o.fee = 99;
                status = decodeOracle(input, o);
            }
            else if (kind == "cancel")
                status = encodeCancel(number(input[1 .. $]), output, written);
            else
            {
                assert(kind == "close");
                status = encodeClose(output, written);
            }
            if (kind == "timer" || kind == "oracle")
            {
                assert(cast(ulong) status == wanted, name);
                if (status != WireStatus.ok)
                {
                    assert(kind == "timer" ? t == TimerRequest.init : o == OracleRequest.init, name ~ " stale request");
                    cases++;
                    continue;
                }
                if (kind == "timer")
                {
                    timerFields(input, t);
                    status = encodeTimer(t, output, written);
                }
                else
                {
                    oracleFields(input, o);
                    status = encodeOracle(o, output, written);
                }
            }
            assert(cast(ulong) status == wanted, name);
            if (status == WireStatus.ok)
            {
                assert(written == expected.length && output[0 .. written] == expected, name);
                assert(output[written .. $] == untouched[written .. $], name ~ " guard");
                // All shorter output capacities must fail atomically.
                foreach (n; 0 .. written)
                {
                    output[] = 0xa5;
                    size_t shortWritten = 999;
                    WireStatus shortStatus;
                    if (kind == "timer")
                        shortStatus = encodeTimer(t, output[0 .. n], shortWritten);
                    else if (kind == "oracle")
                        shortStatus = encodeOracle(o, output[0 .. n], shortWritten);
                    else if (kind == "cancel")
                        shortStatus = encodeCancel(number(input[1 .. $]), output[0 .. n], shortWritten);
                    else
                        shortStatus = encodeClose(output[0 .. n], shortWritten);
                    assert(shortStatus == WireStatus.shortOutput && shortWritten == 0
                            && output == untouched, name ~ " capacity");
                    capacities++;
                }
                if (kind == "oracle" || (kind == "timer" && t.accounts.length + t.callback.length > 0))
                {
                    auto before = input.dup;
                    status = kind == "timer" ? encodeTimer(t, input, written) : encodeOracle(o, input,
                            written);
                    assert(status == WireStatus.overlap && written == 0 && input == before, name ~ " alias");
                    foreach (delta; [-1, 1])
                    {
                        auto aliasBuffer = new ubyte[2 * input.length + 32];
                        aliasBuffer[] = 0xa5;
                        aliasBuffer[16 .. 16 + input.length] = input[];
                        auto preserved = aliasBuffer.dup;
                        auto borrowed = aliasBuffer[16 .. 16 + input.length];
                        const start = cast(size_t)(16 + delta);
                        auto destination = aliasBuffer[start .. start + input.length];
                        if (kind == "timer")
                        {
                            assert(decodeTimer(borrowed, t) == WireStatus.ok);
                            status = encodeTimer(t, destination, written);
                        }
                        else
                        {
                            assert(decodeOracle(borrowed, o) == WireStatus.ok);
                            status = encodeOracle(o, destination, written);
                        }
                        assert(status == WireStatus.overlap && written == 0 && aliasBuffer == preserved,
                                name ~ " partial alias");
                    }
                    // Adjacent, disjoint slices in one allocation are permitted.
                    auto adjacent = new ubyte[input.length * 2];
                    adjacent[0 .. input.length] = input[];
                    if (kind == "timer")
                    {
                        assert(decodeTimer(adjacent[0 .. input.length], t) == WireStatus.ok);
                        status = encodeTimer(t, adjacent[input.length .. $], written);
                    }
                    else
                    {
                        assert(decodeOracle(adjacent[0 .. input.length], o) == WireStatus.ok);
                        status = encodeOracle(o, adjacent[input.length .. $], written);
                    }
                    assert(status == WireStatus.ok && adjacent[0 .. input.length] == input
                            && adjacent[input.length .. $] == input, name ~ " adjacent");
                }
                // Direct construction must receive the same validation as decoding.
                output[] = 0xa5;
                written = 999;
                if (kind == "timer")
                {
                    t.computeBudget = 0;
                    status = encodeTimer(t, output, written);
                }
                else if (kind == "oracle")
                {
                    o.expirySlots = 0;
                    status = encodeOracle(o, output, written);
                }
                else
                {
                    cases++;
                    continue;
                }
                assert(status == WireStatus.invalid && written == 0 && output == untouched, name ~ " invalid request");
            }
            else
                assert(written == 0 && output == untouched, name ~ " failure atomicity");
        }
        cases++;
    }
    Frame bad;
    ubyte[8] empty;
    assert(decodeFrame(empty[], cast(EnvelopeProfile) 99, bad) == DecodeStatus.malformed);
    size_t extent = 99;
    assert(runtimeExtent(null, extent) == DecodeStatus.truncated && extent == 0);
    writeln("{\"native_cases\":", cases, ",\"short_capacities_checked\":", capacities, "}");
    return 0;
}
