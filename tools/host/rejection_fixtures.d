/// Independent executable incompatibility records and complete preparation postimages.
module host.rejection_fixtures;

import host.elf : little, readLE, writeLE;
import host.executable_fixtures : key, v3;
import host.probe_lifecycle_fixtures;
import std.digest.sha : sha256Of;

void resizeRole(ref ProbeFixture f, size_t role, const(ubyte)[] data)
{
    const at = f.offsets[role];
    const oldLength = readLE(f.bytes, at - 8, 8);
    const oldEnd = at + oldLength + 10_240 + (8 - oldLength % 8) % 8 + 8;
    auto replacement = f.bytes[at - 88 .. at].dup ~ data ~ new ubyte[10_240 + (8 - data.length % 8) % 8 + 8];
    writeLE(replacement, 80, data.length, 8);
    const delta = cast(ptrdiff_t) replacement.length - cast(ptrdiff_t)(oldEnd - at + 88);
    f.bytes = f.bytes[0 .. at - 88] ~ replacement ~ f.bytes[oldEnd .. $];
    foreach (i; role + 1 .. f.count)
        f.offsets[i] = cast(size_t)(cast(ptrdiff_t) f.offsets[i] + delta);
    f.instruction = cast(size_t)(cast(ptrdiff_t) f.instruction + delta);
}

ubyte[] rejectionRecord(ref const ProbeFixture f, ulong reason)
{
    auto record = preparedRecord(f.kind, f.prefunding);
    record[64 .. 224] = 0;
    record[424 .. 440] = 0;
    record[446 .. 448] = 0;
    const t = f.offsets[3];
    const tLength = cast(size_t) readLE(f.bytes, t - 8, 8);
    auto prefix = new ubyte[176];
    const domain = cast(const(ubyte)[]) "AEA-H2-REJECT1";
    prefix[0 .. domain.length] = domain;
    prefix[16 .. 48] = f.bytes[t - 80 .. t - 48];
    prefix[48 .. 80] = f.bytes[t - 48 .. t - 16];
    record[64 .. 128] = prefix[16 .. 80];
    ubyte[] data;
    if (f.count == 6)
    {
        const d = f.offsets[5];
        const dLength = cast(size_t) readLE(f.bytes, d - 8, 8);
        data = f.bytes[d .. d + dLength].dup;
        prefix[80 .. 112] = f.bytes[d - 80 .. d - 48];
        prefix[112 .. 144] = f.bytes[d - 48 .. d - 16];
        prefix[161] = f.bytes[d - 85];
        record[128 .. 160] = prefix[80 .. 112];
        writeLE(record, 436, dLength, 4);
    }
    writeLE(prefix, 144, tLength, 8);
    writeLE(prefix, 152, data.length, 8);
    prefix[160] = f.bytes[t - 85];
    writeLE(prefix, 168, reason, 8);
    const digest = sha256Of(prefix ~ f.bytes[t .. t + tLength] ~ data);
    record[192 .. 224] = digest[];
    writeLE(record, 408, 106, 8);
    writeLE(record, 432, tLength, 4);
    record[448] = 5;
    writeLE(record, 456, reason, 8);
    return record;
}

ubyte[] rejectionFunded(ref const ProbeFixture f, size_t stage)
{
    auto bytes = f.bytes.dup;
    const at = f.offsets[2];
    if (stage >= 1)
    {
        const debit = f.prefunding < probeRent ? probeRent - f.prefunding : 0;
        writeLE(bytes, at - 16, f.prefunding + debit, 8);
        writeLE(bytes, f.offsets[4] - 16, 2_000_000 - debit, 8);
    }
    if (stage >= 2)
        writeLE(bytes, at - 8, 1536, 8);
    if (stage >= 3)
        bytes[at - 48 .. at - 16] = key(42);
    return bytes;
}

ubyte[] rejectedExpected(ref const ProbeFixture f, ulong reason)
{
    auto bytes = rejectionFunded(f, 3);
    const at = f.offsets[2];
    bytes[at .. at + 1536] = rejectionRecord(f, reason);
    const d = f.offsets[1];
    writeLE(bytes, d + 20, 3, 8);
    writeLE(bytes, d + 496, 1, 8);
    const count = bytes[d + 144];
    foreach (i; 1 .. count)
        bytes[d + 176 + (i - 1) * 40 .. d + 176 + i * 40] = bytes[d + 176 + i * 40 .. d + 216 + i * 40];
    --bytes[d + 144];
    bytes[d + 176 + (count - 1) * 40 .. d + 216 + (count - 1) * 40] = 0;
    return bytes;
}

private ProbeCase retained(string name, ProbeFixture f, ulong reason)
{
    f.rejection = true;
    return ProbeCase(name, f, rejectedExpected(f, reason), 0, 106);
}

ProbeCase[] rejectionCases()
{
    ProbeCase[] cases;
    foreach (prefunding; [0UL, 100UL, probeRent, probeRent + 1])
    {
        auto missing = probeFixture(0, 1, prefunding);
        resizeRole(missing, 3, null);
        missing.bytes[missing.offsets[3] - 85] = 0;
        missing.bytes[missing.offsets[3] - 48 .. missing.offsets[3] - 16] = 0;
        writeLE(missing.bytes, missing.offsets[3] - 16, 0, 8);
        cases ~= retained("absent queued account", missing, 900);
    }
    auto self = probeFixture();
    self.bytes[self.offsets[3] - 80 .. self.offsets[3] - 48] = key(42);
    self.bytes[self.offsets[1] + 176 .. self.offsets[1] + 208] = key(42);
    cases ~= retained("self discovery", self, 901);
    auto rawSelf = probeFixture(0, 1);
    resizeRole(rawSelf, 3, little(2, 4) ~ key(9));
    rawSelf.bytes[rawSelf.offsets[3] - 80 .. rawSelf.offsets[3] - 48] = key(42);
    rawSelf.bytes[rawSelf.offsets[3] - 48 .. rawSelf.offsets[3] - 16] = v3[];
    rawSelf.bytes[rawSelf.offsets[1] + 176 .. rawSelf.offsets[1] + 208] = key(42);
    cases ~= retained("self observation without ProgramData", rawSelf, 901);
    auto unknown = probeFixture(0, 1);
    unknown.bytes[unknown.offsets[3] - 48 .. unknown.offsets[3] - 16] = key(99);
    cases ~= retained("unsupported executable owner", unknown, 902);
    foreach (size; [0UL, 35UL, 36UL, 37UL])
    {
        auto header = probeFixture(0, 1);
        resizeRole(header, 3, new ubyte[cast(size_t) size]);
        header.bytes[header.offsets[3] - 48 .. header.offsets[3] - 16] = v3[];
        cases ~= retained("malformed upgradeable program header", header, 903);
    }
    foreach (same; [false, true])
    {
        auto header = probeFixture(0, 1);
        const target = header.bytes[header.offsets[3] - 80 .. header.offsets[3] - 48].dup;
        resizeRole(header, 3, little(2, 4) ~ (same ? target : key(0)));
        header.bytes[header.offsets[3] - 48 .. header.offsets[3] - 16] = v3[];
        cases ~= retained("invalid ProgramData pointer", header, 903);
    }
    foreach (size; [0UL, 44UL, 45UL, 108UL])
    {
        auto shortData = probeFixture();
        resizeRole(shortData, 5, new ubyte[cast(size_t) size]);
        cases ~= retained("short canonical ProgramData", shortData, 904);
    }
    auto dataOwner = probeFixture();
    dataOwner.bytes[dataOwner.offsets[5] - 48 .. dataOwner.offsets[5] - 16] = 0;
    cases ~= retained("canonical ProgramData wrong owner", dataOwner, 904);
    foreach (at; [0, 12])
    {
        auto tag = probeFixture();
        tag.bytes[tag.offsets[5] + at] = 4;
        cases ~= retained("malformed ProgramData state", tag, 904);
    }
    auto dataExecutable = probeFixture();
    dataExecutable.bytes[dataExecutable.offsets[5] - 85] = 1;
    cases ~= retained("canonical ProgramData executable", dataExecutable, 904);
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
    {
        auto code = probeFixture(0, kind);
        code.bytes[code.offsets[kind == 3 ? 5 : 3] + (kind == 3 ? 45 : 0)] = 0;
        cases ~= retained("invalid ELF prefix", code, 905);
    }
    return cases ~ rejectionFailures();
}

private ProbeCase[] rejectionFailures()
{
    ProbeCase[] cases;
    auto unknown = probeFixture(0, 1);
    unknown.rejection = true;
    unknown.bytes[unknown.offsets[3] - 48 .. unknown.offsets[3] - 16] = key(99);
    foreach (stage; 1 .. 4)
        cases ~= ProbeCase("rejection funding failure", unknown, rejectionFunded(unknown, stage - 1),
                408, 106, null, Fault.system, stage);
    cases ~= ProbeCase("rejection hash failure", unknown, unknown.bytes.dup, 805, 106, null, Fault
            .hash, 1);
    cases ~= ProbeCase("rejection recheck hash failure", unknown, rejectionFunded(unknown, 3),
            829, 106, null, Fault.hash, 2);
    auto changed = rejectionFunded(unknown, 3);
    changed[unknown.offsets[3] + 64] ^= 1;
    cases ~= ProbeCase("rejected source changed during funding", unknown, changed, 829, 106, null, Fault
            .changeCode);
    auto capped = unknown;
    capped.bytes = unknown.bytes.dup;
    writeLE(capped.bytes, capped.instruction + 29, 1, 8);
    cases ~= ProbeCase("rejection requires explicit rent cap", capped, capped.bytes.dup, 826, 106);
    foreach (role; [3, 5])
    {
        auto substitute = probeFixture();
        substitute.bytes[substitute.offsets[role] - 80] ^= 2;
        cases ~= ProbeCase("wrong target or ProgramData cannot justify skip", substitute,
                substitute.bytes.dup, role == 3 ? 821 : 801, 106);
    }
    auto omitted = probeFixture(0, 1);
    resizeRole(omitted, 3, little(2, 4) ~ key(9));
    omitted.bytes[omitted.offsets[3] - 48 .. omitted.offsets[3] - 16] = v3[];
    cases ~= ProbeCase("omitted ProgramData cannot justify skip", omitted, omitted.bytes.dup, 801, 106);
    auto writable = unknown;
    writable.bytes = unknown.bytes.dup;
    writable.bytes[writable.offsets[3] - 86] = 1;
    cases ~= ProbeCase("writable observation cannot justify skip", writable, writable.bytes.dup, 821, 106);
    return cases;
}

ProbeFixture afterRejection(ref const ProbeFixture before, const(ubyte)[] actual, ubyte kind)
{
    auto f = probeFixture(0, kind);
    f.nonce = 2;
    const from = before.offsets[1], at = f.offsets[1];
    f.bytes[at .. at + 512] = actual[from .. from + 512];
    f.bytes[f.offsets[2] - 80 .. f.offsets[2] - 48] = attemptAddress(2);
    f.bytes[f.offsets[3] - 80 .. f.offsets[3] - 48] = f.bytes[at + 176 .. at + 208];
    writeLE(f.bytes, f.instruction + 12, 3, 8);
    return f;
}

ubyte[] nextProbeExpected(ref const ProbeFixture f)
{
    import host.executable_fixtures : codeFixture, expectedIdentity;

    auto bytes = preparedExpected(f);
    auto code = codeFixture(f.kind);
    code.keys[0] = f.bytes[f.offsets[3] - 80 .. f.offsets[3] - 48].dup;
    const identity = expectedIdentity(code);
    auto record = bytes[f.offsets[2] .. f.offsets[2] + 1536];
    record[64 .. 224] = identity[32 .. 192];
    writeLE(record, 352, 2, 8);
    writeLE(record, 376, 3, 8);
    writeLE(record, 392, 107, 8);
    writeLE(record, 440, 1, 4);
    const d = f.offsets[1];
    writeLE(bytes, d + 20, 4, 8);
    writeLE(bytes, d + 496, 2, 8);
    writeLE(bytes, d + 504, 2, 8);
    return bytes;
}
