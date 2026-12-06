/// Independent byte-level contract oracle. No production module is imported.
module host.job_fixtures;

import host.elf : little, readLE, writeLE;
import std.conv : to;
import std.digest.sha : sha256Of;

struct JobCase
{
    string name;
    ubyte[] record, wire, expected, payment;
    ulong status;
    size_t failHash;
}

ubyte[] jobContentDigest(string domain, const(ubyte)[] payload)
{
    auto prefix = new ubyte[16];
    prefix[0 .. domain.length] = cast(const(ubyte)[]) domain;
    return sha256Of(prefix ~ payload)[].dup;
}

void bindJobTerms(ubyte[] record)
{
    const length = cast(size_t) readLE(record, 448, 2);
    record[256 .. 288] = jobContentDigest("AEA-K1-INPUT1", record[480 .. 480 + length]);
    auto prefix = new ubyte[16];
    prefix[0 .. "AEA-K1-TERMS1".length] = cast(const(ubyte)[]) "AEA-K1-TERMS1";
    foreach (range; [[192, 224], [28, 60], [64, 96], [96, 128], [128, 160], [160, 192], [320, 352]])
        prefix ~= record[range[0] .. range[1]];
    prefix ~= record[352 .. 392];
    prefix ~= record[416 .. 440];
    prefix ~= record[256 .. 288];
    record[224 .. 256] = sha256Of(prefix)[];
}

ubyte[] jobInput(bool maximum = false)
{
    const size_t count = maximum ? 8 : 2;
    auto bytes = new ubyte[3 + count * 40];
    bytes[0] = 1;
    bytes[1] = 1;
    bytes[2] = cast(ubyte) count;
    foreach (i; 0 .. count)
    {
        bytes[3 + i * 40 .. 35 + i * 40] = cast(ubyte)(count - i);
        writeLE(bytes, 35 + i * 40, i + 1, 8);
    }
    return bytes;
}

/// Reverses a deliberately descending fixture, rather than calling the service.
ubyte[] jobOutput(bool maximum = false)
{
    const size_t count = maximum ? 8 : 2;
    auto bytes = new ubyte[3 + count * 40 + 24];
    bytes[0] = 1;
    bytes[1] = 1;
    bytes[2] = cast(ubyte) count;
    foreach (i; 0 .. count)
    {
        bytes[3 + i * 40 .. 35 + i * 40] = cast(ubyte)(i + 1);
        writeLE(bytes, 35 + i * 40, count - i, 8);
    }
    const tail = 3 + count * 40;
    writeLE(bytes, tail, count * (count + 1) / 2, 8);
    writeLE(bytes, tail + 8, 1, 8);
    writeLE(bytes, tail + 16, count, 8);
    return bytes;
}

ubyte[] jobRecord(ubyte phase = 1, bool maximum = false)
{
    auto bytes = new ubyte[1280];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAOBL01";
    bytes[8] = 1;
    bytes[9] = phase;
    writeLE(bytes, 12, 480, 2);
    writeLE(bytes, 16, 1216, 4);
    writeLE(bytes, 20, phase, 8);
    bytes[28 .. 60] = 1;
    foreach (i; 0 .. 5)
        bytes[64 + i * 32 .. 96 + i * 32] = cast(ubyte)(i + 2);
    bytes[320 .. 352] = 9;
    foreach (pair; [
            [352UL, 7UL], [360UL, 50UL], [368UL, 100UL], [376UL, 120UL], [384UL, 150UL],
            [416UL, 1000UL], [424UL, 100UL], [432UL, 950UL]
        ])
        writeLE(bytes, cast(size_t) pair[0], pair[1], 8);
    const payload = jobInput(maximum);
    writeLE(bytes, 448, payload.length, 2);
    bytes[480 .. 480 + payload.length] = payload;
    bytes[453] = 1;
    bindJobTerms(bytes);
    if (phase >= 2)
        writeLE(bytes, 392, 110, 8);
    if (phase == 3 || phase == 4)
    {
        const output = jobOutput(maximum);
        writeLE(bytes, 400, 140, 8);
        writeLE(bytes, 450, output.length, 2);
        bytes[808 .. 808 + output.length] = output;
        bytes[288 .. 320] = jobContentDigest("AEA-K1-OUTPUT1", output);
    }
    if (phase == 4)
    {
        writeLE(bytes, 408, 160, 8);
        writeLE(bytes, 440, 50, 8);
    }
    return bytes;
}

ubyte[] jobWire(ubyte op, const(ubyte)[] record, ulong slot = 110, ubyte actor = 0,
        const(ubyte)[] result = null)
{
    auto bytes = new ubyte[105];
    bytes[0] = op;
    writeLE(bytes, 1, slot, 8);
    writeLE(bytes, 9, 1050, 8);
    writeLE(bytes, 17, 1000, 8);
    writeLE(bytes, 25, 200, 8);
    bytes[33 .. 41] = record[20 .. 28];
    bytes[41 .. 73] = actor;
    bytes[73 .. 105] = record[224 .. 256];
    return bytes ~ result;
}

private ubyte[] payment(ubyte kind, ubyte destination, ulong amount = 50, ulong remaining = 1000)
{
    auto bytes = new ubyte[64];
    bytes[0] = kind;
    bytes[8 .. 40] = destination;
    writeLE(bytes, 40, amount, 8);
    writeLE(bytes, 48, remaining, 8);
    writeLE(bytes, 56, 200 + amount, 8);
    return bytes;
}

private ubyte[] refunded(const(ubyte)[] record, ubyte reason, ulong slot)
{
    auto result = record.dup;
    result[9] = 5;
    result[452] = reason;
    writeLE(result, 20, readLE(record, 20, 8) + 1, 8);
    writeLE(result, 408, slot, 8);
    writeLE(result, 440, 50, 8);
    return result;
}

private void success(ref JobCase[] cases, string name, ubyte[] record, ubyte[] wire,
        ubyte[] expected, ubyte[] effect = null)
{
    cases ~= JobCase(name, record, wire, expected, effect.length ? effect : new ubyte[64]);
}

private void reject(ref JobCase[] cases, string name, ubyte[] record, ubyte[] wire, ulong status)
{
    cases ~= JobCase(name, record, wire, null, null, status);
}

private void lifecycleCases(ref JobCase[] cases, bool maximum)
{
    const suffix = maximum ? " maximum" : "";
    auto offered = jobRecord(1, maximum);
    auto accepted = jobRecord(2, maximum);
    auto earned = jobRecord(3, maximum);
    auto paid = jobRecord(4, maximum);
    success(cases, "worker accepts" ~ suffix, offered, jobWire(1, offered, 110, 3), accepted);
    success(cases, "anonymous complete result" ~ suffix, accepted,
            jobWire(2, accepted, 140, 0, jobOutput(maximum)), earned);
    success(cases, "earned collection after deadline" ~ suffix, earned, jobWire(3, earned, 160), paid, payment(
            1, 4));
    auto earlyPaid = paid.dup;
    writeLE(earlyPaid, 408, 140, 8);
    success(cases, "same slot collection" ~ suffix, earned, jobWire(3, earned, 140), earlyPaid, payment(
            1, 4));
    success(cases, "unaccepted expiry at boundary" ~ suffix, offered, jobWire(4, offered, 120),
            refunded(offered, 1, 120), payment(2, 5));
    success(cases, "delivery expiry at boundary" ~ suffix, accepted, jobWire(4, accepted, 150),
            refunded(accepted, 2, 150), payment(2, 5));
    success(cases, "customer cancellation" ~ suffix, offered, jobWire(5, offered, 110, 2),
            refunded(offered, 3, 110), payment(2, 5));
    success(cases, "worker failure" ~ suffix, accepted, jobWire(6, accepted, 110, 3),
            refunded(accepted, 4, 110), payment(2, 5));
    success(cases, "late worker failure" ~ suffix, accepted, jobWire(6, accepted, 200, 3),
            refunded(accepted, 4, 200), payment(2, 5));
    success(cases, "surplus belongs to refund destination" ~ suffix, paid, jobWire(7, paid, 170),
            paid, payment(3, 5));
    auto returned = refunded(accepted, 2, 150);
    success(cases, "refunded surplus" ~ suffix, returned, jobWire(7, returned, 170), returned, payment(
            3, 5));
    auto exact = jobWire(7, paid, 170);
    writeLE(exact, 9, 1000, 8);
    reject(cases, "no surplus replay" ~ suffix, paid, exact, 1108);
    foreach (ubyte op; [cast(ubyte) 1, 2, 3, 4, 5, 6])
    {
        reject(cases, "paid terminal op " ~ to!string(op) ~ suffix, paid, jobWire(op, paid, 170), 1104);
        reject(cases, "refunded terminal op " ~ to!string(op) ~ suffix,
                returned, jobWire(op, returned, 170), 1104);
    }
}

private void boundaryCases(ref JobCase[] cases)
{
    auto offered = jobRecord(1), accepted = jobRecord(2), earned = jobRecord(3);
    reject(cases, "accept deadline", offered, jobWire(1, offered, 120, 3), 1106);
    reject(cases, "submit deadline", accepted, jobWire(2, accepted, 150, 0, jobOutput()), 1106);
    reject(cases, "unaccepted expiry early", offered, jobWire(4, offered, 119), 1106);
    reject(cases, "delivery expiry early", accepted, jobWire(4, accepted, 149), 1106);
    reject(cases, "earned cannot expire", earned, jobWire(4, earned, 150), 1104);
    reject(cases, "accepted cannot cancel", accepted, jobWire(5, accepted, 110, 2), 1104);
    reject(cases, "unaccepted cannot submit", offered, jobWire(2, offered, 110, 0, jobOutput()), 1104);
    reject(cases, "unearned cannot pay", accepted, jobWire(3, accepted, 110), 1104);
    reject(cases, "active cannot sweep", accepted, jobWire(7, accepted, 110), 1104);
    foreach (ubyte op; [cast(ubyte) 1, 5, 6])
    {
        auto record = op == 6 ? accepted : offered;
        foreach (ubyte actor; [cast(ubyte) 0, 8])
            reject(cases, "missing or unrelated signer", record, jobWire(op, record, 110, actor), 1105);
    }
    auto early = jobWire(1, offered, 99, 3);
    reject(cases, "slot regressed", offered, early, 1106);
    foreach (ubyte phase; [cast(ubyte) 1, 2, 3])
    {
        auto record = jobRecord(phase);
        const ubyte op = phase == 1 ? 1 : phase == 2 ? 6 : 3;
        const ulong slot = phase == 3 ? 160 : 110;
        auto wire = jobWire(op, record, slot, 3);
        writeLE(wire, 9, 1049, 8);
        reject(cases, "principal or floor missing", record, wire, 1108);
        wire = jobWire(op, record, slot, 3);
        writeLE(wire, 17, 1001, 8);
        reject(cases, "rent increase needs topup", record, wire, 1108);
        wire = jobWire(op, record, slot, 3);
        writeLE(wire, 17, ulong.max, 8);
        reject(cases, "rent increase cannot wrap", record, wire, 1108);
    }
    auto overflow = jobWire(3, earned, 160);
    writeLE(overflow, 25, ulong.max - 49, 8);
    reject(cases, "recipient overflow", earned, overflow, 1109);
    auto exact = jobWire(3, earned, 160);
    writeLE(exact, 25, ulong.max - 50, 8);
    auto effect = payment(1, 4);
    writeLE(effect, 56, ulong.max, 8);
    success(cases, "recipient exact maximum", earned, exact, jobRecord(4), effect);
    auto donation = jobWire(3, earned, 160);
    writeLE(donation, 9, 1550, 8);
    success(cases, "donation is not worker revenue", earned, donation, jobRecord(4), payment(1, 4, 50, 1500));
    auto lowerRent = jobWire(3, earned, 160);
    writeLE(lowerRent, 17, 900, 8);
    writeLE(lowerRent, 9, 1049, 8);
    reject(cases, "original storage promise retained", earned, lowerRent, 1108);
    foreach (ubyte op; [cast(ubyte) 1, 2, 3, 4, 5, 6, 7])
    {
        auto wire = jobWire(op, accepted, 110);
        wire[33] ^= 1;
        reject(cases, "stale revision " ~ to!string(op), accepted, wire, 1103);
        wire = jobWire(op, accepted, 110);
        wire[73] ^= 1;
        reject(cases, "wrong terms " ~ to!string(op), accepted, wire, 1102);
    }
}

private void malformedCases(ref JobCase[] cases)
{
    auto offered = jobRecord(), accepted = jobRecord(2), earned = jobRecord(3);
    foreach (tag; 0 .. 256)
    {
        if (tag == 0 || tag >= 8)
            reject(cases, "unknown operation " ~ to!string(tag), offered, jobWire(cast(ubyte) tag, offered), 1100);
        if (tag == 0 || tag >= 6)
        {
            auto record = offered.dup;
            record[9] = cast(ubyte) tag;
            reject(cases, "unknown phase " ~ to!string(tag), record, jobWire(1, offered), 1101);
        }
        if (tag >= 5)
        {
            auto record = refunded(offered, 1, 120);
            record[452] = cast(ubyte) tag;
            reject(cases, "unknown refund reason " ~ to!string(tag), record, jobWire(7, record, 170), 1101);
        }
    }
    foreach (at; [0, 8, 10, 11, 12, 14, 15, 16, 60, 63, 453, 454, 479, 1160, 1279])
    {
        auto record = offered.dup;
        record[at] ^= 128;
        reject(cases, "record header or reserved " ~ to!string(at), record, jobWire(1, offered), 1100);
    }
    foreach (at; 563 .. 808)
    {
        auto record = offered.dup;
        record[at] = 1;
        reject(cases, "input padding " ~ to!string(at), record, jobWire(1, offered), 1100);
    }
    foreach (at; 808 .. 1160)
    {
        auto record = offered.dup;
        record[at] = 1;
        reject(cases, "output padding " ~ to!string(at), record, jobWire(1, offered), 1100);
    }
    foreach (at; 0 .. 107)
    {
        auto changed = jobOutput();
        changed[at] ^= 1;
        reject(cases, "wrong result byte " ~ to!string(at), accepted, jobWire(2, accepted, 140, 0, changed), 1107);
        auto record = earned.dup;
        record[808 + at] ^= 1;
        reject(cases, "retained result byte " ~ to!string(at), record, jobWire(3, earned, 160), 1107);
    }
    foreach (length; [0, 1, 2, 3, 43, 83, 106, 108, 347, 348])
        reject(cases, "result length " ~ to!string(length), accepted,
                jobWire(2, accepted, 140, 0, new ubyte[length]), 1107);
    foreach (range; [[28, 60], [64, 224], [224, 288], [320, 352]])
        foreach (at; range[0] .. range[1])
        {
            auto record = offered.dup;
            record[at] ^= 1;
            reject(cases, "uncommitted identity " ~ to!string(at), record, jobWire(1, offered), 1102);
        }
    foreach (at; 288 .. 320)
    {
        auto record = earned.dup;
        record[at] ^= 1;
        reject(cases, "uncommitted output digest " ~ to!string(at), record, jobWire(3, earned, 160), 1102);
    }
    foreach (length; [0, 63, 479, 1279, 1281])
        reject(cases, "record length " ~ to!string(length), new ubyte[length], jobWire(1, offered), 1100);
    foreach (length; 0 .. 105)
        reject(cases, "wire truncation " ~ to!string(length), offered, new ubyte[length], 1100);
    reject(cases, "non-submit trailing bytes", offered, jobWire(1, offered, 110, 3, [cast(ubyte) 0]), 1100);
}

private void serviceCases(ref JobCase[] cases)
{
    auto offered = jobRecord();
    auto payload = jobInput()[0 .. 43].dup;
    payload[2] = 1;
    offered[480 .. 808] = 0;
    offered[480 .. 523] = payload;
    writeLE(offered, 448, 43, 2);
    bindJobTerms(offered);
    auto accepted = offered.dup;
    accepted[9] = 2;
    writeLE(accepted, 20, 2, 8);
    writeLE(accepted, 392, 110, 8);
    success(cases, "minimum one-record offer", offered, jobWire(1, offered, 110, 3), accepted);
    const result = payload ~ little(1) ~ little(1) ~ little(1);
    auto earned = accepted.dup;
    earned[9] = 3;
    writeLE(earned, 20, 3, 8);
    writeLE(earned, 400, 149, 8);
    writeLE(earned, 450, result.length, 2);
    earned[808 .. 875] = result;
    earned[288 .. 320] = jobContentDigest("AEA-K1-OUTPUT1", result);
    success(cases, "minimum result last eligible slot", accepted,
            jobWire(2, accepted, 149, 0, result), earned);
    auto lastAcceptance = accepted.dup;
    writeLE(lastAcceptance, 392, 119, 8);
    success(cases, "last eligible acceptance slot", offered, jobWire(1, offered, 119, 3), lastAcceptance);
    auto firstAcceptance = accepted.dup;
    writeLE(firstAcceptance, 392, 100, 8);
    success(cases, "creation-slot acceptance", offered, jobWire(1, offered, 100, 3), firstAcceptance);
    foreach (at; [480, 481, 482])
    {
        auto invalid = jobRecord();
        invalid[at] = 255;
        bindJobTerms(invalid);
        reject(cases, "unsupported service version unit or count", invalid, jobWire(1, invalid), 1107);
    }
    auto duplicate = jobRecord();
    duplicate[523 .. 555] = duplicate[483 .. 515];
    bindJobTerms(duplicate);
    reject(cases, "duplicate input IDs", duplicate, jobWire(1, duplicate), 1107);
    auto overflowing = jobRecord();
    writeLE(overflowing, 515, ulong.max, 8);
    bindJobTerms(overflowing);
    reject(cases, "input sum overflow", overflowing, jobWire(1, overflowing), 1107);
    auto counts = jobRecord();
    counts[481] = 0;
    bindJobTerms(counts);
    auto acceptedCounts = counts.dup;
    acceptedCounts[9] = 2;
    writeLE(acceptedCounts, 20, 2, 8);
    writeLE(acceptedCounts, 392, 110, 8);
    success(cases, "count units accepted", counts, jobWire(1, counts, 110, 3), acceptedCounts);
    foreach (at; [352, 360, 368, 416])
    {
        auto invalid = offered.dup;
        writeLE(invalid, at, 0, 8);
        bindJobTerms(invalid);
        reject(cases, "zero required term " ~ to!string(at), invalid, jobWire(1, invalid), 1102);
    }
    foreach (at; [376, 384])
    {
        auto invalid = offered.dup;
        writeLE(invalid, at, 100, 8);
        bindJobTerms(invalid);
        reject(cases, "non-increasing deadline " ~ to!string(at), invalid, jobWire(1, invalid), 1102);
    }
    auto badFunding = offered.dup;
    writeLE(badFunding, 432, 949, 8);
    bindJobTerms(badFunding);
    reject(cases, "funding debit mismatch", badFunding, jobWire(1, badFunding), 1102);
    foreach (at; [64, 96, 128, 160, 192, 320])
    {
        auto aliasing = offered.dup;
        aliasing[at .. at + 32] = 1;
        bindJobTerms(aliasing);
        reject(cases, "principal aliases job", aliasing, jobWire(1, aliasing), 1102);
    }
}

private void entitlementCases(ref JobCase[] cases)
{
    auto accepted = jobRecord(2);
    auto earned = jobRecord(3);
    auto firstSlot = earned.dup;
    writeLE(firstSlot, 400, 110, 8);
    success(cases, "delivery in acceptance slot", accepted,
            jobWire(2, accepted, 110, 0, jobOutput()), firstSlot);
    auto lastSlot = jobRecord(4);
    writeLE(lastSlot, 408, ulong.max, 8);
    success(cases, "earned price has no collection expiry", earned,
            jobWire(3, earned, ulong.max), lastSlot, payment(1, 4));

    // A hash-only verifier would incorrectly accept this retained record.
    auto falseSummary = earned.dup;
    falseSummary[891] ^= 1;
    falseSummary[288 .. 320] = jobContentDigest("AEA-K1-OUTPUT1", falseSummary[808 .. 915]);
    reject(cases, "correctly hashed false summary", falseSummary, jobWire(3, falseSummary, 160), 1107);

    // The same principal can be customer, worker, beneficiary, payer and refund
    // destination. Only aliasing the protected job itself is forbidden here.
    auto samePrincipal = jobRecord();
    foreach (at; [64, 96, 128, 160, 320])
        samePrincipal[at .. at + 32] = 2;
    bindJobTerms(samePrincipal);
    auto sharedAccepted = samePrincipal.dup;
    sharedAccepted[9] = 2;
    writeLE(sharedAccepted, 20, 2, 8);
    writeLE(sharedAccepted, 392, 110, 8);
    success(cases, "shared principal accepts", samePrincipal, jobWire(1, samePrincipal, 110, 2), sharedAccepted);
    success(cases, "shared principal receives fixed refund", sharedAccepted,
            jobWire(6, sharedAccepted, 110, 2), refunded(sharedAccepted, 4, 110), payment(2, 2));

    foreach (ubyte phase; [cast(ubyte) 1, 2, 3, 4])
    {
        auto record = jobRecord(phase);
        const ubyte op = phase == 4 ? 7 : phase;
        auto absentRent = jobWire(op, record, 170, 3);
        writeLE(absentRent, 17, 0, 8);
        reject(cases, "missing runtime rent observation", record, absentRent, 1108);
    }
}

private void surplusCases(ref JobCase[] cases)
{
    auto paid = jobRecord(4);
    auto higherRent = jobWire(7, paid, 170);
    writeLE(higherRent, 9, 2000, 8);
    writeLE(higherRent, 17, 1500, 8);
    success(cases, "surplus preserves increased rent", paid, higherRent, paid, payment(3, 5, 500, 1500));
    auto lowerRent = jobWire(7, paid, 170);
    writeLE(lowerRent, 9, 1100, 8);
    writeLE(lowerRent, 17, 900, 8);
    success(cases, "surplus preserves contracted rent", paid, lowerRent, paid, payment(3, 5, 100));
    auto maximumBalance = jobWire(7, paid, 170);
    writeLE(maximumBalance, 9, ulong.max, 8);
    success(cases, "maximum donated surplus", paid, maximumBalance, paid, payment(3, 5, ulong.max - 1000));
    auto overflowing = maximumBalance.dup;
    writeLE(overflowing, 25, 1001, 8);
    reject(cases, "surplus recipient overflow", paid, overflowing, 1109);
}

JobCase[] jobCases()
{
    JobCase[] cases;
    lifecycleCases(cases, false);
    lifecycleCases(cases, true);
    boundaryCases(cases);
    malformedCases(cases);
    serviceCases(cases);
    entitlementCases(cases);
    surplusCases(cases);
    foreach (ubyte phase; [cast(ubyte) 1, 2, 3])
        foreach (size_t hash; 1 .. 4)
        {
            if (phase == 1 && hash == 3)
                continue;
            auto record = jobRecord(phase);
            const ubyte op = phase == 1 ? 1 : phase == 2 ? 2 : 3;
            const ulong slot = phase == 3 ? 160 : 110;
            auto wire = jobWire(op, record, slot, 3, phase == 2 ? jobOutput() : null);
            cases ~= JobCase("SHA failure " ~ to!string(phase) ~ "/" ~ to!string(hash),
                    record, wire, null, null, 1111, hash);
        }
    return cases;
}

ubyte[] jobEnvelope(ref const JobCase test)
{
    auto account = new ubyte[96 + test.record.length + 10_240 + (8 - test.record.length % 8) % 8];
    account[0] = 255;
    account[2] = 1;
    account[8 .. 40] = 1;
    account[40 .. 72] = 6;
    writeLE(account, 72, 1050, 8);
    writeLE(account, 80, test.record.length, 8);
    account[88 .. 88 + test.record.length] = test.record;
    auto program = new ubyte[32];
    program[] = 6;
    return little(1) ~ account ~ little(test.wire.length) ~ test.wire ~ program;
}
