module job_transition_test;

import aea.cpi_abi : SolSeed;
import aea.hashing : HashSlice;
import aea.job : JobCommand, JobOp;
import aea.job_state : JobStatus;
import aea.job_transition;
import aea.loader : maxAccountData, DecodeStatus;
import host.elf : little, readLE, writeLE;
import host.job_fixtures;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private __gshared ulong currentSlot = 110, rentRate = 1;
private __gshared bool failClock, failRent, failAddress, wrongAddress, badRent;
private __gshared size_t hashes, failHash, checks;

extern (C) ulong sol_sha256(const(HashSlice)* parts, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (++hashes == failHash)
        return 7;
    SHA256 digest;
    digest.start();
    foreach (i; 0 .. count)
        digest.put(parts[i].data[0 .. parts[i].length]);
    output[0 .. 32] = digest.finish()[];
    return 0;
}

extern (C) ulong sol_get_clock_sysvar(ubyte* output) nothrow @nogc
{
    output[0 .. 40] = 0;
    foreach (i; 0 .. 8)
        output[i] = cast(ubyte)(currentSlot >> (8 * i));
    return failClock ? 1 : 0;
}

extern (C) ulong sol_get_rent_sysvar(ubyte* output) nothrow @nogc
{
    output[0 .. 24] = 0;
    foreach (i; 0 .. 8)
        output[i] = cast(ubyte)(rentRate >> (8 * i));
    output[15] = badRent ? 0 : 0x40;
    return failRent ? 1 : 0;
}

extern (C) ulong sol_try_find_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address, ubyte* bump) nothrow @nogc
{
    assert(count == 3 && seeds[0].length == 16 && seeds[1].length == 32 && seeds[2].length == 8);
    assert(seeds[0].data[0 .. 10] == cast(const(ubyte)[]) "aea-k1-job");
    foreach (value; seeds[0].data[10 .. 16])
        assert(value == 0);
    bool expected = !wrongAddress;
    foreach (i; 0 .. 32)
        expected = expected && program[i] == 6 && seeds[1].data[i] == 2;
    foreach (i; 0 .. 8)
        expected = expected && seeds[2].data[i] == (i == 0 ? 7 : 0);
    address[0 .. 32] = expected ? 1 : 222;
    *bump = 253;
    return failAddress ? 1 : 0;
}

private struct Envelope
{
    ubyte[] bytes;
    size_t[] offsets;
}

private void account(ref Envelope envelope, ubyte key, ubyte owner, bool signer,
        bool writable, const(ubyte)[] data, ulong balance)
{
    const at = envelope.bytes.length;
    envelope.offsets ~= at;
    envelope.bytes.length += 96 + data.length + 10_240 + (8 - data.length % 8) % 8;
    envelope.bytes[at] = 255;
    envelope.bytes[at + 1] = cast(ubyte) signer;
    envelope.bytes[at + 2] = cast(ubyte) writable;
    envelope.bytes[at + 8 .. at + 40] = key;
    envelope.bytes[at + 40 .. at + 72] = owner;
    writeLE(envelope.bytes, at + 72, balance, 8);
    writeLE(envelope.bytes, at + 80, data.length, 8);
    envelope.bytes[at + 88 .. at + 88 + data.length] = data;
}

private Envelope envelope(const(ubyte)[] record, JobOp op, ulong balance = 2866,
        ulong receiverBalance = 300, bool actorAlias = false, ubyte receiverOwner = 0,
        const(ubyte)[] receiverData = null)
{
    Envelope value;
    value.bytes = new ubyte[8];
    account(value, 1, 6, false, true, record, balance);
    switch (op)
    {
    case JobOp.accept:
        // A program-owned multisig authority is legitimate when the runtime
        // supplies its real signer privilege; owner does not grant authority.
        account(value, record[96], 17, true, false, [cast(ubyte) 91], 100);
        break;
    case JobOp.submit:
        break;
    case JobOp.pay:
        account(value, record[128], receiverOwner, false, true, receiverData, receiverBalance);
        break;
    case JobOp.expire:
    case JobOp.sweep:
        account(value, record[160], receiverOwner, false, true, receiverData, receiverBalance);
        break;
    case JobOp.cancel:
    case JobOp.declareFailure:
        account(value, record[160], receiverOwner, actorAlias, true, receiverData, receiverBalance);
        if (actorAlias)
        {
            value.bytes ~= [cast(ubyte) 1, 0, 0, 0, 0, 0, 0, 0];
            value.offsets ~= value.offsets[1];
        }
        else
            account(value, op == JobOp.cancel ? record[64] : record[96], 17, true, false,
                    [cast(ubyte) 91], 100);
        break;
    default:
        assert(false);
    }
    writeLE(value.bytes, 0, value.offsets.length, 8);
    value.bytes ~= little(0);
    value.bytes ~= new ubyte[32];
    value.bytes[$ - 32 .. $] = 6;
    return value;
}

private JobCommand command(JobOp op, const(ubyte)[] record, const(ubyte)[] result = null)
{
    JobCommand value;
    value.op = op;
    value.revision = readLE(record, 20, 8);
    value.termsHash[] = record[224 .. 256];
    value.result = result;
    return value;
}

private void reject(ref Envelope value, ref const JobCommand request, ulong expected)
{
    const before = value.bytes.dup;
    hashes = 0;
    const status = transitionJob(value.bytes, request);
    assert(status == expected);
    assert(value.bytes == before, "failed transition changed account envelope");
    ++checks;
}

private void success(ref Envelope value, ref const JobCommand request,
        const(ubyte)[] record, ulong remaining = 2866, ulong credited = 300)
{
    auto expected = value.bytes.dup;
    expected[96 .. 1376] = record;
    writeLE(expected, 80, remaining, 8);
    if (request.op >= JobOp.pay)
        writeLE(expected, value.offsets[1] + 72, credited, 8);
    hashes = 0;
    assert(transitionJob(value.bytes, request) == 0);
    assert(value.bytes == expected, "unexpected account change or incorrect complete poststate");
    ++checks;
}

private ubyte[] refund(const(ubyte)[] record, ulong slot, ubyte reason)
{
    auto expected = record.dup;
    expected[9] = 5;
    expected[452] = reason;
    writeLE(expected, 20, readLE(record, 20, 8) + 1, 8);
    writeLE(expected, 408, slot, 8);
    writeLE(expected, 440, 50, 8);
    return expected;
}

private void lifecycle()
{
    foreach (maximum; [false, true])
    {
        const offered = jobRecord(1, maximum);
        auto offer = envelope(offered, JobOp.accept);
        const accept = command(JobOp.accept, offered);
        currentSlot = 110;
        success(offer, accept, jobRecord(2, maximum));
        reject(offer, accept, JobStatus.stale);

        const accepted = jobRecord(2, maximum);
        auto delivery = envelope(accepted, JobOp.submit);
        const submit = command(JobOp.submit, accepted, jobOutput(maximum));
        currentSlot = 140;
        success(delivery, submit, jobRecord(3, maximum));
        reject(delivery, submit, JobStatus.stale);

        const earned = jobRecord(3, maximum);
        auto collection = envelope(earned, JobOp.pay);
        const pay = command(JobOp.pay, earned);
        currentSlot = 160;
        success(collection, pay, jobRecord(4, maximum), 2816, 350);
        reject(collection, pay, JobStatus.stale);
        const paidRequest = command(JobOp.pay, jobRecord(4, maximum));
        reject(collection, paidRequest, JobStatus.phase);

        const paid = jobRecord(4, maximum);
        auto surplus = envelope(paid, JobOp.sweep, 3000);
        const sweep = command(JobOp.sweep, paid);
        success(surplus, sweep, paid, 2816, 484);
        reject(surplus, sweep, JobStatus.balance);
        // Surplus replay returns a later donation to the fixed refund account.
        writeLE(surplus.bytes, 80, 2826, 8);
        success(surplus, sweep, paid, 2816, 494);
    }
    foreach (op; [JobOp.expire, JobOp.cancel, JobOp.declareFailure])
        foreach (ubyte phase; [1, 2])
        {
            if ((op == JobOp.cancel && phase != 1) || (op == JobOp.declareFailure && phase != 2))
                continue;
            const record = jobRecord(phase);
            const reason = op == JobOp.expire ? phase : op == JobOp.cancel ? 3 : 4;
            currentSlot = op == JobOp.expire ? (phase == 1 ? 120 : 150) : 140;
            auto value = envelope(record, op);
            const request = command(op, record);
            const expected = refund(record, currentSlot, cast(ubyte) reason);
            success(value, request, expected, 2816, 350);
            reject(value, request, JobStatus.stale);
        }
    foreach (op; [JobOp.cancel, JobOp.declareFailure])
    {
        auto record = jobRecord(op == JobOp.cancel ? 1 : 2);
        record[160 .. 192] = op == JobOp.cancel ? 2 : 3;
        bindJobTerms(record);
        auto value = envelope(record, op, 2866, 300, true);
        const request = command(op, record);
        currentSlot = 140;
        const expected = refund(record, currentSlot, op == JobOp.cancel ? 3 : 4);
        auto missingSigner = Envelope(value.bytes.dup, value.offsets);
        missingSigner.bytes[value.offsets[1] + 1] = 0;
        reject(missingSigner, request, JobStatus.authority);
        success(value, request, expected, 2816, 350);
    }
}

private void failures()
{
    const record = jobRecord(3);
    const request = command(JobOp.pay, record);
    currentSlot = 160;
    foreach (where; [0, 1])
        foreach (offset; [2, 3, 8, 40])
        {
            if (where == 1 && offset == 40)
                continue; // Any owner may receive lamports without data authority.
            auto value = envelope(record, JobOp.pay);
            value.bytes[value.offsets[where] + offset] ^= 1;
            reject(value, request, JobStatus.authority);
        }
    auto jobSigner = envelope(record, JobOp.pay);
    jobSigner.bytes[9] = 1;
    reject(jobSigner, request, JobStatus.authority);
    foreach (at; [28, 192, 224, 256, 288])
    {
        auto badRecord = record.dup;
        badRecord[at] ^= 1;
        auto value = envelope(badRecord, JobOp.pay);
        reject(value, request, at < 224 ? JobStatus.authority : JobStatus.terms);
    }
    foreach (at; [64, 352])
    {
        auto badRecord = record.dup;
        badRecord[at] ^= 1;
        bindJobTerms(badRecord);
        auto value = envelope(badRecord, JobOp.pay);
        const badRequest = command(JobOp.pay, badRecord);
        reject(value, badRequest, JobStatus.authority);
    }
    foreach (fault; 1 .. 4)
    {
        failHash = fault;
        auto value = envelope(record, JobOp.pay);
        reject(value, request, JobStatus.hash);
    }
    failHash = 0;
    foreach (fault; 0 .. 5)
    {
        failClock = fault == 0;
        failRent = fault == 1;
        failAddress = fault == 2;
        wrongAddress = fault == 3;
        badRent = fault == 4;
        auto value = envelope(record, JobOp.pay);
        reject(value, request, fault < 2 ? JobStatus.state : fault < 4 ? JobStatus.authority : JobStatus
                .balance);
    }
    failClock = failRent = failAddress = wrongAddress = badRent = false;
    foreach (rate; [0UL, ulong.max])
    {
        rentRate = rate;
        auto value = envelope(record, JobOp.pay);
        reject(value, request, JobStatus.balance);
    }
    rentRate = 1;
    foreach (balance; [0UL, 1000, 2815, 2816, 2865])
    {
        auto value = envelope(record, JobOp.pay, balance);
        reject(value, request, JobStatus.balance);
    }
    auto emptyReceiver = envelope(record, JobOp.pay, 2866, 0);
    reject(emptyReceiver, request, JobStatus.balance);
    auto overflowing = envelope(record, JobOp.pay, 2866, ulong.max);
    reject(overflowing, request, JobStatus.overflow);
    auto funded = envelope(record, JobOp.pay, ulong.max, ulong.max - 50);
    success(funded, request, jobRecord(4), ulong.max - 50, ulong.max);

    const accepted = jobRecord(2);
    foreach (slot; [109UL, 150, ulong.max])
    {
        currentSlot = slot;
        auto value = envelope(accepted, JobOp.submit);
        const submit = command(JobOp.submit, accepted, jobOutput());
        reject(value, submit, JobStatus.deadline);
    }
    currentSlot = 140;
    foreach (fault; [false, true])
    {
        auto output = jobOutput();
        if (!fault)
            output[$ - 1] ^= 1;
        failHash = fault ? 3 : 0;
        auto value = envelope(accepted, JobOp.submit);
        const submit = command(JobOp.submit, accepted, output);
        reject(value, submit, fault ? JobStatus.hash : JobStatus.result);
    }
    failHash = 0;
    const offered = jobRecord();
    const accept = command(JobOp.accept, offered);
    auto unsignedWorker = envelope(offered, JobOp.accept);
    unsignedWorker.bytes[unsignedWorker.offsets[1] + 1] = 0;
    reject(unsignedWorker, accept, JobStatus.authority);
    currentSlot = 120;
    auto late = envelope(offered, JobOp.accept);
    reject(late, accept, JobStatus.deadline);
    auto unknown = envelope(offered, JobOp.submit);
    auto badCommand = command(JobOp.submit, offered);
    badCommand.op = cast(JobOp) 255;
    reject(unknown, badCommand, JobStatus.shape);
}

private void envelopeBoundaries()
{
    const earned = jobRecord(3);
    const pay = command(JobOp.pay, earned);
    const original = envelope(earned, JobOp.pay);
    currentSlot = 160;
    foreach (length; [0UL, 7, 95, 1375, original.bytes[1 .. $].length])
    {
        auto truncated = original.bytes[0 .. length].dup;
        const before = truncated.dup;
        assert(transitionJob(truncated, pay) != 0);
        assert(truncated == before);
        ++checks;
    }
    Envelope aliasedJob;
    aliasedJob.bytes = original.bytes[0 .. original.offsets[1]] ~ new ubyte[8] ~ original.bytes[$ - 40 .. $];
    reject(aliasedJob, pay, JobStatus.authority);
    Envelope extra;
    extra.bytes = original.bytes[0 .. $ - 40] ~ new ubyte[8] ~ original.bytes[$ - 40 .. $];
    writeLE(extra.bytes, 0, 3, 8);
    reject(extra, pay, JobStatus.shape);

    // The receiver retains its application data when receiving lamports.
    Envelope dataReceiver;
    dataReceiver.bytes = new ubyte[8];
    account(dataReceiver, 1, 6, false, true, earned, 2866);
    account(dataReceiver, 4, 0, false, true, [cast(ubyte) 0], 300);
    writeLE(dataReceiver.bytes, 0, 2, 8);
    dataReceiver.bytes ~= little(0) ~ original.bytes[$ - 32 .. $];
    success(dataReceiver, pay, jobRecord(4), 2816, 350);

    // Signer flags are required minima: ambient writability is permitted.
    const offered = jobRecord();
    const accept = command(JobOp.accept, offered);
    auto writableWorker = envelope(offered, JobOp.accept);
    writableWorker.bytes[writableWorker.offsets[1] + 2] = 1;
    currentSlot = 110;
    success(writableWorker, accept, jobRecord(2));
    JobCommand mutableCommand = accept;
    mutableCommand.result = [cast(ubyte) 1];
    auto unexpectedResult = envelope(offered, JobOp.accept);
    reject(unexpectedResult, mutableCommand, JobStatus.shape);
    mutableCommand = accept;
    mutableCommand.termsHash[0] ^= 1;
    auto wrongTerms = envelope(offered, JobOp.accept);
    reject(wrongTerms, mutableCommand, JobStatus.terms);
    mutableCommand = accept;
    mutableCommand.revision = ulong.max;
    auto wrongRevision = envelope(offered, JobOp.accept);
    reject(wrongRevision, mutableCommand, JobStatus.stale);
}

private void accountReceipts()
{
    currentSlot = 160;
    const earned = jobRecord(3);
    const pay = command(JobOp.pay, earned);
    foreach (size; [0UL, 1UL, 80UL, 4096UL, 9137UL, maxAccountData])
        foreach (ubyte owner; [cast(ubyte) 0, 17, 6])
        {
            auto data = new ubyte[size];
            foreach (i, ref b; data)
                b = cast(ubyte)(i * 17 + 91);
            const floor = (128 + size) * 2;
            auto value = envelope(earned, JobOp.pay, 2866, floor - 50, false, owner, data);
            success(value, pay, jobRecord(4), 2816, floor);
            auto insufficient = envelope(earned, JobOp.pay, 2866, floor - 51, false, owner, data);
            reject(insufficient, pay, JobStatus.balance);
            auto overflow = envelope(earned, JobOp.pay, 2866, ulong.max, false, owner, data);
            reject(overflow, pay, JobStatus.overflow);
        }
    foreach (op; [JobOp.cancel, JobOp.declareFailure])
        foreach (actorAlias; [false, true])
        {
            auto record = jobRecord(op == JobOp.cancel ? 1 : 2);
            record[160 .. 192] = actorAlias ? (op == JobOp.cancel ? 2 : 3) : 5;
            bindJobTerms(record);
            const request = command(op, record);
            ubyte[73] multisigData;
            multisigData[] = 173;
            const floor = (128 + multisigData.length) * 2;
            currentSlot = 140;
            auto value = envelope(record, op, 2866, floor, actorAlias, 17, multisigData[]);
            const expected = refund(record, currentSlot, op == JobOp.cancel ? 3 : 4);
            success(value, request, expected, 2816, floor + 50);
            reject(value, request, JobStatus.stale);
            auto insufficient = envelope(record, op, 2866, floor - 51,
                    actorAlias, 17, multisigData[]);
            reject(insufficient, request, JobStatus.balance);
            auto exact = envelope(record, op, 2866, floor - 50, actorAlias, 17, multisigData[]);
            success(exact, request, expected, 2816, floor);
        }
    const offered = jobRecord();
    const expire = command(JobOp.expire, offered);
    currentSlot = 120;
    ubyte[80] nonceData;
    nonceData[] = 83;
    auto expired = envelope(offered, JobOp.expire, 2866, 500, false, 0, nonceData[]);
    success(expired, expire, refund(offered, 120, 1), 2816, 550);
    const paid = jobRecord(4);
    const sweep = command(JobOp.sweep, paid);
    currentSlot = 160;
    auto surplus = envelope(paid, JobOp.sweep, 3000, 500, false, 17, nonceData[]);
    success(surplus, sweep, paid, 2816, 684);

    auto oversized = envelope(earned, JobOp.pay, 2866, ulong.max - 50,
            false, 17, new ubyte[maxAccountData + 1]);
    reject(oversized, pay, DecodeStatus.limit);
    const ulong rateLimit = (1UL << 53) / (128 + maxAccountData);
    rentRate = rateLimit;
    const floor = (128 + maxAccountData) * rateLimit * 2;
    const jobFloor = (128 + 1280) * rateLimit * 2;
    auto exactRate = envelope(earned, JobOp.pay, jobFloor + 50, floor - 50,
            false, 17, new ubyte[maxAccountData]);
    success(exactRate, pay, paid, jobFloor, floor);
    rentRate = rateLimit + 1;
    auto unsupportedRate = envelope(earned, JobOp.pay, ulong.max, ulong.max - 50,
            false, 17, new ubyte[maxAccountData]);
    reject(unsupportedRate, pay, JobStatus.balance);
    rentRate = 1;
}

/// An earned job whose beneficiary cannot be credited has no other exit: pay fails and every
/// other operation is refused by phase, so the funds stay locked. Clients must vet the beneficiary.
private void earnedLock()
{
    const earned = jobRecord(3);
    currentSlot = 160;
    auto unusable = envelope(earned, JobOp.pay, 2866, 0);
    const payRequest = command(JobOp.pay, earned);
    reject(unusable, payRequest, JobStatus.balance);
    foreach (op; [JobOp.expire, JobOp.cancel, JobOp.declareFailure, JobOp.sweep])
    {
        auto value = envelope(earned, op, 2866, 0);
        const request = command(op, earned);
        reject(value, request, JobStatus.phase);
    }
}

int main()
{
    lifecycle();
    failures();
    envelopeBoundaries();
    accountReceipts();
    earnedLock();
    writeln("PASS ", checks, " authenticated job transition and full-envelope atomicity checks");
    return 0;
}
