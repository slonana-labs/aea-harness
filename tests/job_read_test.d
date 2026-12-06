module job_read_test;

import aea.cpi_abi : SolSeed;
import aea.hashing : HashSlice;
import aea.job_address;
import aea.job_read;
import aea.job_state : JobStatus;
import host.elf : little, writeLE;
import host.job_fixtures;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private __gshared size_t hashes, failHash, derives, publishes, returnedLength;
private __gshared bool failDerive, failPublish;
private __gshared ubyte[1024] returned;

extern (C) ulong sol_sha256(const(HashSlice)* parts, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    if (++hashes == failHash)
    {
        output[0 .. 32] = 255;
        return 7;
    }
    SHA256 hash;
    hash.start();
    foreach (i; 0 .. count)
        hash.put(parts[i].data[0 .. parts[i].length]);
    output[0 .. 32] = hash.finish()[];
    return 0;
}

extern (C) ulong sol_try_find_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address, ubyte* bump) nothrow @nogc
{
    ++derives;
    assert(count == 3 && seeds[0].length == 16 && seeds[1].length == 32 && seeds[2].length == 8);
    assert(seeds[0].data[0 .. 10] == cast(const(ubyte)[]) "aea-k1-job");
    foreach (b; seeds[0].data[10 .. 16])
        assert(b == 0);
    bool expected = true;
    foreach (b; program[0 .. 32])
        expected = expected && b == 6;
    foreach (b; seeds[1].data[0 .. 32])
        expected = expected && b == 2;
    foreach (i; 0 .. 8)
        expected = expected && seeds[2].data[i] == (i == 0 ? 7 : 0);
    address[0 .. 32] = expected ? 1 : 222;
    *bump = 253;
    return failDerive ? 7 : 0;
}

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc
{
    assert(length <= returned.length);
    ++publishes;
    if (failPublish)
        return 9;
    returnedLength = cast(size_t) length;
    returned[0 .. returnedLength] = data[0 .. length];
    return 0;
}

private ubyte[] envelope(const(ubyte)[] record)
{
    auto bytes = new ubyte[8 + 96 + record.length + 10_240];
    writeLE(bytes, 0, 1, 8);
    bytes[8] = 255;
    bytes[16 .. 48] = 1;
    bytes[48 .. 80] = 6;
    writeLE(bytes, 80, 1050, 8);
    writeLE(bytes, 88, record.length, 8);
    bytes[96 .. 96 + record.length] = record;
    bytes ~= little(0);
    bytes ~= new ubyte[32];
    bytes[$ - 32 .. $] = 6;
    return bytes;
}

private void check(const(ubyte)[] bytes, bool result, ulong expected,
        const(ubyte)[] reply = null)
{
    hashes = derives = publishes = returnedLength = 0;
    returned[] = 165;
    const before = bytes.dup;
    assert(readJob(bytes, result) == expected);
    assert(bytes == before);
    if (expected == 0)
    {
        assert(publishes == 1 && returnedLength == reply.length);
        assert(returned[0 .. returnedLength] == reply);
    }
    else
    {
        assert(publishes == (failPublish ? 1 : 0) && returnedLength == 0);
        foreach (b; returned)
            assert(b == 165);
    }
}

private ubyte[] expectedStatus(const(ubyte)[] record)
{
    ubyte[] bytes = [record[9], record[452]];
    foreach (at; [20, 360, 384, 400, 408])
        bytes ~= record[at .. at + 8];
    return bytes ~ record[224 .. 256];
}

private void successfulReads()
{
    foreach (maximum; [false, true])
        foreach (ubyte phase; [cast(ubyte) 1, 2, 3, 4])
        {
            const record = jobRecord(phase, maximum);
            const bytes = envelope(record);
            check(bytes, false, 0, expectedStatus(record));
            assert(derives == 1 && hashes == (phase < 3 ? 2 : 3));
            check(bytes, true, phase < 3 ? JobStatus.phase : 0,
                    phase < 3 ? null : jobOutput(maximum));
        }
    foreach (test; jobCases())
        if (test.status == 0 && test.expected.length == 1280 && test.expected[9] == 5)
        {
            check(envelope(test.expected), false, 0, expectedStatus(test.expected));
            check(envelope(test.expected), true, JobStatus.phase);
        }
}

private void rejectedReads()
{
    const original = envelope(jobRecord(3));
    foreach (at; [9, 10, 11, 16, 48])
    {
        auto bytes = original.dup;
        bytes[at] ^= 1;
        check(bytes, false, JobStatus.authority);
        assert(hashes == 0 && derives == 0);
    }
    foreach (at; [28, 192])
    {
        auto record = jobRecord(3);
        record[at] ^= 1;
        bindJobTerms(record);
        check(envelope(record), false, JobStatus.authority);
        assert(hashes == 0 && derives == 0);
    }
    foreach (at; [64, 352])
    {
        auto record = jobRecord(3);
        record[at] ^= 1;
        bindJobTerms(record);
        check(envelope(record), false, JobStatus.authority);
        assert(hashes == 0 && derives == 1);
    }
    foreach (at; [224, 256, 288])
    {
        auto record = jobRecord(3);
        record[at] ^= 1;
        check(envelope(record), true, JobStatus.terms);
    }
    failDerive = true;
    check(original, false, JobStatus.authority);
    assert(hashes == 0);
    failDerive = false;
    foreach (fault; 1 .. 4)
    {
        failHash = fault;
        check(original, true, JobStatus.hash);
        assert(hashes == fault);
    }
    failHash = 0;
    failPublish = true;
    check(original, false, 9);
    check(original, true, 9);
    failPublish = false;
    auto surplusAccount = original.dup;
    surplusAccount[0] = 2;
    surplusAccount = surplusAccount[0 .. $ - 40] ~ new ubyte[8] ~ surplusAccount[$ - 40 .. $];
    check(surplusAccount, false, JobStatus.shape);
    assert(derives == 0 && hashes == 0);
    foreach (length; [0UL, 7UL, 95UL])
    {
        assert(readJob(original[0 .. length], false) != 0);
        assert(derives == 0 && hashes == 0);
    }
    assert(readJob(original[0 .. $ - 1], false) != 0);
    assert(derives == 0 && hashes == 0);
}

private void addressFailurePreservesOutputs()
{
    ubyte[32] program, customer, address;
    program[] = 6;
    customer[] = 2;
    address[] = 77;
    ubyte bump = 42;
    failDerive = true;
    assert(!deriveJobAddress(program, customer, 7, address, bump));
    foreach (b; address)
        assert(b == 77);
    assert(bump == 42);
    failDerive = false;
    assert(deriveJobAddress(program, customer, 7, address, bump));
    assert(bump == 253);
}

int main()
{
    successfulReads();
    rejectedReads();
    addressFailurePreservesOutputs();
    writeln("PASS authenticated job status/results, account roles, canonical PDA, hashes and fail-closed IO");
    return 0;
}
