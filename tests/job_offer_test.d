module job_offer_test;

import aea.cpi_abi;
import aea.hashing;
import aea.job_offer;
import aea.job_paid_mcp : nameSelector;
import aea.job_state : JobStatus;
import aea.job_wire : JobOffer;
import host.elf : little, readLE, writeLE;
import host.job_fixtures : jobInput, jobRecord, bindJobTerms;
import std.digest.sha : SHA256;
import std.stdio : writeln;

private enum ubyte[32] upgradeable = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43,
    0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0
];
private enum ubyte[32] nativeLoader = [
    5, 135, 132, 191, 20, 139, 164, 40, 47, 176, 18, 87, 72, 136, 169, 241,
    83, 160, 125, 173, 247, 101, 192, 69, 92, 154, 151, 3, 128, 0, 0, 0
];

private enum Fault
{
    none,
    clock,
    rent,
    threshold,
    find,
    derive,
    hash,
    invoke,
    credit,
    payer,
    owner,
    data,
    customer,
    program,
    authority,
    instruction,
    system,
}

private struct Fixture
{
    ubyte[] bytes;
    size_t[6] offsets;
    size_t instruction;
    JobOffer offer;
    bool sharedPayer;
    /// Accounts as Slonana presents them: ProgramData flagged executable, System absent from the store.
    bool slonana;
    ulong opening;
}

private __gshared Fixture active;
private __gshared Fault fault;
private __gshared size_t calls, hashes, failAt;

private ubyte[] key(ubyte value)
{
    auto result = new ubyte[32];
    result[] = value;
    return result;
}

private void appendAccount(ref Fixture fixture, size_t index, ubyte id,
        const(ubyte)[] owner, ubyte flags, const(ubyte)[] data, ulong balance)
{
    auto record = new ubyte[96 + data.length + 10_240 + (8 - data.length % 8) % 8];
    record[0] = 255;
    record[1] = flags & 1;
    record[2] = (flags >> 1) & 1;
    record[3] = (flags >> 2) & 1;
    record[8 .. 40] = id;
    record[40 .. 72] = owner;
    writeLE(record, 72, balance, 8);
    writeLE(record, 80, data.length, 8);
    record[88 .. 88 + data.length] = data;
    fixture.offsets[index] = fixture.bytes.length + 88;
    fixture.bytes ~= record;
}

private Fixture fixture(bool sharedPayer = false, bool fnv = false, ulong opening = 100,
        bool slonana = false, const(ubyte)[] jobData = null)
{
    Fixture value;
    value.sharedPayer = sharedPayer;
    value.slonana = slonana;
    value.opening = opening;
    value.bytes = little(6);
    appendAccount(value, 0, 1, key(0), 2, jobData, opening);
    appendAccount(value, 1, 2, key(sharedPayer ? 0 : 99), 3, sharedPayer ? null : [cast(ubyte) 71], 50_000);
    if (sharedPayer)
    {
        value.offsets[2] = value.offsets[1];
        value.bytes ~= [cast(ubyte) 1, 0, 0, 0, 0, 0, 0, 0];
    }
    else
        appendAccount(value, 2, 9, key(0), 3, null, 50_000);
    auto program = little(2, 4) ~ key(7);
    appendAccount(value, 3, 6, upgradeable[], 4, program, 1000);
    auto code = new ubyte[109];
    writeLE(code, 0, 3, 4);
    writeLE(code, 4, 90, 8);
    code[45 .. 49] = [127, 'E', 'L', 'F'];
    appendAccount(value, 4, 7, upgradeable[], slonana ? 4 : 0, code, 1000);
    appendAccount(value, 5, 0, slonana ? key(0) : nativeLoader[], slonana ? 0 : 4, null, slonana ? 0 : 1);
    const input = jobInput();
    value.offer = JobOffer(7, 50, 120, 150, 2816, 2866);
    value.offer.worker[] = 3;
    value.offer.beneficiary[] = 4;
    value.offer.refund[] = 5;
    value.offer.input = input;
    ubyte[] instruction = [0, 1];
    instruction ~= little(146 + input.length, 2);
    foreach (v; [7UL, 50UL, 120UL, 150UL, 2816UL, 2866UL])
        instruction ~= little(v);
    instruction ~= key(3) ~ key(4) ~ key(5) ~ little(input.length, 2) ~ input;
    if (fnv)
        instruction = little(nameSelector("job_offer")) ~ instruction[1 .. $];
    value.instruction = value.bytes.length + 8;
    value.bytes ~= little(instruction.length) ~ instruction ~ key(6);
    return value;
}

extern (C) ulong sol_get_clock_sysvar(ubyte* bytes) nothrow @nogc
{
    bytes[0 .. 40] = 0;
    bytes[0] = 100;
    return fault == Fault.clock ? 7 : 0;
}

extern (C) ulong sol_get_rent_sysvar(ubyte* bytes) nothrow @nogc
{
    bytes[0 .. 24] = 0;
    bytes[0] = 1;
    bytes[15] = fault == Fault.threshold ? 0 : 64;
    return fault == Fault.rent ? 7 : 0;
}

extern (C) ulong sol_sha256(const(HashSlice)* parts, ulong count, ubyte* output) nothrow @nogc
{
    assert(count == 3);
    ++hashes;
    if (fault == Fault.hash && hashes == failAt)
        return 7;
    SHA256 hash;
    hash.start();
    foreach (i; 0 .. count)
    {
        assertActualRegion(parts[i]);
        hash.put(parts[i].data[0 .. parts[i].length]);
    }
    output[0 .. 32] = hash.finish()[];
    return 0;
}

private void checkSeeds(const(SolSeed)* seeds, ulong count, bool bump) nothrow @nogc
{
    assert(count == (bump ? 4 : 3));
    assert(seeds[0].length == 16 && seeds[1].length == 32 && seeds[2].length == 8);
    assert(seeds[0].data[0 .. 10] == cast(const(ubyte)[]) "aea-k1-job");
    foreach (b; seeds[0].data[10 .. 16])
        assert(b == 0);
    foreach (b; seeds[1].data[0 .. 32])
        assert(b == 2);
    foreach (i; 0 .. 8)
        assert(seeds[2].data[i] == (i == 0 ? 7 : 0));
    if (bump)
        assert(seeds[3].length == 1 && seeds[3].data[0] == 253);
}

extern (C) ulong sol_try_find_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address, ubyte* bump) nothrow @nogc
{
    checkSeeds(seeds, count, false);
    foreach (b; program[0 .. 32])
        assert(b == 6);
    address[0 .. 32] = 1;
    *bump = 253;
    return fault == Fault.find ? 7 : 0;
}

extern (C) ulong sol_create_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address) nothrow @nogc
{
    checkSeeds(seeds, count, true);
    foreach (b; program[0 .. 32])
        assert(b == 6);
    address[0 .. 32] = 1;
    return fault == Fault.derive ? 7 : 0;
}

private ulong raw64(const(ubyte)* bytes) nothrow @nogc
{
    ulong value;
    foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[i] << (8 * i);
    return value;
}

private void put64(ubyte* bytes, ulong value) nothrow @nogc
{
    foreach (i; 0 .. 8)
        bytes[i] = cast(ubyte)(value >> (8 * i));
}

/// Model the direct-mapped syscall restriction independently of the production
/// hash walker: one VM slice must stay in one real account-data or instruction
/// region. Header metadata must be materialized before hashing.
private void assertActualRegion(ref const HashSlice part) nothrow @nogc
{
    const base = cast(size_t) active.bytes.ptr;
    const pointer = cast(size_t) part.data;
    if (part.length == 0 || pointer < base || pointer - base >= active.bytes.length)
        return;
    const offset = pointer - base;
    bool valid = offset >= active.instruction
        && offset + part.length + 32 <= active.bytes.length;
    foreach (at; active.offsets)
    {
        const length = raw64(active.bytes.ptr + at - 8);
        valid = valid || (offset >= at && offset + part.length <= at + length);
    }
    assert(valid, "SHA slice crosses direct-mapped regions or reads reallocation reserve");
}

private void corrupt() nothrow @nogc
{
    if (calls != failAt)
        return;
    switch (fault)
    {
    case Fault.credit:
        active.bytes[active.offsets[0] - 16] ^= 1;
        break;
    case Fault.payer:
        active.bytes[active.offsets[2] - 16] ^= 1;
        break;
    case Fault.owner:
        active.bytes[active.offsets[0] - 48] ^= 1;
        break;
    case Fault.data:
        active.bytes[active.offsets[0]] ^= 1;
        break;
    case Fault.customer:
        active.bytes[active.offsets[1]] ^= 1;
        break;
    case Fault.program:
        active.bytes[active.offsets[3]] ^= 1;
        break;
    case Fault.authority:
        active.bytes[active.offsets[4] + 12] ^= 1;
        break;
    case Fault.instruction:
        active.bytes[active.instruction + 1] ^= 1;
        break;
    case Fault.system:
        active.bytes[active.offsets[5] - 48] ^= 1;
        break;
    default:
        break;
    }
}

extern (C) ulong sol_invoke_signed_c(const(SolInstruction)* instruction,
        const(SolAccountInfo)* infos, ulong count, const(SolSigner)* signers, ulong signerCount)
nothrow @nogc
{
    ++calls;
    foreach (b; instruction.program[0 .. 32])
        assert(b == 0);
    const opcode = instruction.data[0];
    assert(count == (opcode == 2 ? 3 : 2));
    assert(instruction.count + 1 == count);
    assert(infos[count - 1].executable == (active.slonana ? 0 : 1) && infos[count - 1].writable == 0);
    foreach (b; infos[count - 1].key[0 .. 32])
        assert(b == 0);
    const jobIndex = opcode == 2 ? 1 : 0;
    assert(infos[jobIndex].key[0] == 1);
    assert(instruction.accounts[jobIndex].writable == 1);
    assert(signerCount == (opcode == 2 ? 0 : 1));
    if (signerCount)
        checkSeeds(signers[0].seeds, signers[0].count, true);
    if (fault == Fault.invoke && calls == failAt)
        return 7;
    switch (opcode)
    {
    case 2:
        assert(infos[0].key[0] == (active.sharedPayer ? 2 : 9));
        assert(instruction.accounts[0].signer == 1 && instruction.accounts[1].signer == 0);
        assert(instruction.length == 12);
        const amount = raw64(instruction.data + 4);
        assert(amount == (active.opening < 2866 ? 2866 - active.opening : 0));
        put64(cast(ubyte*) infos[0].lamports, raw64(infos[0].lamports) - amount);
        put64(cast(ubyte*) infos[1].lamports, raw64(infos[1].lamports) + amount);
        break;
    case 8:
        assert(instruction.length == 12 && raw64(instruction.data + 4) == 1280);
        put64(cast(ubyte*) infos[0].data - 8, 1280);
        (cast(ubyte*) infos[0].data)[0 .. 1280] = 0;
        break;
    case 1:
        assert(instruction.length == 36);
        (cast(ubyte*) infos[0].owner)[0 .. 32] = instruction.data[4 .. 36];
        break;
    default:
        assert(false);
    }
    corrupt();
    return 0;
}

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "offer produces no return data");
}

private void reset(Fixture value, Fault selected = Fault.none, size_t at = 1)
{
    active = value;
    fault = selected;
    failAt = at;
    calls = hashes = 0;
}

private void successfulOffers()
{
    foreach (slonana; [false, true])
        foreach (sharedPayer; [false, true])
            foreach (fnv; [false, true])
                foreach (opening; [0UL, 100UL, 2866UL, 5000UL])
                {
                    reset(fixture(sharedPayer, fnv, opening, slonana));
                    auto expected = active.bytes.dup;
                    auto record = jobRecord(1);
                    record[320 .. 352] = sharedPayer ? 2 : 9;
                    writeLE(record, 416, 2816, 8);
                    writeLE(record, 424, opening, 8);
                    const debit = opening < 2866 ? 2866 - opening : 0;
                    writeLE(record, 432, debit, 8);
                    bindJobTerms(record);
                    const job = active.offsets[0], payer = active.offsets[2];
                    expected[job - 48 .. job - 16] = 6;
                    writeLE(expected, job - 16, opening + debit, 8);
                    writeLE(expected, job - 8, 1280, 8);
                    expected[job .. job + 1280] = record;
                    writeLE(expected, payer - 16, 50_000 - debit, 8);
                    assert(offerJob(active.bytes, active.offer) == 0);
                    assert(calls == (debit == 0 ? 2 : 3));
                    assert(active.bytes == expected, "entire serialized account/instruction postimage");
                }
}

private void deniedOffers()
{
    foreach (selected; [Fault.clock, Fault.rent, Fault.threshold, Fault.find, Fault.derive])
    {
        reset(fixture(), selected);
        assert(offerJob(active.bytes, active.offer) != 0);
        assert(calls == (selected == Fault.derive ? 1 : 0));
        assert(active.bytes[active.offsets[0]] == 0);
    }
    foreach (selected; [
        Fault.invoke, Fault.credit, Fault.payer, Fault.owner, Fault.customer,
        Fault.program, Fault.authority, Fault.instruction, Fault.system
    ])
        foreach (at; 1 .. 4)
        {
            reset(fixture(), selected, at);
            assert(offerJob(active.bytes, active.offer) != 0);
            assert(calls == at);
            assert(active.bytes[active.offsets[0] + 1] == 0, "no record publication after failed CPI");
        }
    foreach (at; 2 .. 4)
    {
        reset(fixture(), Fault.data, at);
        assert(offerJob(active.bytes, active.offer) != 0 && calls == at);
        assert(active.bytes[active.offsets[0] + 1] == 0);
    }
    foreach (at; 1 .. 31)
    {
        reset(fixture(), Fault.hash, at);
        assert(offerJob(active.bytes, active.offer) != 0);
        assert(hashes == at);
        assert(active.bytes[active.offsets[0]] == 0);
    }
    static foreach (field; [
        "price", "nonce", "maximumRent", "maximumDebit", "acceptBy", "deliverBy"
    ])
    {
        reset(fixture());
        __traits(getMember, active.offer, field) = 0;
        assert(offerJob(active.bytes, active.offer) == JobStatus.terms);
        assert(calls == 0);
    }
    foreach (offset; [0UL, 12UL])
    {
        reset(fixture());
        active.bytes[active.offsets[4] + offset] ^= 1;
        assert(offerJob(active.bytes, active.offer) == JobStatus.authority && calls == 0);
    }
    reset(fixture());
    writeLE(active.bytes, active.offsets[4] + 4, 100, 8);
    assert(offerJob(active.bytes, active.offer) == JobStatus.deadline && calls == 0);
    reset(fixture());
    active.bytes[active.offsets[5] - 80] = 1;
    assert(offerJob(active.bytes, active.offer) == JobStatus.authority && calls == 0);
}

private void refusedRoles()
{
    // Customer unsigned, with a separate payer that does sign.
    reset(fixture());
    active.bytes[active.offsets[1] - 87] = 0;
    assert(offerJob(active.bytes, active.offer) == JobStatus.authority && calls == 0);
    // The job account already holds data.
    reset(fixture(false, false, 100, false, [cast(ubyte) 1]));
    assert(offerJob(active.bytes, active.offer) == JobStatus.authority && calls == 0);
    // Zero, the job, the kernel or its ProgramData as any named identity.
    static foreach (field; ["worker", "beneficiary", "refund"])
        foreach (unsafe; [0, 1, 6, 7])
            {
            reset(fixture());
            __traits(getMember, active.offer, field)[] = cast(ubyte) unsafe;
            assert(offerJob(active.bytes, active.offer) == JobStatus.authority && calls == 0);
        }
}

private void unallocatedSlack()
{
    reset(fixture());
    const at = active.offsets[0];
    active.bytes[at .. at + 10_240] = 165;
    assert(offerJob(active.bytes, active.offer) == 0);
    assert(active.bytes[at .. at + 8] == cast(const(ubyte)[]) "AEAOBL01");
    foreach (b; active.bytes[at + 1280 .. at + 10_240])
        assert(b == 165, "unused reallocation reserve is not account data");
}

int main()
{
    successfulOffers();
    deniedOffers();
    refusedRoles();
    unallocatedSlack();
    writeln("PASS funded offers, wallet/FNV binding, shared payer, System CPI ABI and protected postimages");
    return 0;
}
