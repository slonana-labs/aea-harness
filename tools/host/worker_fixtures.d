/// Independent worker-adapter account oracle. No production module is imported.
module host.worker_fixtures;

import host.elf : little, readLE, writeLE;
import host.job_fixtures : bindJobTerms, jobContentDigest, jobOutput, jobRecord;
import host.snapshot_fixtures : snapshotCore, snapshotRecord;
import std.digest.sha : sha256Of;

enum ubyte harnessKey = 42, agentKey = 1, adminKey = 2, treasuryKey = 3, journalKey = 4,
    receiptsKey = 5, kernelKey = 10, codeKey = 11, jobKey = 12, workerKey = 13,
    customerKey = 14, strangerKey = 77;
enum ulong preparedSlot = 110, deadlineSlot = 119, jobPrice = 50, deploySlot = 7;
/// Rent rate 1: (1280 + 128) * 2 for the job and 128 * 2 for an empty wallet.
enum ulong jobFloor = 2816, walletFloor = 256;
enum ubyte vaultBump = 255, workerBump = 254, jobBump = 253;

immutable ubyte[32] upgradeableLoader = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43,
    0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0
];

enum WorkerFault
{
    none,
    clock,
    rent,
    threshold,
    find,
    vaultAddress,
    workerAddress,
    jobAddress,
    signerAddress,
    calleeFails,
    creditsWorker,
    editsDeployment,
    editsCore,
    paysEarly,
    underpays,
    rewritesResult,
    backdates,
    growsJob,
}

ubyte[] filled(ubyte value)
{
    auto bytes = new ubyte[32];
    bytes[] = value;
    return bytes;
}

struct WorkerFixture
{
    ubyte[] bytes;
    size_t[9] offsets;
    size_t count, instruction;
    bool preparing;

    size_t treasury() const
    {
        return preparing ? 5 : 2;
    }

    size_t job() const
    {
        return preparing ? 6 : 5;
    }

    size_t worker() const
    {
        return preparing ? 7 : 6;
    }

    ubyte[] data(size_t role)
    {
        const at = offsets[role];
        return bytes[at .. at + cast(size_t) readLE(bytes, at - 8, 8)];
    }

    ubyte[] owner(size_t role)
    {
        return bytes[offsets[role] - 48 .. offsets[role] - 16];
    }

    ulong balance(size_t role) const
    {
        return readLE(bytes, offsets[role] - 16, 8);
    }

    void balance(size_t role, ulong value)
    {
        writeLE(bytes, offsets[role] - 16, value, 8);
    }

    /// signer 1, writable 2, executable 4.
    void flags(size_t role, ubyte value)
    {
        foreach (bit; 0 .. 3)
            bytes[offsets[role] - 87 + bit] = (value >> bit) & 1;
    }

    ubyte[] wire()
    {
        return bytes[instruction .. $ - 32];
    }
}

struct WorkerCase
{
    string name;
    WorkerFixture input;
    /// Null when a kernel call already ran: only the bank rolls that back.
    ubyte[] expected;
    ulong status;
    ulong slot = preparedSlot;
    WorkerFault fault;
    size_t faultAt;
    size_t kernelCalls;
}

/// Everything the two instructions read, before it is laid out as accounts.
struct WorkerWorld
{
    ubyte[] core, action, page, program, code, job;
    ulong cash = walletFloor - jobPrice, jobBalance = jobFloor + jobPrice;
    ubyte codeFlags;
    bool duplicateWorker;
}

private ubyte[] header(size_t length, ubyte kind)
{
    auto bytes = new ubyte[length];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEAHARN2";
    bytes[8] = 1;
    bytes[10] = kind;
    bytes[12] = 64;
    writeLE(bytes, 16, length - 64, 4);
    writeLE(bytes, 20, 1, 8);
    bytes[28 .. 60] = agentKey;
    return bytes;
}

private void rekey(ubyte[] record)
{
    record[28 .. 60] = jobKey;
    record[64 .. 96] = customerKey;
    record[96 .. 128] = workerKey;
    record[128 .. 160] = treasuryKey;
    record[160 .. 192] = 15;
    record[192 .. 224] = kernelKey;
    record[320 .. 352] = 16;
    bindJobTerms(record);
}

/// The receipt page holds six records; a prepared action reserves one slot.
ubyte[] agentCore(bool prepared)
{
    auto core = snapshotCore(prepared, false);
    core[211] = prepared ? 5 : 6;
    return core;
}

ubyte[] offeredJob()
{
    auto record = jobRecord(1);
    rekey(record);
    return record;
}

/// The record after accept, submit and pay all ran in one slot.
ubyte[] paidJob(ulong slot)
{
    auto record = jobRecord(4);
    rekey(record);
    foreach (at; [392, 400, 408])
        writeLE(record, at, slot, 8);
    return record;
}

ubyte[] resultHash()
{
    return jobContentDigest("AEA-K1-OUTPUT1", jobOutput());
}

WorkerWorld offeredWorld(const(ubyte)[] elf)
{
    WorkerWorld world;
    world.core = agentCore(false);
    world.action = header(1440, 4);
    world.action[64 .. 352] = header(288, 2);
    world.page = header(9136, 5);
    world.program = little(2, 4) ~ filled(codeKey);
    world.code = little(3, 4) ~ little(deploySlot) ~ new ubyte[33] ~ elf;
    world.job = offeredJob();
    return world;
}

ubyte[] prepareWire(const(ubyte)[] job)
{
    auto wire = new ubyte[96];
    wire[0] = 0x10;
    wire[1] = 1;
    writeLE(wire, 2, 92, 2);
    foreach (pair; [
            [4UL, 1UL], [12UL, 1UL], [20UL, 1UL], [28UL, deadlineSlot], [36UL, 10UL],
            [44UL, 30UL], [52UL, 1UL]
        ])
        writeLE(wire, cast(size_t) pair[0], pair[1], 8);
    writeLE(wire, 60, 1000, 2);
    wire[64 .. 96] = job[224 .. 256];
    return wire;
}

ubyte[] executeWire()
{
    const ubyte[] head = [0x11, 1, 16, 0];
    return head ~ little(2) ~ little(2);
}

private ubyte[] deployment(const(ubyte)[] code)
{
    auto prefix = new ubyte[112];
    prefix[0 .. 14] = cast(const(ubyte)[]) "AEA-H2-DEPLOY1";
    prefix[16 .. 48] = kernelKey;
    prefix[48 .. 80] = codeKey;
    prefix[80 .. 112] = sha256Of(code[45 .. $])[];
    return sha256Of(prefix ~ code[0 .. 45])[].dup;
}

/// The intent the adapter must compile from the offer and the signed economics.
ubyte[] workerSnapshot(ref const WorkerWorld world, const(ubyte)[] wire)
{
    auto bytes = new ubyte[1088];
    bytes[0 .. 8] = cast(const(ubyte)[]) "AEASNAP1";
    bytes[8] = 1;
    bytes[10] = 3;
    bytes[11] = 3;
    writeLE(bytes, 12, 28, 2);
    bytes[16 .. 48] = harnessKey;
    bytes[48 .. 80] = agentKey;
    bytes[80 .. 112] = journalKey;
    bytes[144 .. 176] = kernelKey;
    bytes[176 .. 208] = upgradeableLoader[];
    bytes[208 .. 240] = sha256Of(world.code[45 .. $])[];
    bytes[240 .. 272] = deployment(world.code);
    bytes[272 .. 304] = world.core[304 .. 336];
    bytes[304 .. 336] = jobKey;
    bytes[336 .. 368] = world.job[224 .. 256];
    bytes[368 .. 382] = cast(const(ubyte)[]) "AEA-H2-WORKER1";
    bytes[400 .. 432] = resultHash();
    bytes[432 .. 464] = world.job[256 .. 288];
    const deadline = readLE(wire, 28, 8);
    foreach (pair; [
            [464UL, 1UL], [472UL, 1UL], [480UL, preparedSlot], [488UL, preparedSlot + 1],
            [496UL, deadline], [520UL, jobPrice], [528UL, deadline]
        ])
        writeLE(bytes, cast(size_t) pair[0], pair[1], 8);
    bytes[536 .. 568] = jobKey;
    bytes[568 .. 600] = kernelKey;
    bytes[600] = 1;
    bytes[608 .. 640] = workerKey;
    bytes[672] = 2;
    bytes[680 .. 712] = treasuryKey;
    bytes[744] = 1;
    bytes[824] = 1;
    bytes[826 .. 828] = wire[60 .. 62];
    bytes[828 .. 836] = wire[36 .. 44];
    bytes[836 .. 844] = wire[44 .. 52];
    bytes[844 .. 852] = wire[52 .. 60];
    return bytes;
}

private struct Account
{
    const(ubyte)[] key, owner, data;
    ubyte flags;
    ulong lamports;
}

private void append(ref WorkerFixture fixture, Account account)
{
    const length = account.data.length;
    auto record = new ubyte[96 + length + 10_240 + (8 - length % 8) % 8];
    record[0] = 255;
    foreach (bit; 0 .. 3)
        record[1 + bit] = (account.flags >> bit) & 1;
    record[8 .. 40] = account.key;
    record[40 .. 72] = account.owner;
    writeLE(record, 72, account.lamports, 8);
    writeLE(record, 80, length, 8);
    record[88 .. 88 + length] = account.data;
    fixture.offsets[fixture.count++] = fixture.bytes.length + 88;
    fixture.bytes ~= record;
}

private void appendDuplicate(ref WorkerFixture fixture, size_t original)
{
    fixture.offsets[fixture.count++] = fixture.offsets[original];
    fixture.bytes ~= [cast(ubyte) original, 0, 0, 0, 0, 0, 0, 0];
}

private WorkerFixture layout(ref const WorkerWorld world, const(ubyte)[] wire, bool preparing)
{
    const harness = filled(harnessKey), system = new ubyte[32];
    const loader = upgradeableLoader[];
    const core = Account(filled(agentKey), harness, world.core, 2, 200);
    const action = Account(filled(journalKey), harness, world.action, 2, 200);
    const page = Account(filled(receiptsKey), harness, world.page, 0, 200);
    const program = Account(filled(kernelKey), loader, world.program, 4, 1);
    const code = Account(filled(codeKey), loader, world.code, world.codeFlags, 1);
    const ubyte paid = preparing ? 0 : 2;
    const treasury = Account(filled(treasuryKey), system, null, paid, world.cash);
    const job = Account(filled(jobKey), filled(kernelKey), world.job, paid, world.jobBalance);
    const worker = Account(filled(workerKey), system, null, 0, 0);
    const admin = Account(filled(adminKey), system, null, 1, 1000);
    WorkerFixture fixture;
    fixture.preparing = preparing;
    fixture.bytes = little(0);
    auto roles = preparing ? [core, action, page, program, code, treasury, job, worker, admin]
        : [
            core, action, treasury, program, code, job, worker
    ];
    foreach (index, account; roles)
        world.duplicateWorker && index == fixture.worker ? appendDuplicate(fixture,
                fixture.treasury) : append(fixture, account);
    writeLE(fixture.bytes, 0, fixture.count, 8);
    fixture.instruction = fixture.bytes.length + 8;
    fixture.bytes ~= little(wire.length) ~ wire ~ filled(harnessKey);
    return fixture;
}

WorkerFixture prepareFixture(ref const WorkerWorld world, const(ubyte)[] wire)
{
    return layout(world, wire, true);
}

WorkerFixture executeFixture(ref const WorkerWorld world, const(ubyte)[] wire)
{
    return layout(world, wire, false);
}

/// The world a successful preparation leaves behind.
WorkerWorld preparedWorld(const(ubyte)[] elf)
{
    auto world = offeredWorld(elf);
    const snapshot = workerSnapshot(world, prepareWire(world.job));
    world.core = agentCore(true);
    world.action = snapshotRecord(snapshot);
    return world;
}

private ubyte[] completion(const(ubyte)[] action, const(ubyte)[] job, ulong slot, ulong cash)
{
    auto prefix = new ubyte[152];
    prefix[0 .. 16] = cast(const(ubyte)[]) "AEA-H2-WORKDONE1";
    prefix[16 .. 48] = action[208 .. 240];
    prefix[48 .. 80] = job[224 .. 256];
    prefix[80 .. 112] = resultHash();
    foreach (index, value; [
        slot, jobFloor + jobPrice, jobFloor, cash, cash + jobPrice
    ])
        writeLE(prefix, 112 + index * 8, value, 8);
    return sha256Of(prefix ~ job)[].dup;
}

/// Paid job, credited treasury and a terminal action that records the revenue.
ubyte[] executedPostimage(WorkerFixture fixture, ulong slot)
{
    const cash = fixture.balance(fixture.treasury);
    auto paid = paidJob(slot);
    fixture.data(fixture.job)[] = paid;
    fixture.balance(fixture.job, jobFloor);
    fixture.balance(fixture.treasury, cash + jobPrice);
    auto core = fixture.data(0), action = fixture.data(1);
    writeLE(core, 20, 3, 8);
    core[210] = 2;
    writeLE(core, 344, jobPrice, 8);
    writeLE(action, 20, 3, 8);
    writeLE(action, 84, 3, 8);
    action[128] = 2;
    writeLE(action, 200, jobPrice, 8);
    action[304 .. 336] = completion(action, paid, slot, cash);
    action[336] = 1;
    writeLE(action, 344, slot, 8);
    return fixture.bytes;
}

private alias Edit = void delegate(ref WorkerWorld world, ref ubyte[] wire);
private alias Late = void delegate(ref WorkerFixture fixture);

private struct Builder
{
    const(ubyte)[] elf;
    WorkerCase[] cases;

    void prepare(string name, ulong status, Edit edit = null, Late late = null,
            WorkerFault fault = WorkerFault.none)
    {
        auto world = offeredWorld(elf);
        auto wire = prepareWire(world.job);
        if (edit)
            edit(world, wire);
        auto fixture = prepareFixture(world, wire);
        if (late)
            late(fixture);
        auto expected = fixture.bytes.dup;
        if (status == 0)
        {
            auto after = WorkerFixture(expected, fixture.offsets, fixture.count,
                    fixture.instruction, true);
            after.data(0)[] = agentCore(true);
            after.data(1)[] = snapshotRecord(workerSnapshot(world, wire));
        }
        cases ~= WorkerCase("prepare: " ~ name, fixture, expected, status, preparedSlot, fault);
    }

    void execute(string name, ulong status, ulong slot = preparedSlot + 1, Edit edit = null,
            Late late = null, WorkerFault fault = WorkerFault.none, size_t faultAt = 0)
    {
        auto world = preparedWorld(elf);
        auto wire = executeWire();
        if (edit)
            edit(world, wire);
        auto fixture = executeFixture(world, wire);
        if (late)
            late(fixture);
        const kernelCalls = status == 0 ? 3 : faultAt;
        ubyte[] expected = fixture.bytes.dup;
        if (status == 0)
            expected = executedPostimage(WorkerFixture(expected, fixture.offsets, fixture.count,
                    fixture.instruction, false), slot);
        else if (faultAt != 0 && fault != WorkerFault.signerAddress)
            expected = null;
        cases ~= WorkerCase("execute: " ~ name, fixture, expected, status, slot, fault,
                faultAt, fault == WorkerFault.signerAddress ? 0 : kernelCalls);
    }
}

private void rebound(ref WorkerWorld world, size_t from, size_t to, ubyte value)
{
    world.job[from .. to] = value;
    bindJobTerms(world.job);
}

private enum state = 1200UL, policy = 1201UL, identity = 1202UL, phase = 1203UL,
    deadline = 1204UL, margin = 1205UL, funding = 1206UL, settlement = 1208UL;

private void accountCases(ref Builder b)
{
    b.prepare("offered job at the exact treasury and job floors", 0);
    b.prepare("ProgramData flagged executable, as Slonana presents it", 0,
            (ref world, ref wire) { world.codeFlags = 4; });

    b.prepare("unknown wire version", policy, (ref world, ref wire) { wire[1] = 2; });
    b.prepare("trailing wire byte", policy, (ref world, ref wire) {
        wire ~= 0;
        writeLE(wire, 2, 93, 2);
    });
    b.prepare("execution account list", identity, null, (ref fixture) {
        auto world = offeredWorld(b.elf);
        fixture = executeFixture(world, prepareWire(world.job));
    });
    b.prepare("administrator did not sign", identity, null, (ref f) { f.flags(8, 0); });
    b.prepare("readonly core", identity, null, (ref f) { f.flags(0, 0); });
    b.prepare("readonly action", identity, null, (ref f) { f.flags(1, 0); });
    b.prepare("writable receipt page", identity, null, (ref f) { f.flags(2, 2); });
    b.prepare("writable treasury", identity, null, (ref f) { f.flags(5, 2); });
    b.prepare("writable job", identity, null, (ref f) { f.flags(6, 2); });
    b.prepare("signing worker address", identity, null, (ref f) { f.flags(7, 1); });
    b.prepare("kernel not executable", identity, null, (ref f) { f.flags(3, 0); });
    b.prepare("executable receipt page", identity, null, (ref f) { f.flags(2, 4); });
    b.prepare("worker passed as a duplicate of the treasury", identity, (ref world, ref wire) {
        world.duplicateWorker = true;
    });
    b.prepare("core owned by another program", identity, null,
            (ref f) { f.owner(0)[] = strangerKey; });
    b.prepare("action owned by another program", identity, null,
            (ref f) { f.owner(1)[] = strangerKey; });
    b.prepare("job not owned by the kernel", identity, null,
            (ref f) { f.owner(6)[] = strangerKey; });
    b.prepare("treasury owned by a program", identity, null,
            (ref f) { f.owner(5)[] = strangerKey; });
    b.prepare("worker address owned by a program", identity, null,
            (ref f) { f.owner(7)[] = strangerKey; });
}

private void recordCases(ref Builder b)
{
    b.prepare("core with a foreign magic", state, (ref world, ref wire) { world.core[0] ^= 1; });
    b.prepare("core naming another action", identity, (ref world, ref wire) {
        world.core[128 .. 160] = strangerKey;
    });
    b.prepare("core naming another treasury", identity, (ref world, ref wire) {
        world.core[96 .. 128] = strangerKey;
    });
    b.prepare("action with a foreign magic", 660, (ref world, ref wire) { world.action[0] ^= 1; });
    b.prepare("action of another agent", state, (ref world, ref wire) {
        world.action[28 .. 60] = strangerKey;
        world.action[92 .. 124] = strangerKey;
    });
    b.prepare("job with a foreign magic", 1100, (ref world, ref wire) { world.job[0] ^= 1; });
    b.prepare("job input differs from its recorded hash", identity, (ref world, ref wire) {
        world.job[256] ^= 1;
    });

    b.prepare("stale core revision", state, (ref world, ref wire) { wire[4] = 2; });
    b.prepare("stale action revision", state, (ref world, ref wire) { wire[12] = 2; });
    b.prepare("another job revision", policy, (ref world, ref wire) { wire[20] = 2; });
    b.prepare("nonzero reserved wire bytes", policy, (ref world, ref wire) { wire[62] = 1; });
    b.prepare("terms the offer does not carry", policy, (ref world, ref wire) { wire[64] ^= 1; });

    b.prepare("clock unavailable", state, null, null, WorkerFault.clock);
    b.prepare("rent unavailable", state, null, null, WorkerFault.rent);
    b.prepare("unsupported rent exemption threshold", funding, null, null, WorkerFault.threshold);
}

private void kernelCases(ref Builder b)
{
    b.prepare("ProgramData one byte longer than the pin", identity, (ref world, ref wire) {
        world.code ~= 0;
    });
    b.prepare("kernel with an upgrade authority", identity, (ref world, ref wire) {
        world.code[12] = 1;
    });
    b.prepare("kernel deployed in this slot", identity, (ref world, ref wire) {
        writeLE(world.code, 4, preparedSlot, 8);
    });
    b.prepare("one kernel byte differs from the pin", identity, (ref world, ref wire) {
        world.code[45 + 4096] ^= 1;
    });
    b.prepare("last kernel byte differs from the pin", identity, (ref world, ref wire) {
        world.code[$ - 1] ^= 1;
    });
    b.prepare("program pointing at other ProgramData", identity, (ref world, ref wire) {
        world.program[4] ^= 1;
    });
    b.prepare("program with a foreign tag", identity, (ref world, ref wire) { world.program[0] = 3; });
    b.prepare("ProgramData with a foreign tag", identity, (ref world, ref wire) { world.code[0] = 2; });
    b.prepare("kernel owned by another loader", identity, null,
            (ref f) { f.owner(3)[] = strangerKey; });
    b.prepare("ProgramData owned by another loader", identity, null,
            (ref f) { f.owner(4)[] = strangerKey; });

    b.prepare("job made for another kernel", identity, (ref world, ref wire) {
        rebound(world, 192, 224, strangerKey);
        wire[64 .. 96] = world.job[224 .. 256];
    });
    b.prepare("job record stored under another address", identity, (ref world, ref wire) {
        rebound(world, 28, 60, strangerKey);
        wire[64 .. 96] = world.job[224 .. 256];
    });
    b.prepare("job refund address replaced without rebinding its terms", identity, (ref world, ref wire) {
        world.job[160 .. 192] = strangerKey;
    });
    b.prepare("job address not derived from customer and nonce", identity, null, null,
            WorkerFault.jobAddress);
    b.prepare("treasury not the agent's vault address", identity, null, null,
            WorkerFault.vaultAddress);
    b.prepare("worker not the agent's worker address", identity, null, null,
            WorkerFault.workerAddress);
    b.prepare("address derivation unavailable", identity, null, null, WorkerFault.find);
}

private void admissionCases(ref Builder b)
{
    b.prepare("treasury one lamport under the floor after payment", funding, (ref world, ref wire) {
        world.cash -= 1;
    });
    b.prepare("core naming another administrator", identity, (ref world, ref wire) {
        world.core[64 .. 96] = strangerKey;
    });
    b.prepare("core naming another receipt page", identity, (ref world, ref wire) {
        world.core[160 .. 192] = strangerKey;
    });
    b.prepare("receipt page owned by another program", identity, null,
            (ref f) { f.owner(2)[] = strangerKey; });
    b.prepare("receipt page with a foreign magic", 620, (ref world, ref wire) { world.page[0] ^= 1; });

    b.prepare("zero minimum profit", policy, (ref world, ref wire) { wire[36] = 0; });
    b.prepare("zero minimum slack", policy, (ref world, ref wire) { wire[52] = 0; });
    b.prepare("margin above one hundred percent", policy, (ref world, ref wire) {
        writeLE(wire, 60, 10_001, 2);
    });
    b.prepare("job naming another worker", identity, (ref world, ref wire) {
        rebound(world, 96, 128, strangerKey);
        wire[64 .. 96] = world.job[224 .. 256];
    });
    b.prepare("job paying another beneficiary", identity, (ref world, ref wire) {
        rebound(world, 128, 160, strangerKey);
        wire[64 .. 96] = world.job[224 .. 256];
    });
    b.prepare("job already accepted", phase, (ref world, ref wire) {
        world.job = jobRecord(2);
        rekey(world.job);
        wire[20] = 2;
    });
    b.prepare("deadline already reached", deadline, (ref world, ref wire) {
        writeLE(wire, 28, preparedSlot, 8);
    });
    b.prepare("less slack than required", deadline, (ref world, ref wire) {
        writeLE(wire, 52, deadlineSlot - preparedSlot + 1, 8);
    });
    b.prepare("deadline at the kernel's acceptance limit", deadline, (ref world, ref wire) {
        writeLE(wire, 28, 120, 8);
    });
    b.prepare("cost above the price", margin, (ref world, ref wire) {
        writeLE(wire, 44, jobPrice + 1, 8);
    });
    b.prepare("profit one lamport under the minimum", margin, (ref world, ref wire) {
        writeLE(wire, 36, 21, 8);
    });
    b.prepare("margin rate not covered", margin, (ref world, ref wire) {
        writeLE(wire, 60, 10_000, 2);
    });
    b.prepare("job one lamport short of rent plus price", funding, (ref world, ref wire) {
        world.jobBalance -= 1;
    });
    b.prepare("job below its rent floor", funding, (ref world, ref wire) {
        world.jobBalance = jobFloor - 1;
    });
    b.prepare("paused agent", 666, (ref world, ref wire) { world.core[208] = 0; });
}

private void executionCases(ref Builder b)
{
    enum calleeFailed = 408UL;
    const first = preparedSlot + 1;
    b.execute("accept, submit and pay at the earliest slot", 0);
    b.execute("accept, submit and pay at the deadline", 0, deadlineSlot);
    b.execute("ProgramData flagged executable, as Slonana presents it", 0, first,
            (ref world, ref wire) { world.codeFlags = 4; });

    b.execute("slot of preparation", 664, preparedSlot);
    b.execute("one slot past the deadline", 664, deadlineSlot + 1);
    b.execute("stale core revision", state, first, (ref world, ref wire) { wire[4] = 1; });
    b.execute("stale action revision", state, first, (ref world, ref wire) { wire[12] = 1; });
    b.execute("readonly treasury", identity, first, null, (ref f) { f.flags(2, 0); });
    b.execute("readonly job", identity, first, null, (ref f) { f.flags(5, 0); });
    b.execute("signing worker address", identity, first, null, (ref f) { f.flags(6, 1); });
    b.execute("job repriced after preparation", policy, first, (ref world, ref wire) {
        writeLE(world.job, 360, jobPrice + 1, 8);
        writeLE(world.job, 432, 951, 8);
        bindJobTerms(world.job);
    });
    b.execute("job input replaced after preparation", policy, first, (ref world, ref wire) {
        world.job[480 + 3] ^= 1;
        bindJobTerms(world.job);
    });
    b.execute("kernel redeployed after preparation", identity, first, (ref world, ref wire) {
        writeLE(world.code, 4, deploySlot + 1, 8);
    });
    b.execute("kernel given an upgrade authority", identity, first, (ref world, ref wire) {
        world.code[12] = 1;
    });
    b.execute("job accepted by someone else", phase, first, (ref world, ref wire) {
        world.job = jobRecord(2);
        rekey(world.job);
    });
    b.execute("treasury drained under its floor", funding, first, (ref world, ref wire) {
        world.cash -= 1;
    });
    b.execute("agent paused after preparation", 666, first, (ref world, ref wire) {
        world.core[208] = 0;
    });
    b.execute("price edited inside the stored intent", 665, first, (ref world, ref wire) {
        world.action[352 + 520] ^= 1;
    });
    b.execute("worker signer seeds do not reproduce its address", 407, first, null, null,
            WorkerFault.signerAddress, 1);

    foreach (call, name; ["accept", "submit", "pay"])
        b.execute("kernel refuses " ~ name, calleeFailed, first, null, null,
                WorkerFault.calleeFails, call + 1);
    foreach (call; 1 .. 4)
    {
        const suffix = " during call " ~ cast(char)('0' + call);
        b.execute("worker address credited" ~ suffix, settlement, first, null, null,
                WorkerFault.creditsWorker, call);
        b.execute("deployment header edited" ~ suffix, settlement, first, null, null,
                WorkerFault.editsDeployment, call);
        b.execute("agent core edited" ~ suffix, settlement, first, null, null,
                WorkerFault.editsCore, call);
        b.execute("job account resized" ~ suffix, settlement, first, null, null,
                WorkerFault.growsJob, call);
    }
    b.execute("payment moved during accept", settlement, first, null, null,
            WorkerFault.paysEarly, 1);
    b.execute("payment moved during submit", settlement, first, null, null,
            WorkerFault.paysEarly, 2);
    // A slot earlier than the step before it is not a valid record at all.
    foreach (call, name; ["acceptance", "completion", "settlement"])
        b.execute(name ~ " backdated", call == 0 ? settlement : 1101, first, null, null,
                WorkerFault.backdates, call + 1);
    b.execute("stored result is not the aggregate of the input", 1107, first, null, null,
            WorkerFault.rewritesResult, 2);
    b.execute("treasury paid one lamport less", settlement, first, null, null,
            WorkerFault.underpays, 3);
}

WorkerCase[] workerCases(const(ubyte)[] elf)
{
    auto builder = Builder(elf);
    accountCases(builder);
    recordCases(builder);
    kernelCases(builder);
    admissionCases(builder);
    executionCases(builder);
    return builder.cases;
}
