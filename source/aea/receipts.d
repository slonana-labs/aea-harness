/// Append-only receipts retaining each complete terminal action and snapshot.
module aea.receipts;

import aea.action_record;
import aea.bytes;
import aea.hashing;
import aea.snapshot;
import aea.state;

public import aea.receipt_layout;

enum ReceiptStatus : ulong
{
    ok,
    shape = 620,
    binding,
    sequence,
    hash,
    capacity,
}

struct ReceiptContext
{
    ubyte[32] program;
    ubyte[32] page;
    ubyte[32] agent;
    ubyte[32] journal;
}

struct ReceiptHead
{
    ulong count;
    ubyte[32] root;
    ulong spent;
    ulong earned;
}

/// Record bytes borrow the authenticated journal prestate until commit. Copy the
/// receipt before overwriting that journal. No CPI may intervene after staging.
struct ReceiptAppend
{
    size_t offset;
    ubyte[receiptHeaderBytes] header;
    const(ubyte)[] record;
    ubyte[32] previous;
    ubyte[32] digest;
}

private struct ReceiptBody
{
    const(ubyte)[] record;
    const(ubyte)[] previous;
}

private ulong read64(const(ubyte)[] bytes, size_t offset) @safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. 8)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t offset, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[offset + i] = cast(ubyte)(value >> (8 * i));
}

void initialReceiptHeader(ref const ubyte[32] agent, ref ubyte[receiptHeaderBytes] output)
@safe pure nothrow @nogc
{
    output[] = 0;
    static foreach (i, ch; "AEAHARN2")
        output[i] = ch;
    output[8] = 1;
    output[10] = 5;
    output[12] = 64;
    enum uint payload = receiptPageBytes - headerBytes;
    static foreach (i; 0 .. 4)
        output[16 + i] = cast(ubyte)(payload >> (8 * i));
    put64(output[], 20, 1);
    copyBytes(agent[], output[28 .. 60]);
}

private ReceiptStatus readHead(const(ubyte)[] page, ref const ReceiptContext context,
        ref ReceiptHead output) @safe pure nothrow @nogc
{
    output = ReceiptHead.init;
    if (page.length != receiptPageBytes)
        return ReceiptStatus.shape;
    if (allZero(context.agent[]) || allZero(context.page[]) || allZero(context.program[]))
        return ReceiptStatus.binding;
    if (allZero(context.journal[]))
        return ReceiptStatus.binding;
    const count = read64(page, 64);
    if (count > receiptCapacity)
        return ReceiptStatus.capacity;
    ubyte[receiptHeaderBytes] expected;
    initialReceiptHeader(context.agent, expected);
    put64(expected[], 20, count + 1);
    put64(expected[], 64, count);
    put64(expected[], 72, count);
    copyBytes(page[80 .. 112], expected[80 .. 112]);
    if (!equalBytes(page[0 .. receiptHeaderBytes], expected[]))
        return ReceiptStatus.shape;
    const size_t used = receiptHeaderBytes + cast(size_t) count * receiptBytes;
    if (!allZero(page[used .. $]))
        return ReceiptStatus.shape;
    output.count = count;
    copyBytes(page[80 .. 112], output.root[]);
    return ReceiptStatus.ok;
}

private bool receiptHash(ref const ReceiptContext context, ulong index,
        ref const ReceiptBody body, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[88] prefix;
    static foreach (i, ch; "AEA-H2-RECEIPT2")
        prefix[i] = ch;
    copyBytes(context.program[], prefix[16 .. 48]);
    copyBytes(context.page[], prefix[48 .. 80]);
    put64(prefix[], 80, index);
    HashInput input = HashInput(prefix[], body.record, body.previous);
    return hashParts(input, output);
}

private ReceiptStatus recordError(SnapshotStatus status) @safe pure nothrow @nogc
{
    // Sparse numeric status codes need an explicit fallback. With this backend,
    // a final switch retains an unsupported __assert import even behind a guard.
    switch (status)
    {
    case SnapshotStatus.hash:
    case SnapshotStatus.commitment:
        return ReceiptStatus.hash;
    case SnapshotStatus.identity:
        return ReceiptStatus.binding;
    case SnapshotStatus.ok:
    case SnapshotStatus.shape:
    case SnapshotStatus.permissions:
    case SnapshotStatus.policy:
    case SnapshotStatus.temporal:
    case SnapshotStatus.phase:
        return ReceiptStatus.shape;
    default:
        return ReceiptStatus.shape;
    }
}

/// Every occupied slot verifies both the intent commitment and receipt chain.
ReceiptStatus validateReceiptPage(const(ubyte)[] page, ref const ReceiptContext context,
        ref ReceiptHead output) @system nothrow @nogc
{
    output = ReceiptHead.init;
    ReceiptHead head;
    const status = readHead(page, context, head);
    if (status != ReceiptStatus.ok)
        return status;
    ubyte[32] previous;
    foreach (size_t i; 0 .. cast(size_t) head.count)
    {
        const size_t offset = receiptHeaderBytes + i * receiptBytes;
        auto record = page[offset .. offset + receiptBytes];
        ActionState action;
        const loaded = authenticateActionRecord(record[0 .. actionRecordBytes], context.program, action);
        if (loaded != SnapshotStatus.ok)
            return recordError(loaded);
        ref const Journal journal = action.journal;
        if (journal.phase != Phase.terminal || journal.sequence != i + 1)
            return ReceiptStatus.sequence;
        if (!equalBytes(journal.agent[], context.agent[]))
            return ReceiptStatus.binding;
        if (!keyEquals(action.snapshot, SnapshotKey.journal, context.journal[]))
            return ReceiptStatus.binding;
        if (journal.spent > ulong.max - head.spent)
            return ReceiptStatus.shape;
        if (journal.received > ulong.max - head.earned)
            return ReceiptStatus.shape;
        head.spent += journal.spent;
        head.earned += journal.received;
        if (!equalBytes(record[actionRecordBytes .. actionRecordBytes + 32], previous[]))
            return ReceiptStatus.hash;
        ReceiptBody body = ReceiptBody(record[0 .. actionRecordBytes], previous[]);
        ubyte[32] digest;
        if (!receiptHash(context, i, body, digest))
            return ReceiptStatus.hash;
        if (!equalBytes(record[actionRecordBytes + 32 .. $], digest[]))
            return ReceiptStatus.hash;
        previous = digest;
    }
    if (!equalBytes(previous[], head.root[]))
        return ReceiptStatus.hash;
    output = head;
    return ReceiptStatus.ok;
}

/// Internal staging: head came from validateReceiptPage, and record came from a
/// successful authenticateActionRecord under the same program. Neither backing account
/// may change or undergo external CPI between those observations and commit.
package(aea) ReceiptStatus stageValidatedAppend(ref const ReceiptContext context,
        ref const ReceiptHead head, const(ubyte)[] record, ref ReceiptAppend output)
@system nothrow @nogc
{
    output = ReceiptAppend.init;
    if (head.count >= receiptCapacity)
        return ReceiptStatus.capacity;
    if (record.length != actionRecordBytes)
        return ReceiptStatus.shape;
    Journal journal;
    if (decodeJournal(record[headerBytes .. actionSnapshotOffset], journal) != StateStatus.ok)
        return ReceiptStatus.shape;
    if (journal.phase != Phase.terminal || journal.sequence != head.count + 1)
        return ReceiptStatus.sequence;
    if (!equalBytes(journal.agent[], context.agent[]))
        return ReceiptStatus.binding;
    if (!equalBytes(record[actionSnapshotOffset + 80 .. actionSnapshotOffset + 112], context.journal[]))
        return ReceiptStatus.binding;
    ReceiptAppend staged;
    staged.record = record;
    staged.previous = head.root;
    ReceiptBody body = ReceiptBody(record, head.root[]);
    if (!receiptHash(context, head.count, body, staged.digest))
        return ReceiptStatus.hash;
    initialReceiptHeader(context.agent, staged.header);
    put64(staged.header[], 20, head.count + 2);
    put64(staged.header[], 64, head.count + 1);
    put64(staged.header[], 72, head.count + 1);
    copyBytes(staged.digest[], staged.header[80 .. 112]);
    staged.offset = receiptHeaderBytes + cast(size_t) head.count * receiptBytes;
    output = staged;
    return ReceiptStatus.ok;
}
