/// Fixed-capacity, append-only terminal metadata receipts. Full executable
/// snapshots and evidence retention require a separate versioned extension.
module aea.receipts;

import aea.bytes;
import aea.hashing;
import aea.state;

enum size_t receiptCapacity = 16;
enum size_t receiptHeaderBytes = 112;
enum size_t receiptBytes = journalBytes + 64;
enum size_t receiptPageBytes = receiptHeaderBytes + receiptCapacity * receiptBytes;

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
}

struct ReceiptHead
{
    ulong count;
    ubyte[32] root;
    ulong spent;
    ulong earned;
}

/// Only the new slot and header are staged, never a whole page on the SBF stack.
struct ReceiptAppend
{
    size_t offset;
    ubyte[receiptHeaderBytes] header;
    ubyte[receiptBytes] receipt;
}

private ulong read64(const(ubyte)[] bytes, size_t offset) @safe pure nothrow @nogc
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private void put64(ubyte[] bytes, size_t offset, ulong value) @safe pure nothrow @nogc
{
    foreach (size_t i; 0 .. 8)
        bytes[offset + i] = cast(ubyte)(value >> (8 * i));
}

/// Creates only a header value. Account allocation, PDA checks and funding belong
/// to authenticated initialization; this helper never grants an identity.
void initialReceiptHeader(ref const ubyte[32] agent, ref ubyte[receiptHeaderBytes] output)
@safe pure nothrow @nogc
{
    output[] = 0;
    static foreach (i, ch; "AEAHARN2")
        output[i] = ch;
    output[8] = 1;
    output[10] = 3;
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
        const(ubyte)[] record, ref ubyte[32] output) @system nothrow @nogc
{
    // Exact preimage: 16-byte zero-padded domain, program, page, index LE64,
    // 288-byte journal and previous digest. The stored digest is excluded.
    ubyte[88] prefix;
    static foreach (i, ch; "AEA-H2-RECEIPT1")
        prefix[i] = ch;
    copyBytes(context.program[], prefix[16 .. 48]);
    copyBytes(context.page[], prefix[48 .. 80]);
    put64(prefix[], 80, index);
    HashInput input = HashInput(prefix[], record[0 .. journalBytes],
            record[journalBytes .. journalBytes + 32]);
    return hashParts(input, output);
}

/// Verify every occupied receipt and chain link. Corrupt history and unused
/// nonzero slots cannot be hidden by supplying a consistent-looking header.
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
        Journal journal;
        if (decodeJournal(record[0 .. journalBytes], journal) != StateStatus.ok)
            return ReceiptStatus.shape;
        if (journal.phase != Phase.terminal || journal.sequence != i + 1)
            return ReceiptStatus.sequence;
        if (!equalBytes(journal.agent[], context.agent[]))
            return ReceiptStatus.binding;
        if (journal.spent > ulong.max - head.spent)
            return ReceiptStatus.shape;
        if (journal.received > ulong.max - head.earned)
            return ReceiptStatus.shape;
        head.spent += journal.spent;
        head.earned += journal.received;
        if (!equalBytes(record[journalBytes .. journalBytes + 32], previous[]))
            return ReceiptStatus.hash;
        ubyte[32] digest;
        if (!receiptHash(context, i, record, digest))
            return ReceiptStatus.hash;
        if (!equalBytes(record[journalBytes + 32 .. $], digest[]))
            return ReceiptStatus.hash;
        previous = digest;
    }
    if (!equalBytes(previous[], head.root[]))
        return ReceiptStatus.hash;
    output = head;
    return ReceiptStatus.ok;
}

/// All validation and hashing precede the interpreter's account writes.
ReceiptStatus stageReceiptAppend(const(ubyte)[] page, ref const ReceiptContext context,
        ref const Journal journal, ref ReceiptAppend output) @system nothrow @nogc
{
    output = ReceiptAppend.init;
    ReceiptHead head;
    const status = validateReceiptPage(page, context, head);
    if (status != ReceiptStatus.ok)
        return status;
    return stageValidatedAppend(context, head, journal, output);
}

/// Internal fast path: head must be the result of validateReceiptPage for this
/// exact context, with no intervening external effect or account mutation.
/// The account interpreter holds that observation across only Clock/SHA syscalls.
package(aea) ReceiptStatus stageValidatedAppend(ref const ReceiptContext context,
        ref const ReceiptHead head, ref const Journal journal, ref ReceiptAppend output)
@system nothrow @nogc
{
    output = ReceiptAppend.init;
    if (head.count >= receiptCapacity)
        return ReceiptStatus.capacity;
    if (journal.phase != Phase.terminal || journal.sequence != head.count + 1)
        return ReceiptStatus.sequence;
    if (!equalBytes(journal.agent[], context.agent[]))
        return ReceiptStatus.binding;
    ReceiptAppend staged;
    if (encodeJournal(journal, staged.receipt[0 .. journalBytes]) != StateStatus.ok)
        return ReceiptStatus.shape;
    copyBytes(head.root[], staged.receipt[journalBytes .. journalBytes + 32]);
    ubyte[32] digest;
    if (!receiptHash(context, head.count, staged.receipt[], digest))
        return ReceiptStatus.hash;
    copyBytes(digest[], staged.receipt[journalBytes + 32 .. $]);
    initialReceiptHeader(context.agent, staged.header);
    put64(staged.header[], 20, head.count + 2);
    put64(staged.header[], 64, head.count + 1);
    put64(staged.header[], 72, head.count + 1);
    copyBytes(digest[], staged.header[80 .. 112]);
    staged.offset = receiptHeaderBytes + cast(size_t) head.count * receiptBytes;
    output = staged;
    return ReceiptStatus.ok;
}
