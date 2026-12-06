/// Read-only account boundary for registry discovery. No spending authority.
module aea.registry_input;

import aea.bytes;
import aea.loader;
import aea.registry;
import aea.slonad;

@safe pure nothrow @nogc:

enum size_t registryOutputBytes = 44 + registryScanWidth * 37;

private uint read32(const(ubyte)[] bytes, size_t at)
{
    uint value;
    static foreach (i; 0 .. 4)
        value |= cast(uint) bytes[at + i] << (8 * i);
    return value;
}

private void putNumber(size_t width)(ubyte[] bytes, size_t at, ulong value)
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private void observe(const(ubyte)[] bytes, ref const AccountView view, ref RegistryAccount output)
{
    copyBytes(bytes[view.keyOffset .. view.keyOffset + 32], output.key[]);
    copyBytes(bytes[view.ownerOffset .. view.ownerOffset + 32], output.owner[]);
    output.data = bytes[view.dataOffset .. view.dataOffset + view.dataLength];
    output.executable = view.executable;
}

private void encodeBatch(ref const RegistryBatch batch, ubyte[] output, ref size_t length)
{
    output[0] = batch.examined;
    output[1] = batch.atObservedEnd;
    copyBytes(batch.next.page[], output[4 .. 36]);
    putNumber!4(output, 36, batch.next.offset);
    putNumber!4(output, 40, batch.next.observedCount);
    foreach (size_t i; 0 .. batch.examined)
    {
        const size_t at = 44 + i * 37;
        copyBytes(batch.programs[i].program[], output[at .. at + 32]);
        putNumber!4(output, at + 32, batch.programs[i].position);
        output[at + 36] = batch.programs[i].kind;
    }
    length = 44 + batch.examined * 37;
}

private void encodeEntry(ref const RegistryEntry entry, ubyte[] output)
{
    copyBytes(entry.key[], output[0 .. 32]);
    copyBytes(entry.program[], output[32 .. 64]);
    copyBytes(entry.authority[], output[64 .. 96]);
    copyBytes(entry.name[], output[96 .. 128]);
    copyBytes(entry.uri[], output[128 .. 256]);
    putNumber!2(output, 256, entry.uriLength);
    output[258] = entry.kind;
    output[259] = entry.active;
    output[260] = entry.control;
    putNumber!8(output, 261, cast(ulong) entry.registeredAt);
    putNumber!8(output, 269, cast(ulong) entry.updatedAt);
}

/// Test/read ABI: mode 0 plus page key, offset/count LE32 scans one account;
/// mode 1 plus position LE32 binds an entry supplied after its index account.
/// Exact account roles and instruction lengths; output clears on every failure.
ulong readRegistryEnvelope(const(ubyte)[] bytes, ref ubyte[registryOutputBytes] output,
        ref size_t outputLength)
{
    output[] = 0;
    outputLength = 0;
    Frame frame;
    const decoded = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    const instruction = bytes[frame.instructionOffset .. frame.programOffset];
    if (instruction.length == 0 || instruction[0] > 1)
        return RegistryStatus.shape;
    const size_t expected = instruction[0] == 0 ? 1 : 2;
    if (frame.count != expected)
        return RegistryStatus.binding;
    foreach (size_t i; 0 .. frame.count)
        if (frame.accounts[i].canonicalIndex != i)
            return RegistryStatus.binding;
    RegistryAccount page;
    observe(bytes, frame.accounts[0], page);
    switch (instruction[0])
    {
    case 0:
        if (instruction.length != 41)
            return RegistryStatus.shape;
        RegistryCursor cursor;
        copyBytes(instruction[1 .. 33], cursor.page[]);
        cursor.offset = read32(instruction, 33);
        cursor.observedCount = read32(instruction, 37);
        Result!RegistryBatch result;
        scanRegistry(cursor, page, result);
        return result.match!((SlonError error) => error.detail, (ref const RegistryBatch batch) {
            encodeBatch(batch, output[], outputLength);
            return 0UL;
        });
    case 1:
        if (instruction.length != 5)
            return RegistryStatus.shape;
        RegistryAccount account;
        observe(bytes, frame.accounts[1], account);
        RegistryEntry entry;
        const status = bindRegistryEntry(page, read32(instruction, 1), account, entry);
        if (status != RegistryStatus.ok)
            return cast(ulong) status;
        encodeEntry(entry, output[]);
        outputLength = 277;
        return 0;
    default:
        return RegistryStatus.shape;
    }
}
