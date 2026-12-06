/// BoundedAggregateV1. Pure wire transformation; no accounts, money or syscalls.
module aea.aggregate;

@safe pure nothrow @nogc:

enum size_t maxRecords = 8;
enum size_t recordBytes = 40;
enum size_t maxInputBytes = 3 + maxRecords * recordBytes;
enum size_t maxOutputBytes = maxInputBytes + 24;

enum Status : ulong
{
    ok = 0,
    badLength = 1,
    badVersion = 2,
    badUnit = 3,
    badCount = 4,
    duplicateId = 5,
    sumOverflow = 6,
    shortOutput = 7,
}

private struct Record
{
    ubyte[32] id;
    ulong value;
}

private ulong read64(const(ubyte)[] bytes)
{
    ulong value;
    foreach (size_t i; 0 .. 8)
        value |= cast(ulong) bytes[i] << (8 * i);
    return value;
}

private void write64(ulong value, ubyte[] bytes)
{
    foreach (size_t i; 0 .. 8)
        bytes[i] = cast(ubyte)(value >> (8 * i));
}

private int compareId(ref const Record a, ref const Record b)
{
    foreach (size_t i; 0 .. 32)
    {
        if (a.id[i] < b.id[i])
            return -1;
        if (a.id[i] > b.id[i])
            return 1;
    }
    return 0;
}

/// Produces the canonical complete output. On failure, written=0 and output is
/// unchanged. Input/output may overlap: all input is consumed before any write.
/// Scalar return plus output parameters also fits the target's five-register ABI.
Status aggregate(const(ubyte)[] input, ubyte[] output, ref size_t written)
{
    written = 0;
    if (input.length < 3)
        return Status.badLength;
    if (input[0] != 1)
        return Status.badVersion;
    if (input[1] > 1)
        return Status.badUnit;
    const size_t count = input[2];
    if (count == 0 || count > maxRecords)
        return Status.badCount;
    if (input.length != 3 + count * recordBytes)
        return Status.badLength;

    Record[maxRecords] records;
    ulong sum;
    ulong minimum = ulong.max;
    ulong maximum;
    foreach (size_t i; 0 .. count)
    {
        const size_t offset = 3 + i * recordBytes;
        foreach (size_t j; 0 .. 32)
            records[i].id[j] = input[offset + j];
        const ulong value = read64(input[offset + 32 .. offset + 40]);
        records[i].value = value;
        if (value > ulong.max - sum)
            return Status.sumOverflow;
        sum += value;
        if (value < minimum)
            minimum = value;
        if (value > maximum)
            maximum = value;
    }

    // Insertion sort: at most 28 swaps of fixed-size records; no recursion.
    foreach (size_t i; 1 .. count)
    {
        size_t j = i;
        while (j > 0 && compareId(records[j], records[j - 1]) < 0)
        {
            const Record temporary = records[j];
            records[j] = records[j - 1];
            records[j - 1] = temporary;
            --j;
        }
    }
    foreach (size_t i; 1 .. count)
        if (compareId(records[i - 1], records[i]) == 0)
            return Status.duplicateId;

    const size_t required = input.length + 24;
    if (output.length < required)
        return Status.shortOutput;
    // Cache the unit before writing: output may alias input at any offset.
    const ubyte unit = input[1];
    output[0] = 1;
    output[1] = unit;
    output[2] = cast(ubyte) count;
    foreach (size_t i; 0 .. count)
    {
        const size_t offset = 3 + i * recordBytes;
        foreach (size_t j; 0 .. 32)
            output[offset + j] = records[i].id[j];
        write64(records[i].value, output[offset + 32 .. offset + 40]);
    }
    const size_t tail = 3 + count * recordBytes;
    write64(sum, output[tail .. tail + 8]);
    write64(minimum, output[tail + 8 .. tail + 16]);
    write64(maximum, output[tail + 16 .. tail + 24]);
    written = required;
    return Status.ok;
}

/// Exact acceptance predicate; rejects missing bytes, extra bytes and any change
/// to records, units or summary. This is not an escrow or account-authority check.
bool accepts(const(ubyte)[] input, const(ubyte)[] candidate)
{
    ubyte[maxOutputBytes] expected;
    size_t written;
    if (aggregate(input, expected[], written) != Status.ok)
        return false;
    if (candidate.length != written)
        return false;
    foreach (size_t i; 0 .. written)
        if (candidate[i] != expected[i])
            return false;
    return true;
}
