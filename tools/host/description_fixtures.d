/// Independent wire fixtures for accountless AEA description transport.
module host.description_fixtures;

import host.elf : little, writeLE;
import std.conv : to;

enum Fault : ubyte
{
    none,
    clear,
    callee,
    noAnswer,
    key,
    owner,
    flags,
    resize,
}

struct DescriptionFixture
{
    ubyte[] bytes;
    size_t target, instruction;
}

struct DescriptionCase
{
    string name;
    DescriptionFixture input;
    ubyte[] expected;
    ulong status;
    ubyte[] reply;
    ubyte[32] producer;
    ulong returnLength;
    Fault fault;
    size_t clears = 1, calls = 1, reads = 1;
}

private ubyte[] account(ubyte key, ubyte owner, size_t length, ubyte flags)
{
    const padding = (8 - length % 8) % 8;
    auto bytes = new ubyte[96 + length + 10_240 + padding];
    bytes[0] = 255;
    bytes[1] = flags & 1;
    bytes[2] = (flags >> 1) & 1;
    bytes[3] = (flags >> 2) & 1;
    bytes[8 .. 40] = key;
    bytes[40 .. 72] = owner;
    writeLE(bytes, 72, 500, 8);
    writeLE(bytes, 80, length, 8);
    bytes[88 .. 88 + length] = 0x7f;
    writeLE(bytes, 88 + length + 10_240 + padding, 17, 8);
    return bytes;
}

DescriptionFixture descriptionFixture(ubyte method = 0, ubyte opcode = 0)
{
    DescriptionFixture fixture;
    fixture.bytes = little(3) ~ account(1, 42, 16, 3);
    fixture.target = fixture.bytes.length + 88;
    fixture.bytes ~= account(2, 9, 17, 4) ~ account(3, 0, 0, 3) ~ little(2);
    fixture.instruction = fixture.bytes.length;
    fixture.bytes ~= [method, opcode] ~ new ubyte[32];
    fixture.bytes[$ - 32 .. $] = 42;
    return fixture;
}

private DescriptionCase example(string name, size_t length = 2)
{
    DescriptionCase test;
    test.name = name;
    test.input = descriptionFixture();
    test.expected = test.input.bytes.dup;
    test.reply = new ubyte[length];
    foreach (i; 0 .. length)
        test.reply[i] = cast(ubyte)(i * 17 + 3);
    test.producer[] = 2;
    test.returnLength = length;
    return test;
}

private void beforeCall(ref DescriptionCase test, ulong status)
{
    test.status = status;
    test.clears = 0;
    test.calls = 0;
    test.reads = 0;
    test.expected = test.input.bytes.dup;
}

private DescriptionCase[] methodCases()
{
    DescriptionCase[] cases;
    foreach (tag; 2 .. 256)
    {
        auto test = example("unknown-method-" ~ to!string(tag));
        test.input.bytes[test.input.instruction] = cast(ubyte) tag;
        beforeCall(test, 720);
        cases ~= test;
    }
    foreach (opcode; 0 .. 256)
    {
        auto detail = example("detail-opcode-" ~ to!string(opcode));
        detail.input.bytes[detail.input.instruction] = 1;
        detail.input.bytes[detail.input.instruction + 1] = cast(ubyte) opcode;
        detail.expected = detail.input.bytes.dup;
        cases ~= detail;
        if (opcode == 0)
            continue;
        auto list = example("noncanonical-list-" ~ to!string(opcode));
        list.input.bytes[list.input.instruction + 1] = cast(ubyte) opcode;
        beforeCall(list, 720);
        cases ~= list;
    }
    return cases;
}

private DescriptionCase[] targetCases()
{
    DescriptionCase[] cases;
    foreach (size_t offset; 0 .. 32)
    {
        foreach (field; [80, 48])
        {
            auto test = example("target-field-" ~ to!string(field) ~ "-" ~ to!string(offset));
            test.input.bytes[test.input.target - field + offset] ^= 1;
            beforeCall(test, 721);
            cases ~= test;
        }
        auto producer = example("wrong-producer-" ~ to!string(offset));
        producer.producer[offset] ^= 1;
        producer.status = 724;
        cases ~= producer;
    }
    foreach (field; [87, 86, 85])
    {
        auto test = example("target-flag-" ~ to!string(field));
        test.input.bytes[test.input.target - field] ^= 1;
        beforeCall(test, 721);
        cases ~= test;
    }
    auto self = example("self-invocation");
    self.input.bytes[$ - 32 .. $] = 2;
    beforeCall(self, 721);
    cases ~= self;
    return cases;
}

private DescriptionCase[] faultCases()
{
    DescriptionCase[] cases;
    foreach (fault; [
        Fault.clear, Fault.callee, Fault.noAnswer, Fault.key, Fault.owner, Fault.flags,
        Fault.resize
    ])
    {
        auto test = example("fault-" ~ to!string(fault));
        test.fault = fault;
        final switch (fault)
        {
        case Fault.none:
            assert(false);
        case Fault.clear:
            test.status = 725;
            test.calls = 0;
            test.reads = 0;
            break;
        case Fault.callee:
            test.status = 408;
            test.reads = 0;
            break;
        case Fault.noAnswer:
            test.status = 722;
            break;
        case Fault.key:
        case Fault.flags:
        case Fault.resize:
            test.status = 409;
            test.reads = 0;
            break;
        case Fault.owner:
            test.status = 721;
            test.reads = 0;
            break;
        }
        mutateAfterCall(test.expected, test.input.target, fault);
        cases ~= test;
    }
    return cases;
}

void mutateAfterCall(ubyte[] bytes, size_t at, Fault fault) nothrow @nogc
{
    final switch (fault)
    {
    case Fault.key:
        bytes[at - 80] ^= 1;
        break;
    case Fault.owner:
        bytes[at - 48] ^= 1;
        break;
    case Fault.flags:
        bytes[at - 86] ^= 1;
        break;
    case Fault.resize:
        bytes[at - 8] = 18;
        break;
    case Fault.none:
    case Fault.clear:
    case Fault.callee:
    case Fault.noAnswer:
        break;
    }
}

DescriptionCase[] descriptionCases()
{
    DescriptionCase[] cases;
    foreach (length; [0UL, 1, 2, 31, 32, 255, 256, 511, 512, 1023, 1024])
    {
        auto test = example("return-length-" ~ to!string(length), length);
        test.status = length == 0 ? 722 : 0;
        cases ~= test;
    }
    foreach (length; [1025UL, ulong.max])
    {
        auto test = example("oversized-return-" ~ to!string(length), 1024);
        test.returnLength = length;
        test.status = 723;
        cases ~= test;
    }
    return cases ~ methodCases() ~ targetCases() ~ faultCases();
}
