/// Public obligation instructions after wallet/FNV selector normalization.
/// Decoding borrows payload bytes; callers must preserve them through planning.
module aea.job_wire;

import aea.aggregate : maxInputBytes, maxOutputBytes, recordBytes;
import aea.bytes : copyBytes;
import aea.job : JobCommand, JobOp;
import aea.job_state : JobStatus;
import aea.slonad;

@safe pure nothrow @nogc:

enum KernelOp : ubyte
{
    offer,
    accept,
    submit,
    pay,
    expire,
    cancel,
    declareFailure,
    sweep,
    status,
    result,
}

struct JobOffer
{
    ulong nonce, price, acceptBy, deliverBy, maximumRent, maximumDebit;
    ubyte[32] worker, beneficiary, refund;
    const(ubyte)[] input;
}

/// opcode selects offer, command, or an account-only read. Inactive fields are
/// default values. No field in this value is an authenticated observation.
struct JobWire
{
    KernelOp opcode;
    JobOffer offer;
    JobCommand command;
}

private struct WireInput
{
    ubyte opcode;
    const(ubyte)[] arguments;
}

private ulong number(size_t width)(const(ubyte)[] bytes, size_t offset)
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[offset + i] << (8 * i);
    return value;
}

private bool knownOpcode(ref const WireInput input)
{
    return input.opcode <= KernelOp.result;
}

private bool headerPresent(ref const WireInput input)
{
    return input.arguments.length >= 3;
}

private bool versionSupported(ref const WireInput input)
{
    return input.arguments[0] == 1;
}

private bool payloadExact(ref const WireInput input)
{
    return number!2(input.arguments, 1) + 3 == input.arguments.length;
}

private bool noArguments(ref const WireInput input)
{
    return input.arguments.length == 0;
}

private void readValue(ref const WireInput input, ref Result!JobWire output)
{
    const value = JobWire(cast(KernelOp) input.opcode);
    ok(value, output);
}

private bool offerPrefixPresent(ref const WireInput input)
{
    return input.arguments.length >= 149;
}

private bool offerLengthValid(ref const WireInput input)
{
    const length = number!2(input.arguments, 147);
    return length >= 43 && length <= maxInputBytes
        && length + 149 == input.arguments.length && (length - 3) % recordBytes == 0;
}

private void offerValue(ref const WireInput input, ref Result!JobWire output)
{
    // Fixed byte copies are codec operations, isolated from business decisions.
    JobOffer offer;
    static foreach (i, name; [
        "nonce", "price", "acceptBy", "deliverBy", "maximumRent", "maximumDebit"
    ])
        __traits(getMember, offer, name) = number!8(input.arguments, 3 + i * 8);
    static foreach (i, name; ["worker", "beneficiary", "refund"])
        copyBytes(input.arguments[51 + i * 32 .. 83 + i * 32], __traits(getMember, offer, name)[]);
    offer.input = input.arguments[149 .. $];
    const value = JobWire(KernelOp.offer, offer);
    ok(value, output);
}

private bool commandLengthValid(ref const WireInput input)
{
    return input.arguments.length == 43;
}

private bool submissionPrefixPresent(ref const WireInput input)
{
    return input.arguments.length >= 45;
}

private bool submissionLengthValid(ref const WireInput input)
{
    const length = number!2(input.arguments, 43);
    return length >= 67 && length <= maxOutputBytes
        && length + 45 == input.arguments.length && (length - 27) % recordBytes == 0;
}

private void commandValue(ref const WireInput input, const(ubyte)[] result, ref Result!JobWire output)
{
    ubyte[32] terms;
    copyBytes(input.arguments[11 .. 43], terms[]);
    const command = JobCommand(cast(JobOp) input.opcode, number!8(input.arguments, 3), terms, result);
    const value = JobWire(cast(KernelOp) input.opcode, JobOffer.init, command);
    ok(value, output);
}

private void transitionValue(ref const WireInput input, ref Result!JobWire output)
{
    commandValue(input, null, output);
}

private void submissionValue(ref const WireInput input, ref Result!JobWire output)
{
    commandValue(input, input.arguments[45 .. $], output);
}

private void mutation(ref const WireInput input, ref Result!JobWire output)
{
    switch (input.opcode)
    {
    case KernelOp.offer:
        return pipeline!(require!(offerPrefixPresent, JobStatus.shape),
                require!(offerLengthValid, JobStatus.shape), offerValue)(input, output);
    case KernelOp.submit:
        return pipeline!(require!(submissionPrefixPresent, JobStatus.shape),
                require!(submissionLengthValid, JobStatus.shape), submissionValue)(input, output);
    default:
        return pipeline!(require!(commandLengthValid, JobStatus.shape), transitionValue)(input, output);
    }
}

private void selected(ref const WireInput input, ref Result!JobWire output)
{
    switch (input.opcode)
    {
    case KernelOp.status:
    case KernelOp.result:
        return pipeline!(require!(noArguments, JobStatus.shape), readValue)(input, output);
    default:
        return pipeline!(require!(headerPresent, JobStatus.shape),
                require!(versionSupported, JobStatus.shape), require!(payloadExact, JobStatus.shape),
                mutation)(input, output);
    }
}

/// Arguments exclude the selector. Mutation arguments are version:u8,
/// payloadLength:LE16, payload. Reads have no header or arguments. Aggregate
/// semantics (including internal count/version/unit) belong to the job core.
void decodeJobWire(ubyte opcode, const(ubyte)[] arguments, ref Result!JobWire output)
{
    const input = WireInput(opcode, arguments);
    pipeline!(require!(knownOpcode, JobStatus.shape), selected)(input, output);
}

static assert(cast(ubyte) KernelOp.accept == cast(ubyte) JobOp.accept);
static assert(cast(ubyte) KernelOp.sweep == cast(ubyte) JobOp.sweep);
