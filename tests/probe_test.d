module probe_test;

import aea.account_layout;
import aea.cpi_abi;
import aea.loader;
import aea.probe;
import aea.slonad;
import host.description_fixtures;
import std.stdio : writeln;

private const(DescriptionCase)* current;
private ubyte[] envelope;
private const(ubyte)[] returned;
private ubyte[32] producer;
private ulong returnedLength;
private size_t clears, calls, reads;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc
{
    assert(data is null && length == 0);
    ++clears;
    if (current.fault == Fault.clear)
        return 7;
    returned = null;
    returnedLength = 0;
    producer[] = 0;
    return 0;
}

private void checkCall(const(SolInstruction)* instruction, SolAccountInfo* infos, ulong count,
        const(SolSigner)* signers, ulong signerCount) nothrow @nogc
{
    assert(count == 1 && signerCount == 0);
    assert(signers is null && instruction.accounts is null);
    assert(instruction.count == 0);
    foreach (value; instruction.program[0 .. 32])
        assert(value == 2);
    const method = current.input.bytes[current.input.instruction];
    const ulong selector = method == 0 ? 0xf36aea2738a2b315UL : 0xf3ffb0ee861dbad8UL;
    assert(instruction.length == (method == 0 ? 8 : 9));
    foreach (i; 0 .. 8)
        assert(instruction.data[i] == cast(ubyte)(selector >> (8 * i)));
    if (method == 1)
        assert(instruction.data[8] == current.input.bytes[current.input.instruction + 1]);
    const at = current.input.target;
    assert(infos.key == envelope.ptr + at - 80);
    assert(infos.owner == envelope.ptr + at - 48);
    assert(infos.lamports == envelope.ptr + at - 16);
    assert(infos.data == envelope.ptr + at);
    assert(infos.length == 17 && infos.rentEpoch == 17);
    assert(infos.signer == 0 && infos.writable == 0);
    assert(infos.executable == 1);
    foreach (value; infos.padding)
        assert(value == 0);
}

extern (C) ulong sol_invoke_signed_c(const(SolInstruction)* instruction, SolAccountInfo* infos,
        ulong count, const(SolSigner)* signers, ulong signerCount) nothrow @nogc
{
    assert(clears == 1 && returnedLength == 0);
    checkCall(instruction, infos, count, signers, signerCount);
    ++calls;
    if (current.fault == Fault.callee)
        return 77;
    if (current.fault != Fault.noAnswer)
    {
        returned = current.reply;
        returnedLength = current.returnLength;
        producer = current.producer;
    }
    mutateAfterCall(envelope, current.input.target, current.fault);
    return 0;
}

extern (C) ulong sol_get_return_data(ubyte* data, ulong capacity, ubyte* program) nothrow @nogc
{
    ++reads;
    assert(calls == 1 && capacity == 1024);
    if (returnedLength == 0)
        return 0;
    program[0 .. 32] = producer[];
    const length = returned.length < capacity ? returned.length : capacity;
    data[0 .. cast(size_t) length] = returned[0 .. cast(size_t) length];
    return returnedLength;
}

private void runCase(ref const DescriptionCase test)
{
    current = &test;
    envelope = test.input.bytes.dup;
    // Poison the ambient return state with a prior reply from the SAME target.
    returned = cast(const(ubyte)[]) "stale";
    returnedLength = returned.length;
    producer[] = 2;
    clears = calls = reads = 0;
    AccountLayout layout;
    assert(captureLayout(envelope, EnvelopeProfile.standard, layout) == DecodeStatus.ok);
    ProbeRequest request;
    request.program[] = 2;
    request.owner[] = 9;
    request.targetIndex = 1;
    request.method = cast(ProbeMethod) test.input.bytes[test.input.instruction];
    request.opcode = test.input.bytes[test.input.instruction + 1];
    Result!ProbeCall result;
    prepareProbe(request, result);
    const status = result.match!((SlonError error) => error.detail, (ref const ProbeCall call) {
        ProbeOutput output;
        output.data[] = 165;
        output.receipt = ProbeReceipt(ulong.max, ushort.max, true);
        const status = interpretProbe(envelope, layout, call, output);
        assert(output.receipt.invoked == (calls == 1));
        assert(output.receipt.calleeCode == (test.fault == Fault.callee ? 77 : 0));
        const length = status == 0 ? test.reply.length : 0;
        assert(output.receipt.length == length, test.name);
        assert(output.data[0 .. length] == test.reply[0 .. length], test.name);
        foreach (value; output.data[length .. $])
            assert(value == 165, "unchanged buffer beyond successful reply");
        return status;
    });
    assert(status == test.status, test.name);
    assert(envelope == test.expected, test.name);
    assert(clears == test.clears, test.name);
    assert(calls == test.calls, test.name);
    assert(reads == test.reads, test.name);
}

private size_t constructionChecks()
{
    ProbeRequest request;
    request.program[] = 2;
    request.owner[] = 9;
    Result!ProbeCall result;
    size_t checks;
    foreach (index; 0 .. 256)
    {
        request.targetIndex = cast(ubyte) index;
        prepareProbe(request, result);
        const valid = result.match!((SlonError error) {
            assert(error.detail == ProbeStatus.target);
            return false;
        }, (ref const ProbeCall _) => true);
        assert(valid == (index < 9));
        ++checks;
    }
    request.targetIndex = 1;
    request.program[] = 0;
    prepareProbe(request, result);
    assert(result.match!((SlonError error) => error.detail == ProbeStatus.target,
            (ref const ProbeCall _) => false));
    ++checks;
    request.program[] = 2;
    request.owner[] = 0;
    prepareProbe(request, result);
    assert(result.match!((SlonError error) => error.detail == ProbeStatus.target,
            (ref const ProbeCall _) => false));
    ++checks;
    return checks;
}

private void defaultCallCheck()
{
    auto fixture = descriptionFixture();
    AccountLayout layout;
    assert(captureLayout(fixture.bytes, EnvelopeProfile.standard, layout) == DecodeStatus.ok);
    ProbeCall absent;
    ProbeOutput output;
    output.data[] = 165;
    output.receipt = ProbeReceipt(77, 100, true);
    const before = fixture.bytes.dup;
    clears = calls = reads = 0;
    assert(interpretProbe(fixture.bytes, layout, absent, output) == ProbeStatus.shape);
    assert(output.receipt == ProbeReceipt.init);
    foreach (value; output.data)
        assert(value == 165);
    assert(fixture.bytes == before);
    assert(clears == 0 && calls == 0 && reads == 0);
}

int main()
{
    size_t checks = constructionChecks();
    defaultCallCheck();
    ++checks;
    foreach (test; descriptionCases())
    {
        runCase(test);
        ++checks;
    }
    writeln("PASS ", checks,
            " AEA probe checks; accountless CPI, fresh producer-bound replies and failure preservation");
    return 0;
}
