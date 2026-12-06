module job_paid_mcp_test;

import aea.job_paid_mcp;
import readMcp = aea.job_mcp;
import aea.capability : assessClaim, ClaimAssessment, ClaimRequirement, CapabilityAccess;
import aea.descriptor : ToolClaim, DetailReference, normalizeTool, selectDetail, DescriptorStatus;
import aea.json : JsonView, parseJson;
import aea.job_wire : decodeJobWire, JobWire;
import aea.slonad : Result, SlonError, match;
import std.json : parseJSON;
import std.stdio : writeln;
import std.string : indexOf;

private enum string[] expectedNames = [
    "job_offer", "job_accept", "job_submit", "job_pay", "job_expire", "job_cancel", "job_fail",
    "job_sweep",
    "job_status", "job_result"
];
private ubyte[1024] returned;
private size_t calls, returnedLength;
private bool returnFailure;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc
{
    assert(length > 0 && length <= returned.length);
    returned[0 .. cast(size_t) length] = data[0 .. cast(size_t) length];
    returnedLength = cast(size_t) length;
    ++calls;
    return returnFailure ? 19 : 0;
}

private void put(ubyte[] bytes, size_t offset, ulong value, size_t width)
{
    foreach (i; 0 .. width)
        bytes[offset + i] = cast(ubyte)(value >> (i * 8));
}

private ubyte[] selectorWire(string name)
{
    ulong hash = 14_695_981_039_346_656_037UL;
    foreach (ch; name)
        hash = (hash ^ cast(ubyte) ch) * 1_099_511_628_211UL;
    auto wire = new ubyte[8];
    put(wire, 0, hash, 8);
    return wire;
}

private string[] documents()
{
    string[] result;
    static foreach (ubyte opcode; 0 .. 10)
        result ~= detailDocument!opcode;
    return result;
}

private void publication(const(ubyte)[] wire, size_t accounts, ulong status, string expected = "")
{
    calls = returnedLength = 0;
    returned[] = 165;
    const before = wire.dup;
    assert(describe(wire, accounts) == status);
    assert(wire == before);
    assert(calls == (expected.length == 0 ? 0 : 1) && returnedLength == expected.length);
    assert(returned[0 .. returnedLength] == cast(const(ubyte)[]) expected);
    foreach (ch; returned[returnedLength .. $])
        assert(ch == 165);
}

private size_t publicationChecks()
{
    size_t checks;
    const descriptions = documents();
    foreach (failure; [false, true])
    {
        returnFailure = failure;
        publication(selectorWire("tools/list"), 0, failure ? 743 : 0, indexDocument!());
        ++checks;
        foreach (opcode, description; descriptions)
        {
            const wire = selectorWire("tools/detail") ~ cast(ubyte) opcode;
            publication(wire, 0, failure ? 743 : 0, description);
            ++checks;
        }
    }
    returnFailure = false;
    foreach (opcode; 0 .. 256)
    {
        const wire = selectorWire("tools/detail") ~ cast(ubyte) opcode;
        if (opcode >= 10)
            publication(wire, 0, 741);
        publication(wire ~ cast(ubyte) 0, 0, 740);
        publication(wire, 1, 742);
        publication(wire, size_t.max, 742);
        checks += opcode >= 10 ? 4 : 3;
    }
    foreach (name; ["tools/list", "tools/detail"])
    {
        const header = selectorWire(name);
        foreach (size; 0 .. 8)
        {
            publication(header[0 .. size], 0, 740);
            publication(header[0 .. size], 1, 742);
            checks += 2;
        }
    }
    publication(selectorWire("tools/list") ~ cast(ubyte) 0, 0, 740);
    publication(selectorWire("tools/detail"), 0, 740);
    foreach (name; expectedNames)
        publication(selectorWire(name), 0, 740);
    return checks + 12;
}

private ubyte[] arguments(ubyte opcode, size_t count)
{
    if (opcode >= 8)
        return null;
    const dataLength = opcode == 0 ? 146 + 3 + 40 * count : opcode == 2 ? 42 + 27 + 40 * count : 40;
    auto bytes = new ubyte[3 + dataLength];
    bytes[0] = 1;
    put(bytes, 1, dataLength, 2);
    switch (opcode)
    {
    case 0:
        foreach (i; 0 .. 6)
            put(bytes, 3 + i * 8, 1000 + i, 8);
        bytes[51 .. 147] = 91;
        put(bytes, 147, 3 + 40 * count, 2);
        bytes[149] = 1;
        bytes[151] = cast(ubyte) count;
        return bytes;
    case 2:
        put(bytes, 43, 27 + 40 * count, 2);
        bytes[45] = 1;
        bytes[47] = cast(ubyte) count;
        goto default;
    default:
        put(bytes, 3, 19, 8);
        bytes[11 .. 43] = 42;
        return bytes;
    }
}

private void decodedWire(ubyte opcode, const(ubyte)[] args, const(ubyte)[] prefix)
{
    const wire = prefix ~ args;
    const before = wire.dup;
    CommandView command;
    assert(commandView(wire, command));
    assert(command.opcode == opcode && command.variant == opcode);
    assert(command.wire.ptr == wire.ptr + prefix.length - 1 && command.wire[1 .. $] == args);
    Result!JobWire decoded;
    decodeJobWire(command.opcode, command.wire[1 .. $], decoded);
    decoded.match!((ref const SlonError error) { assert(false, "normalized wire rejected"); },
            (ref const JobWire value) {
        assert(cast(ubyte) value.opcode == opcode);
        if (opcode == 0)
        {
            assert(value.offer.nonce == 1000 && value.offer.maximumDebit == 1005);
            assert(value.offer.input.ptr == command.wire.ptr + 150);
        }
        else if (opcode < 8)
        {
            assert(value.command.revision == 19 && value.command.termsHash[0] == 42);
            if (opcode == 2)
                assert(value.command.result.ptr == command.wire.ptr + 46);
        }
    });
    assert(wire == before);
}

private size_t commandChecks()
{
    size_t checks;
    foreach (ubyte opcode; 0 .. 10)
        foreach (count; 1 .. 9)
        {
            const args = arguments(opcode, count);
            decodedWire(opcode, args, [opcode]);
            decodedWire(opcode, args, selectorWire(expectedNames[opcode]));
            checks += 2;
        }
    CommandView command;
    foreach (opcode; 0 .. 256)
    {
        const wallet = [cast(ubyte) opcode];
        assert(commandView(wallet, command));
        assert(command.opcode == opcode && command.wire.ptr == wallet.ptr);
        ++checks;
    }
    assert(!commandView(null, command) && command == CommandView.init);
    return checks + 1;
}

private string[] fieldNames(ubyte opcode)
{
    const args = ["version", "payload_length", "revision", "terms_hash"];
    switch (opcode)
    {
    case 0:
        return [
            "job_w", "customer_s", "payer_sw", "kernel_r", "programdata_r", "system_r",
            "version", "payload_length", "payload"
        ];
    case 1:
        return ["job_w", "worker_s"] ~ args;
    case 2:
        return ["job_w"] ~ args ~ ["result_length", "result"];
    case 3:
        return ["job_w", "beneficiary_w"] ~ args;
    case 4:
    case 7:
        return ["job_w", "refund_w"] ~ args;
    case 5:
        return ["job_w", "refund_w", "customer_s"] ~ args;
    case 6:
        return ["job_w", "refund_w", "worker_s"] ~ args;
    default:
        return ["job_r"];
    }
}

private void assessedClaim(ubyte opcode, ref const ToolClaim claim, ref const DetailReference reference)
{
    assert(claim.walletOpcode == opcode && claim.feeKnown && claim.fee == 0);
    Result!ClaimAssessment assessed;
    assessClaim(reference, claim, assessed);
    assessed.match!((ref const SlonError error) { assert(false, "assessment failed"); },
            (ref const ClaimAssessment value) {
        const expectedRequirement = opcode == 8 ? 0 : opcode == 9 ? ClaimRequirement.returns
            : ClaimRequirement.authority;
        assert(value.requirements == expectedRequirement);
        assert(value.access == (opcode == 8 ? CapabilityAccess.readOnly : CapabilityAccess
            .requiresAdapter));
        assert(value.argumentBytes == (opcode < 8 ? 43 : 0));
        assert(value.returnBytes == (opcode == 8 ? 74 : 0));
    });
}

private void normalizedClaim(ubyte opcode, string document, ref const DetailReference reference)
{
    Result!JsonView parsed;
    parseJson(cast(const(ubyte)[]) document, parsed);
    parsed.match!((ref const SlonError error) { assert(false, "detail JSON failed"); },
            (ref const JsonView view) {
        Result!ToolClaim normalized;
        normalizeTool(view, 0, normalized);
        normalized.match!((ref const SlonError error) {
            assert((opcode == 0 || opcode == 2) && error.detail == DescriptorStatus.unsupported);
        }, (ref const ToolClaim claim) {
            assert(opcode != 0 && opcode != 2, "raw bytes must not enter fixed typed execution");
            assessedClaim(opcode, claim, reference);
        });
    });
}

private size_t descriptorChecks()
{
    assert(detailDocument!8 == readMcp.detailDocument!8);
    assert(detailDocument!9 == readMcp.detailDocument!9);
    const index = parseJSON(indexDocument!());
    assert(index["tools"].array.length == 10 && index["detail"].str == "tools/detail");
    const descriptions = documents();
    foreach (ordinal, item; index["tools"].array)
    {
        const opcode = cast(ubyte)(item["d"].str[1] - '0');
        assert(opcode < 10 && item["n"].str == expectedNames[opcode]);
        const document = descriptions[opcode];
        const detail = parseJSON(document)["tools"].array[0];
        assert(detail["n"].str == expectedNames[opcode]);
        const expectedFields = fieldNames(opcode);
        assert(detail["p"].object.length == expectedFields.length);
        size_t position;
        foreach (field; expectedFields)
        {
            const quoted = `"` ~ field ~ `":`;
            const at = indexOf(document[position .. $], quoted);
            assert(at >= 0, "account/argument order differs from kernel ABI");
            position += at + quoted.length;
        }
        Result!JsonView parsed;
        parseJson(cast(const(ubyte)[]) indexDocument!(), parsed);
        parsed.match!((ref const SlonError error) { assert(false, "index JSON failed"); },
                (ref const JsonView view) {
            Result!DetailReference selected;
            selectDetail(view, ordinal, selected);
            selected.match!((ref const SlonError error) { assert(false, "index reference failed"); },
                (ref const DetailReference reference) {
                normalizedClaim(opcode, document, reference);
            });
        });
    }
    return 10;
}

int main()
{
    const checks = publicationChecks() + commandChecks() + descriptorChecks();
    writeln("PASS ", checks, " funded job MCP checks; mutation adapters remain explicit");
    return 0;
}
