module job_mcp_test;

import aea.job_mcp;
import aea.capability : assessClaim, ClaimAssessment, ClaimRequirement, CapabilityAccess;
import aea.descriptor : ToolClaim, DetailReference, normalizeTool, selectDetail;
import aea.json : JsonView, parseJson;
import aea.slonad : Result, SlonError, match;
import std.json : parseJSON;
import std.stdio : writeln;

private ubyte[1024] published;
private size_t calls, publishedLength;
private bool returnFailure;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc
{
    assert(length > 0 && length <= published.length);
    published[0 .. cast(size_t) length] = data[0 .. cast(size_t) length];
    publishedLength = cast(size_t) length;
    ++calls;
    return returnFailure ? 1 : 0;
}

private ulong independentSelector(string name)
{
    ulong value = 14_695_981_039_346_656_037UL;
    foreach (ch; name)
        value = (value ^ cast(ubyte) ch) * 1_099_511_628_211UL;
    return value;
}

private ubyte[] selectorWire(string name)
{
    const value = independentSelector(name);
    ubyte[] bytes = new ubyte[8];
    foreach (i; 0 .. 8)
        bytes[i] = cast(ubyte)(value >> (8 * i));
    return bytes;
}

private void publication(const(ubyte)[] wire, size_t accounts, ulong expected, string text = "")
{
    calls = publishedLength = 0;
    published[] = 165;
    assert(describe(wire, accounts) == expected);
    assert(calls == (text.length == 0 ? 0 : 1));
    assert(publishedLength == text.length);
    assert(published[0 .. publishedLength] == cast(const(ubyte)[]) text);
    foreach (ch; published[publishedLength .. $])
        assert(ch == 165);
}

private size_t selectorChecks()
{
    size_t checks;
    CommandView command;
    foreach (opcode; 0 .. 256)
        foreach (size_t payloadSize; 0 .. 17)
        {
            const payload = new ubyte[payloadSize];
            const wire = [cast(ubyte) opcode] ~ payload;
            assert(commandView(wire, command));
            assert(command.opcode == opcode && command.variant == opcode);
            assert(command.wire == wire && command.wire.ptr == wire.ptr);
            ++checks;
        }
    foreach (i, name; ["job_status", "job_result"])
        foreach (size_t payloadSize; 0 .. 17)
        {
            const wire = selectorWire(name) ~ new ubyte[payloadSize];
            assert(commandView(wire, command));
            assert(command.opcode == 8 + i && command.variant == 8 + i);
            assert(command.wire.ptr == wire.ptr + 7 && command.wire.length == payloadSize + 1);
            assert(command.wire[1 .. $] == wire[8 .. $]);
            ++checks;
        }
    assert(!commandView(null, command));
    assert(command == CommandView.init);
    return checks + 1;
}

private size_t publicationChecks()
{
    size_t checks;
    foreach (name; ["tools/list", "tools/detail"])
    {
        const header = selectorWire(name);
        foreach (size_t size; 0 .. 8)
        {
            publication(header[0 .. size], 0, 740);
            ++checks;
        }
        foreach (size_t accounts; [1, 2, 255, size_t.max])
        {
            publication(header, accounts, 742);
            publication(header ~ [cast(ubyte) 8], accounts, 742);
            checks += 2;
        }
    }
    foreach (fail; [false, true])
    {
        returnFailure = fail;
        publication(selectorWire("tools/list"), 0, fail ? 743 : 0, indexDocument!());
        publication(selectorWire("tools/detail") ~ [cast(ubyte) 8], 0,
                fail ? 743 : 0, detailDocument!8);
        publication(selectorWire("tools/detail") ~ [cast(ubyte) 9], 0,
                fail ? 743 : 0, detailDocument!9);
        checks += 3;
    }
    returnFailure = false;
    foreach (opcode; 0 .. 256)
    {
        const wire = selectorWire("tools/detail") ~ [cast(ubyte) opcode];
        if (opcode != 8 && opcode != 9)
        {
            publication(wire, 0, 741);
            ++checks;
        }
        publication(wire ~ [cast(ubyte) 0], 0, 740);
        ++checks;
    }
    publication(selectorWire("tools/detail"), 0, 740);
    publication(selectorWire("tools/list") ~ [cast(ubyte) 0], 0, 740);
    publication(selectorWire("job_status"), 0, 740);
    publication(null, 1, 742);
    return checks + 4;
}

private void checkAssessment(ref const ToolClaim claim, ref const DetailReference reference, size_t ordinal)
{
    assert(claim.walletOpcode == 8 + ordinal);
    assert(claim.feeKnown && claim.fee == 0);
    assert(claim.accountTotal == 1 && claim.argumentTotal == 0 && claim.argumentsKnown);
    assert(claim.returnsKnown == (ordinal == 0));
    assert(claim.returnTotal == (ordinal == 0 ? 8 : 0));
    Result!ClaimAssessment assessed;
    assessClaim(reference, claim, assessed);
    assessed.match!((ref const SlonError error) { assert(false, "claim assessment failed"); },
            (ref const ClaimAssessment value) {
        assert(value.argumentBytes == 0);
        assert(value.returnBytes == (ordinal == 0 ? 74 : 0));
        assert(value.requirements == (ordinal == 0 ? 0 : ClaimRequirement.returns));
        assert(value.access == (ordinal == 0 ? CapabilityAccess.readOnly : CapabilityAccess
            .requiresAdapter));
    });
}

private size_t descriptorChecks()
{
    const index = parseJSON(indexDocument!());
    assert(index["tools"].array.length == 2);
    assert(index["detail"].str == "tools/detail");
    foreach (ordinal, document; [detailDocument!8, detailDocument!9])
    {
        const detail = parseJSON(document)["tools"].array[0];
        assert(detail["n"].str == index["tools"].array[ordinal]["n"].str);
        assert(detail["d"].str == index["tools"].array[ordinal]["d"].str);
        assert(detail["p"].object.length == 1 && detail["p"]["job_r"].str == "pubkey");
        assert((("ret" in detail.object) !is null) == (ordinal == 0));
        Result!JsonView list;
        parseJson(cast(const(ubyte)[]) indexDocument!(), list);
        list.match!((ref const SlonError error) { assert(false, "list JSON failed"); },
                (ref const JsonView listView) {
            Result!DetailReference selected;
            selectDetail(listView, ordinal, selected);
            selected.match!((ref const SlonError error) { assert(false, "index selection failed"); },
                (ref const DetailReference reference) {
                Result!JsonView parsed;
                parseJson(cast(const(ubyte)[]) document, parsed);
                parsed.match!((ref const SlonError error) { assert(false, "detail JSON failed"); },
                (ref const JsonView view) {
                    Result!ToolClaim normalized;
                    normalizeTool(view, 0, normalized);
                    normalized.match!((ref const SlonError error) {
                        assert(false, "normalization failed");
                    },
                    (ref const ToolClaim claim) { checkAssessment(claim, reference, ordinal); });
                });
            });
        });
    }
    return 2;
}

int main()
{
    const checks = selectorChecks() + publicationChecks() + descriptorChecks();
    writeln("PASS ", checks, " job MCP selection, publication and capability admission checks");
    return 0;
}
