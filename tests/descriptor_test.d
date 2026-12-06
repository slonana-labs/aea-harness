module descriptor_test;

import aea.descriptor;
import aea.json;
import aea.mcp : detailDocument, toolOpcodes;
import aea.slonad;
import host.descriptor_fixtures;
import probes.descriptor_entry : descriptorQuery;
import std.conv : to;
import std.stdio : writeln;

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "native descriptor tests do not publish");
}

private string[] descriptions()
{
    string[] values;
    static foreach (opcode; toolOpcodes)
        values ~= detailDocument!opcode;
    return values;
}

int main()
{
    size_t checks = ownership();
    Result!JsonView parsed;
    foreach (test; descriptorCases())
    {
        const before = test.input.dup;
        parseJson(test.input, parsed);
        ubyte[1024] output;
        output[] = 165;
        size_t written;
        const status = parsed.match!((SlonError error) => error.detail, (ref const JsonView view) {
            return descriptorQuery(view, test.ordinal, output[], written);
        });
        assert(status == test.status, test.name ~ ": status " ~ to!string(status));
        assert(output[0 .. written] == test.output, test.name ~ ": output");
        foreach (ch; output[written .. $])
            assert(ch == 165, test.name ~ ": guard");
        assert(test.input == before);
        ++checks;
    }
    foreach (i, text; descriptions())
    {
        parseJson(cast(const(ubyte)[]) text, parsed);
        parsed.match!((SlonError error) { assert(false, to!string(error.detail)); }, (ref const JsonView view) {
            Result!ToolClaim result;
            normalizeTool(view, 0, result);
            const expected = harnessClaimStatus(i);
            result.match!((SlonError error) {
                assert(expected != 0 && error.detail == expected, text ~ ": " ~ to!string(error
                .detail));
            }, (
                ref const ToolClaim claim) {
                assert(expected == 0);
                assert(claim.feeKnown && claim.fee == 0 && claim.versioned);
                assert(claim.walletOpcodeKnown && claim.count > 0);
                assert(claim.argumentsKnown && claim.returnsKnown);
            });
            ubyte[1024] encoded;
            size_t written;
            assert(descriptorQuery(view, 0, encoded[], written) == expected);
            assert(encoded[0 .. written] == (expected ? null : harnessClaim(i)));
            // A failure replaces prior success and exposes no partial claim.
            normalizeTool(view, 255, result);
            assert(result.match!((SlonError e) => e.detail == 786, (ref const ToolClaim c) => false));
        });
        ++checks;
    }
    writeln("PASS ", checks, " descriptor checks; owned claims grant no execution authority");
    return 0;
}

private size_t ownership()
{
    auto input = cast(ubyte[]) `{"tools":[{"n":"x","d":"01","p":{"v":"u64"}}]}`.dup;
    Result!JsonView parsed;
    Result!ToolClaim result;
    parseJson(input, parsed);
    parsed.match!((SlonError e) { assert(false, to!string(e.detail)); }, (ref const JsonView view) {
        normalizeTool(view, 0, result);
    });
    input[] = 165;
    result.match!((SlonError e) { assert(false, to!string(e.detail)); }, (ref const ToolClaim claim) {
        assert(claim.nameSize == 1 && claim.count == 1 && claim.argumentTotal == 1);
        ubyte[32] bytes;
        bytes[] = 165;
        assert(claim.name(bytes[]) && bytes[0] == 'x' && bytes[1] == 165);
        assert(claim.fieldName(0, bytes[]) && bytes[0] == 'v');
        ClaimField field;
        assert(claim.field(0, field) && field.type == ValueType.u64 && field.length == 1);
        assert(!claim.field(1, field) && field.type == ValueType.invalid && field.length == 0);
        const before = bytes;
        assert(!claim.name(bytes[0 .. 0]) && bytes == before);
        assert(!claim.fieldName(1, bytes[]) && bytes == before);
        assert(!claim.paymentKey(bytes[]) && bytes == before);
        AccountClaim account;
        account.key[] = 99;
        assert(!claim.account(0, account) && account == AccountClaim.init);
        assert(!claim.feeKnown && claim.fee == 0);
        assert(claim.argumentsKnown && !claim.returnsKnown && claim.layoutDeclarations == 1);
    });
    return 11;
}
