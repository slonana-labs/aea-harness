module tool_call_test;

import aea.capability;
import aea.capability_record;
import aea.descriptor;
import aea.json;
import aea.slonad;
import aea.snapshot;
import aea.state;
import aea.tool_call;
import host.tool_fixtures;
import host.capability_fixtures : capabilitySamples, CapabilitySample;
import std.stdio : writeln;
import std.format : format;

static assert(Result!ReadCall.sizeof <= 1024);

private ulong prepare(ref const ToolFixture f, ref Result!ReadCall result)
{
    CapabilityMeta meta;
    ToolClaim claim;
    assert(decodeCapability(f.capability, meta, claim) == CapabilityStatus.ok);
    ReadContext context;
    assert(decodeCore(f.core, context.core) == StateStatus.ok);
    const inspected = inspectSnapshot(f.snapshot, context.snapshot);
    if (inspected != SnapshotStatus.ok)
        return ToolStatus.shape;
    prepareReadCall(meta, claim, context, result);
    return result.match!((SlonError e) => e.detail, (ref const ReadCall _) => 0UL);
}

int main()
{
    size_t checks;
    foreach (kind; [cast(ubyte) 1, cast(ubyte) 2, cast(ubyte) 3])
        foreach (agent; [false, true])
            foreach (sample; 0 .. capabilitySamples().length)
            {
                const f = toolFixture(sample, kind, agent);
                Result!ReadCall result;
                const status = prepare(f, result);
                assert(status == (sample < 2 ? 0 : 863),
                        format("kind=%s agent=%s sample=%s status=%s", kind, agent, sample, status));
                ++checks;
            }
    foreach (value; 0 .. 256)
    {
        auto f = toolFixture();
        f.snapshot[824 + f.arguments.length - 1] = cast(ubyte) value;
        Result!ReadCall result;
        assert(prepare(f, result) == (value < 2 ? 0 : 864));
        ++checks;
    }
    const schema = fixedSample([1, 2, 3, 4, 5, 6, 7]);
    foreach (fixture; [schema, accountSample(4, false), accountSample(4, true)])
    {
        checkSchema(fixture);
        ++checks;
    }
    auto f = toolFixtureWith(schema, new ubyte[schema.argumentBytes]);
    Result!ReadCall result;
    assert(prepare(f, result) == 0);
    // Destroy every borrowed source after construction; the call owns its data.
    f.snapshot[] = 255;
    f.capability[] = 255;
    result.match!((SlonError _) { assert(false); }, (ref const ReadCall call) {
        assert(validReadCall(call));
        foreach (value; 0 .. 256)
        {
            auto reply = new ubyte[schema.returnBytes];
            reply[] = 255;
            reply[0] = cast(ubyte) value;
            assert(validateToolReturn(call, reply) == (value < 2 ? ToolStatus.ok : ToolStatus
                .returned));
            ++checks;
        }
        foreach (length; 0 .. schema.returnBytes + 2)
        {
            auto reply = new ubyte[length];
            assert(validateToolReturn(call, reply) == (length == schema.returnBytes ? ToolStatus
                .ok : ToolStatus.returned));
            ++checks;
        }
    });
    auto wrong = toolFixture();
    wrong.snapshot[824] ^= 1;
    assert(prepare(wrong, result) == 864);
    result.match!((SlonError e) { assert(e.detail == 864); }, (ref const ReadCall _) {
        assert(false);
    });
    ReadCall empty;
    assert(!validReadCall(empty) && validateToolReturn(empty, null) == ToolStatus.returned);
    writeln("PASS ", checks + 2, " typed readonly call checks");
    return 0;
}

private void checkSchema(ref const CapabilitySample schema)
{
    Result!JsonView parsed;
    parseJson(cast(const(ubyte)[]) schema.json, parsed);
    parsed.match!((SlonError _) { assert(false); }, (ref const JsonView view) {
        Result!ToolClaim normalized;
        normalizeTool(view, 0, normalized);
        normalized.match!((SlonError _) { assert(false); }, (ref const ToolClaim claim) {
            ubyte[1024] encoded;
            assert(encodeToolClaim(claim, encoded[]) == DescriptorStatus.ok);
            assert(encoded[] == schema.schema);
        });
    });
}
