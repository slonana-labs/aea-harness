module decision_test;

import aea.decision;
import aea.decision_codec;
import aea.decision_record;
import aea.slonad;
import host.decision_fixtures;
import probes.decision_entry : decisionQuery;
import std.conv : to;
import std.stdio : writeln;

extern (C) ulong sol_set_return_data(const(ubyte)*, ulong) nothrow @nogc
{
    assert(false, "native decision tests do not publish");
}

private size_t ownership()
{
    auto text = cast(ubyte[]) model("call", `,"capability_id":"`
            ~ "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d"
            ~ `","args":[]`).dup;
    DecisionBinding binding;
    binding.nonce = 7;
    binding.policyEpoch = 3;
    binding.candidates[] = 12;
    const before = binding;
    Result!Decision result;
    parseDecision(text, binding, result);
    text[] = 255;
    result.match!((SlonError e) { assert(false, to!string(e.detail)); }, (ref const Decision value) {
        assert(value.tag == DecisionKind.call && value.nonce == 7 && value.policyEpoch == 3);
        ubyte[672] encoded;
        assert(encodeDecision(value, encoded[]) == DecisionStatus.ok);
        assert(encoded[] == adviceBytes(2), "owned advice survives source overwrite");
        foreach (length; 0 .. encoded.length)
        {
            encoded[] = 165;
            assert(encodeDecision(value, encoded[0 .. length]) == DecisionStatus.record);
            foreach (ch; encoded)
                assert(ch == 165, "invalid output capacity writes nothing");
        }
    });
    assert(binding == before);
    parseDecision(text, binding, result);
    assert(result.match!((SlonError _) => true, (ref const Decision _) => false), "failure replaces old advice");
    RetainedDecision empty;
    ubyte[1024] bytes;
    bytes[] = 165;
    assert(encodeRetainedDecision(empty, bytes[]) == DecisionStatus.record);
    foreach (ch; bytes)
        assert(ch == 165);
    return 676;
}

private size_t failureClassification()
{
    DecisionMeta meta;
    static foreach (i, name; [
        "agent", "journal", "question", "questionId", "response", "bodyHash", "policy", "profile"
    ])
        __traits(getMember, meta, name)[] = i + 1;
    meta.nonce = 7;
    meta.policyEpoch = 3;
    meta.retainedSlot = 150;
    meta.fulfilledSlot = 120;
    meta.storageDebit = 80_640;
    const before = meta;
    Result!RetainedDecision retained;
    foreach (tag; 0 .. 256)
    {
        Result!Decision parsed;
        fail(cast(ErrKind) tag, DecisionStatus.schema, parsed);
        retainDecision(meta, parsed, retained);
        const retainedError = retained.match!((SlonError e) {
            assert(e.kind == cast(ErrKind) tag && e.detail == DecisionStatus.schema);
            return false;
        }, (ref const RetainedDecision record) {
            Result!Decision candidate;
            retainedAdvice(record, candidate);
            assert(candidate.match!((SlonError e) => e.detail == DecisionStatus.schema,
                (ref const Decision _) => false));
            return true;
        });
        assert(retainedError == (tag == cast(uint) ErrKind.badInstruction || tag == cast(uint) ErrKind
                .capacity));
        assert(meta == before);
    }
    return 256;
}

int main()
{
    size_t checks = ownership() + failureClassification();
    foreach (test; decisionCases())
    {
        const before = test.input.dup;
        ubyte[1024] output;
        output[] = 165;
        size_t written;
        const status = decisionQuery(test.input, output[], written);
        assert(status == test.status, test.name ~ ": status " ~ to!string(
                status)
                ~ ", expected " ~ to!string(test.status));
        assert(output[0 .. written] == test.output, test.name ~ ": exact canonical bytes");
        foreach (ch; output[written .. $])
            assert(ch == 165, test.name ~ ": output guard");
        assert(test.input == before, "immutable input");
        ++checks;
    }
    writeln("PASS ", checks, " decision checks: strict schemas, owned values and retained rejection evidence");
    return 0;
}
