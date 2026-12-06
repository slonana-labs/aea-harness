/// Owned observations for the worker boundary; never a serialized authority.
module aea.worker_job_context;
import aea.account_layout;
import aea.cpi : PdaSigner;
import aea.handler;
import aea.job_record;
import aea.mcp : CommandView;
import aea.snapshot;

package(aea) struct WorkerContext
{
    AccountLayout layout;
    AgentState state;
    JobState job;
    SnapshotView snapshot;
    CommandView command;
    PdaSigner signer;
    ubyte[32] protectedHash, resultHash, deploymentHash;
    ulong slot, cash, jobBalance, rentFloor, treasuryFloor;
    ubyte treasuryIndex, jobIndex, workerIndex;
    bool preparing;
}

package(aea) ulong workerNumber(size_t width = 8)(const(ubyte)[] bytes, size_t at)
@safe pure nothrow @nogc
{
    ulong value;
    static foreach (i; 0 .. width)
        value |= cast(ulong) bytes[at + i] << (8 * i);
    return value;
}

package(aea) void workerPut(size_t width = 8)(ubyte[] bytes, size_t at, ulong value)
@safe pure nothrow @nogc
{
    static foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}
