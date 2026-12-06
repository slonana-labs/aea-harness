/// Compile-bound kernel trust. Registry listings and controller text cannot
/// substitute for this reviewed exact immutable ELF identity.
module aea.worker_job_trust;
import aea.account_layout;
import aea.bytes;
import aea.executable : loaderKind, LoaderKind;
import aea.hashing;
import aea.loader;
import aea.snapshot;
import aea.worker_job_context;
public import aea.worker_kernel_id;

/// The pinned deployment must use exact ProgramData allocation. This bounds
/// hashing to the reviewed ELF and excludes unaudited nonzero trailing capacity.
package(aea) bool workerKernelMetadata(const(ubyte)[] bytes, ref const WorkerContext context)
@safe pure nothrow @nogc
{
    ref const Frame frame = context.layout.original;
    ref const AccountView program = frame.accounts[3], data = frame.accounts[4];
    const owner = bytes[program.ownerOffset .. program.ownerOffset + 32];
    const p = program.dataOffset, d = data.dataOffset;
    return program.dataLength == 36 && data.dataLength == workerKernelBytes + 45
        && loaderKind(owner) == LoaderKind.upgradeable
        && equalBytes(owner, bytes[data.ownerOffset .. data.ownerOffset + 32])
        && workerNumber!4(bytes, p) == 2
        && equalBytes(bytes[p + 4 .. p + 36], context.layout.keys[4][])
        && workerNumber!4(bytes, d) == 3 && bytes[d + 12] == 0
        && context.slot > workerNumber(bytes, d + 4);
}

private bool reviewedImage(const(ubyte)[] bytes, ref const WorkerContext context)
@system nothrow @nogc
{
    const at = context.layout.original.accounts[4].dataOffset + 45;
    const input = HashInput(bytes[at .. at + workerKernelBytes], null, null);
    ubyte[32] actual, expected;
    trustedWorkerKernelHash(expected);
    return hashParts(input, actual) && equalBytes(actual[], expected[]);
}

private bool deploymentCommitment(const(ubyte)[] bytes, ref WorkerContext context)
@system nothrow @nogc
{
    ubyte[112] prefix;
    static foreach (i, ch; "AEA-H2-DEPLOY1")
        prefix[i] = ch;
    copyBytes(context.layout.keys[3][], prefix[16 .. 48]);
    copyBytes(context.layout.keys[4][], prefix[48 .. 80]);
    ubyte[32] code;
    trustedWorkerKernelHash(code);
    copyBytes(code[], prefix[80 .. 112]);
    const at = context.layout.original.accounts[4].dataOffset;
    const input = HashInput(prefix[], bytes[at .. at + 45], null);
    return hashParts(input, context.deploymentHash)
        && (context.preparing || keyEquals(context.snapshot, SnapshotKey.capability,
                context.deploymentHash[]));
}

/// Preparation pays for the exact ELF hash once. Execution authenticates the
/// saved snapshot and this deployment commitment: the pinned loader's immutable
/// ProgramData cannot replace its code, linkage or deployment slot afterward.
package(aea) bool authenticateWorkerKernel(const(ubyte)[] bytes, ref WorkerContext context)
@system nothrow @nogc
{
    return workerKernelMetadata(bytes, context)
        && (!context.preparing || reviewedImage(bytes, context))
        && deploymentCommitment(bytes, context);
}
