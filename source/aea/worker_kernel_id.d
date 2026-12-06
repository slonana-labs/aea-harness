/// Exact reviewed kernel artifact shared by runtime trust and the D build gate.
module aea.worker_kernel_id;

enum size_t workerKernelBytes = 1_194_000;
enum string workerKernelSha256 = "f5a9f4eaa936f3bc37e7ffc764d1a9676abbf67a0ca978a9e622a42510f8b8cc";

private ubyte hex(char ch) @safe pure nothrow @nogc
{
    return cast(ubyte)(ch <= '9' ? ch - '0' : ch - 'a' + 10);
}

private enum ubyte digestByte(size_t i) = cast(ubyte)(
            hex(workerKernelSha256[2 * i]) * 16
            + hex(workerKernelSha256[2 * i + 1]));

void trustedWorkerKernelHash(ref ubyte[32] output) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 32)
        output[i] = digestByte!i;
}
