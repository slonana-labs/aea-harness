/// Exact reviewed kernel artifact shared by runtime trust and the D build gate.
module aea.worker_kernel_id;

enum size_t workerKernelBytes = 1_193_040;
enum string workerKernelSha256 = "db0e398d4f03cdaf775010fa6c0ee42cc6512518e7f7968e36933e02afa94342";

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
