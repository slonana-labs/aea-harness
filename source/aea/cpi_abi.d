/// Shared C layouts and status codes for SBF cross-program adapters.
module aea.cpi_abi;

enum CpiStatus : ulong
{
    ok = 0,
    invalid = 400,
    layout = 401,
    target = 402,
    binding = 403,
    privilege = 404,
    aliasing = 405,
    seeds = 406,
    derive = 407,
    calleeFailed = 408,
    postLayout = 409,
}

// Explicit C layouts; no D slice or compiler-defined object crosses the syscall.
extern (C) struct SolInstruction
{
    const(ubyte)* program;
    const(SolAccountMeta)* accounts;
    ulong count;
    const(ubyte)* data;
    ulong length;
}

extern (C) struct SolAccountMeta
{
    const(ubyte)* key;
    ubyte writable, signer;
    ubyte[6] padding;
}

extern (C) struct SolAccountInfo
{
    const(ubyte)* key;
    ubyte* lamports;
    ulong length;
    ubyte* data;
    const(ubyte)* owner;
    ulong rentEpoch;
    ubyte signer, writable, executable;
    ubyte[5] padding;
}

extern (C) struct SolSeed
{
    const(ubyte)* data;
    ulong length;
}

extern (C) struct SolSigner
{
    const(SolSeed)* seeds;
    ulong count;
}

static assert(SolInstruction.sizeof == 40 && SolInstruction.length.offsetof == 32);
static assert(SolAccountMeta.sizeof == 16 && SolAccountMeta.signer.offsetof == 9);
static assert(SolAccountInfo.sizeof == 56 && SolAccountInfo.length.offsetof == 16 && SolAccountInfo
        .signer.offsetof == 48);
static assert(SolSeed.sizeof == 16 && SolSigner.sizeof == 16);

extern (C) ulong sol_invoke_signed_c(const(SolInstruction)* instruction, SolAccountInfo* accounts,
        ulong accountCount, const(SolSigner)* signers, ulong signerCount) nothrow @nogc;
extern (C) ulong sol_create_program_address(const(SolSeed)* seeds, ulong count, const(ubyte)* program,
        ubyte* address) nothrow @nogc;
