/// Bounded C-ABI CPI adapter. Caller policy chooses every binding and seed.
module aea.cpi;
import aea.loader;
import aea.account_layout;
import aea.bytes;

enum size_t maxPdaSigners = 2;
enum size_t maxPdaSeeds = 4;
enum ubyte nativeTarget = 255;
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

struct PdaSigner
{
    ubyte accountIndex;
    ubyte count;
    ubyte[maxPdaSeeds] lengths;
    ubyte[32][maxPdaSeeds] seeds;
}

struct CpiRequest
{
    // nativeTarget permits only the pinned System, timer and oracle builtins.
    // All other targets require a supplied executable account with exact owner.
    ubyte targetIndex = nativeTarget;
    ubyte[32] targetKey;
    ubyte[32] targetOwner;
    ubyte count;
    Binding[maxAccounts] accounts;
    const(ubyte)[] data;
    ubyte signerCount;
    PdaSigner[maxPdaSigners] signers;
}

struct CpiResult
{
    Frame frame;
    ulong calleeCode;
    bool invoked;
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

private bool nativeProgram(ref const ubyte[32] key) @safe pure nothrow @nogc
{
    // Element-wise immediate comparisons avoid literal-slice relocations.
    enum ubyte[32] timer = [
        84, 105, 109, 101, 114, 82, 101, 103, 105, 115, 116, 114, 121, 17, 17, 17, 17, 17, 17, 17,
        17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17
    ];
    enum ubyte[32] oracle = [
        72, 116, 116, 112, 79, 114, 97, 99, 108, 101, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51,
        51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51
    ];
    uint systemDiff, timerDiff, oracleDiff;
    static foreach (i; 0 .. 32)
    {
        systemDiff |= key[i];
        timerDiff |= key[i] ^ timer[i];
        oracleDiff |= key[i] ^ oracle[i];
    }
    return systemDiff == 0 || timerDiff == 0 || oracleDiff == 0;
}

private CpiStatus validateTarget(const(ubyte)[] bytes, ref const Frame frame,
        ref const CpiRequest request) @safe pure nothrow @nogc
{
    if (request.targetIndex == nativeTarget)
        return nativeProgram(request.targetKey) ? CpiStatus.ok : CpiStatus.target;
    Binding target;
    target.index = request.targetIndex;
    target.key = request.targetKey;
    target.owner = request.targetOwner;
    target.executable = true;
    if (checkBinding(bytes, frame, target) != DecodeStatus.ok)
        return CpiStatus.target;
    return frame.accounts[target.index].writable ? CpiStatus.target : CpiStatus.ok;
}

/// Counts and the frame have already been bounded by preflight. Signer seeds
/// authorize only an explicitly requested signer role, never an ambient key.
private CpiStatus validateSigners(ref const Frame frame, ref const CpiRequest request)
@safe pure nothrow @nogc
{
    foreach (size_t s; 0 .. request.signerCount)
    {
        ref const PdaSigner signer = request.signers[s];
        if (signer.accountIndex >= frame.count)
            return CpiStatus.seeds;
        if (signer.count == 0 || signer.count > maxPdaSeeds)
            return CpiStatus.seeds;
        foreach (size_t i; 0 .. signer.count)
            if (signer.lengths[i] > 32)
                return CpiStatus.seeds;
        foreach (size_t i; 0 .. s)
            if (frame.accounts[request.signers[i].accountIndex].canonicalIndex
                    == frame.accounts[signer.accountIndex].canonicalIndex)
                return CpiStatus.aliasing;
        bool used;
        foreach (size_t i; 0 .. request.count)
            if (request.accounts[i].index == signer.accountIndex && request.accounts[i].signer)
                used = true;
        if (!used)
            return CpiStatus.seeds;
    }
    return CpiStatus.ok;
}

private CpiStatus validateAccounts(const(ubyte)[] bytes, ref const Frame frame,
        ref const CpiRequest request) @safe pure nothrow @nogc
{
    foreach (size_t i; 0 .. request.count)
    {
        ref const Binding binding = request.accounts[i];
        if (binding.index >= frame.count)
            return CpiStatus.binding;
        foreach (size_t j; 0 .. i)
            if (frame.accounts[binding.index].canonicalIndex == frame
                    .accounts[request.accounts[j].index].canonicalIndex)
                return CpiStatus.aliasing;
        bool derivedSigner;
        foreach (size_t s; 0 .. request.signerCount)
            if (request.signers[s].accountIndex == binding.index)
                derivedSigner = true;
        const signerAuthorized = frame.accounts[binding.index].signer || derivedSigner;
        if (binding.signer && !signerAuthorized)
            return CpiStatus.privilege;
        if (binding.writable && !frame.accounts[binding.index].writable)
            return CpiStatus.privilege;
        Binding required = binding;
        if (derivedSigner)
            required.signer = false; // address verified before invocation
        if (checkBinding(bytes, frame, required) != DecodeStatus.ok)
            return CpiStatus.binding;
    }
    return CpiStatus.ok;
}

CpiStatus preflight(const(ubyte)[] bytes, ref const AccountLayout layout, ref const CpiRequest request,
        ref Frame output) @safe pure nothrow @nogc
{
    output = Frame.init;
    if (request.count > maxAccounts || request.signerCount > maxPdaSigners)
        return CpiStatus.invalid;
    if (request.data.length > maxInstruction)
        return CpiStatus.invalid;
    Frame frame;
    if (refreshFrame(bytes, layout, frame) != DecodeStatus.ok)
        return CpiStatus.layout;
    auto status = validateTarget(bytes, frame, request);
    if (status != CpiStatus.ok)
        return status;
    status = validateSigners(frame, request);
    if (status != CpiStatus.ok)
        return status;
    status = validateAccounts(bytes, frame, request);
    if (status != CpiStatus.ok)
        return status;
    output = frame;
    return CpiStatus.ok;
}

/// No stored pointers escape this call. A failed CPI MUST propagate as an error
/// from the enclosing entrypoint; this API does not authorize catching an abort,
/// committing partial state, or treating callee return text as verified success.
CpiStatus invoke(ubyte[] bytes, ref const AccountLayout layout, ref const CpiRequest request, ref CpiResult result)
@system nothrow @nogc
{
    result = CpiResult.init;
    auto status = preflight(bytes, layout, request, result.frame);
    if (status != CpiStatus.ok)
        return status;
    SolSeed[maxPdaSeeds][maxPdaSigners] seedDescriptors;
    SolSigner[maxPdaSigners] signers;
    foreach (size_t s; 0 .. request.signerCount)
    {
        ref const PdaSigner signer = request.signers[s];
        foreach (size_t i; 0 .. signer.count)
            seedDescriptors[s][i] = SolSeed(signer.seeds[i].ptr, signer.lengths[i]);
        ubyte[32] derived;
        if (sol_create_program_address(seedDescriptors[s].ptr, signer.count, layout.program.ptr, derived
                .ptr) != 0)
        {
            result.frame = Frame.init;
            return CpiStatus.derive;
        }
        const size_t key = result.frame.accounts[signer.accountIndex].keyOffset;
        if (!equalBytes(derived[], bytes[key .. key + 32]))
        {
            result.frame = Frame.init;
            return CpiStatus.derive;
        }
        signers[s] = SolSigner(seedDescriptors[s].ptr, signer.count);
    }
    SolAccountMeta[maxAccounts] metas;
    foreach (size_t i; 0 .. request.count)
    {
        ref const Binding binding = request.accounts[i];
        metas[i].key = bytes.ptr + result.frame.accounts[binding.index].keyOffset;
        metas[i].writable = cast(ubyte) binding.writable;
        metas[i].signer = cast(ubyte) binding.signer;
    }
    SolAccountInfo[maxAccounts] infos;
    size_t count;
    foreach (size_t i; 0 .. result.frame.count)
    {
        ref const AccountView a = result.frame.accounts[i];
        if (a.canonicalIndex != i)
            continue;
        ref SolAccountInfo info = infos[count++];
        info.key = bytes.ptr + a.keyOffset;
        info.lamports = bytes.ptr + a.lamportsOffset;
        info.length = a.dataLength;
        info.data = bytes.ptr + a.dataOffset;
        info.owner = bytes.ptr + a.ownerOffset;
        foreach (size_t j; 0 .. 8)
            info.rentEpoch |= cast(ulong) bytes[a.rentOffset + j] << (8 * j);
        info.signer = cast(ubyte) a.signer;
        info.writable = cast(ubyte) a.writable;
        info.executable = cast(ubyte) a.executable;
    }
    SolInstruction instruction;
    instruction.program = request.targetKey.ptr;
    instruction.accounts = metas.ptr;
    instruction.count = request.count;
    instruction.data = request.data.ptr;
    instruction.length = request.data.length;
    result.invoked = true;
    result.calleeCode = sol_invoke_signed_c(&instruction, infos.ptr, count, signers.ptr, request
            .signerCount);
    if (result.calleeCode != 0)
    {
        result.frame = Frame.init;
        return CpiStatus.calleeFailed;
    }
    if (refreshFrame(bytes, layout, result.frame) != DecodeStatus.ok)
        return CpiStatus.postLayout;
    return CpiStatus.ok;
}
