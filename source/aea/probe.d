/// Accountless AEA description calls. Returned bytes are claims, not capabilities.
module aea.probe;

import aea.account_layout;
import aea.bytes;
import aea.cpi_abi : SolInstruction, SolAccountInfo, sol_invoke_signed_c, CpiStatus;
import aea.loader;
import aea.slonad;
import aea.state : allZero;

enum size_t probeReturnBytes = 1024;

enum ProbeStatus : ulong
{
    ok,
    shape = 720,
    target,
    empty,
    oversized,
    producer,
    clear,
}

enum ProbeMethod : ubyte
{
    list,
    detail,
}

/// The enclosing admission boundary supplies the committed candidate and loader.
/// A registry listing or returned descriptor cannot select these account roles.
struct ProbeRequest
{
    ubyte[32] program, owner;
    ubyte targetIndex;
    ProbeMethod method;
    ubyte opcode;
}

/// Owned inert call description; only prepareProbe constructs a valid value.
struct ProbeCall
{
private:
    ProbeRequest request;
    ubyte[9] wire;
    ubyte length;
}

struct ProbeReceipt
{
    ulong calleeCode;
    ushort length;
    bool invoked;
}

/// Only data[0 .. receipt.length] is a successful reply. On any failure the data
/// buffer is unchanged and length is zero; invoked/calleeCode describe transport
/// only. A failed CPI still requires the enclosing transaction to abort.
struct ProbeOutput
{
    ubyte[probeReturnBytes] data;
    ProbeReceipt receipt;
}

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;
extern (C) ulong sol_get_return_data(ubyte* data, ulong capacity, ubyte* program) nothrow @nogc;

/// Pure call construction. It performs no CPI, return-data read or state write.
void prepareProbe(scope ref const ProbeRequest request, ref Result!ProbeCall output)
@safe pure nothrow @nogc
{
    if (request.method > ProbeMethod.detail)
    {
        fail(ErrKind.badInstruction, ProbeStatus.shape, output);
        return;
    }
    if (request.targetIndex >= maxAccounts)
    {
        fail(ErrKind.badInstruction, ProbeStatus.target, output);
        return;
    }
    if (allZero(request.program[]) || allZero(request.owner[]))
    {
        fail(ErrKind.badInstruction, ProbeStatus.target, output);
        return;
    }
    ProbeCall call;
    call.request = request;
    ulong selector;
    final switch (request.method)
    {
    case ProbeMethod.list:
        if (request.opcode != 0)
        {
            fail(ErrKind.badInstruction, ProbeStatus.shape, output);
            return;
        }
        selector = 0xf36aea2738a2b315UL;
        call.length = 8;
        break;
    case ProbeMethod.detail:
        selector = 0xf3ffb0ee861dbad8UL;
        call.length = 9;
        call.wire[8] = request.opcode;
        break;
    }
    static foreach (i; 0 .. 8)
        call.wire[i] = cast(ubyte)(selector >> (8 * i));
    ok(call, output);
}

private bool authenticatedTarget(const(ubyte)[] bytes, ref const Frame frame,
        ref const ProbeRequest request) @safe pure nothrow @nogc
{
    Binding target;
    target.index = request.targetIndex;
    target.key = request.program;
    target.owner = request.owner;
    target.executable = true;
    if (checkBinding(bytes, frame, target) != DecodeStatus.ok)
        return false;
    ref const AccountView account = frame.accounts[target.index];
    if (account.canonicalIndex != target.index || account.writable)
        return false;
    return !account.signer;
}

/// Supply only the executable account to the runtime. No parent treasury,
/// authority, discovery or other account is included, even as an AccountInfo.
private ulong callTarget(ubyte[] bytes, ref const Frame frame, ref const ProbeCall call)
@system nothrow @nogc
{
    ref const AccountView account = frame.accounts[call.request.targetIndex];
    SolAccountInfo info;
    info.key = bytes.ptr + account.keyOffset;
    info.lamports = bytes.ptr + account.lamportsOffset;
    info.length = account.dataLength;
    info.data = bytes.ptr + account.dataOffset;
    info.owner = bytes.ptr + account.ownerOffset;
    static foreach (i; 0 .. 8)
        info.rentEpoch |= cast(ulong) bytes[account.rentOffset + i] << (8 * i);
    info.executable = 1;
    SolInstruction instruction;
    instruction.program = call.request.program.ptr;
    instruction.data = call.wire.ptr;
    instruction.length = call.length;
    return sol_invoke_signed_c(&instruction, &info, 1, null, 0);
}

private ProbeStatus captureReply(ref const ubyte[32] target, ref ProbeOutput output)
@system nothrow @nogc
{
    // The syscall fills exactly min(capacity, returned length) bytes. An empty
    // or invalid reply never exposes this uninitialized staging buffer.
    ubyte[probeReturnBytes] staged = void;
    ubyte[32] producer;
    const length = sol_get_return_data(staged.ptr, staged.length, producer.ptr);
    if (length == 0)
        return ProbeStatus.empty;
    if (length > probeReturnBytes)
        return ProbeStatus.oversized;
    if (!equalBytes(target[], producer[]))
        return ProbeStatus.producer;
    copyBytes(staged[0 .. cast(size_t) length], output.data[]);
    output.receipt.length = cast(ushort) length;
    return ProbeStatus.ok;
}

/// Interpret a validated call with no account metas or signer seeds. This does
/// not parse, admit, price or trust a descriptor, consume a discovery candidate,
/// persist a probe attempt, or prove executable immutability. Those boundaries
/// must wrap this adapter before a public ProbeCapability instruction is enabled.
ulong interpretProbe(ubyte[] bytes, ref const AccountLayout layout, ref const ProbeCall call,
        ref ProbeOutput output) @system nothrow @nogc
{
    output.receipt = ProbeReceipt.init;
    if (call.length != 8 && call.length != 9)
        return ProbeStatus.shape;
    if (equalBytes(call.request.program[], layout.program[]))
        return ProbeStatus.target;
    Frame frame;
    if (refreshFrame(bytes, layout, frame) != DecodeStatus.ok)
        return CpiStatus.layout;
    if (!authenticatedTarget(bytes, frame, call.request))
        return ProbeStatus.target;
    // A producer check alone cannot reject an older reply by the same target.
    if (sol_set_return_data(null, 0) != 0)
        return ProbeStatus.clear;
    output.receipt.invoked = true;
    output.receipt.calleeCode = callTarget(bytes, frame, call);
    if (output.receipt.calleeCode != 0)
        return CpiStatus.calleeFailed;
    if (refreshFrame(bytes, layout, frame) != DecodeStatus.ok)
        return CpiStatus.postLayout;
    if (!authenticatedTarget(bytes, frame, call.request))
        return ProbeStatus.target;
    return captureReply(call.request.program, output);
}
