/// Authenticated readonly kernel job queries. Pure envelope/record checks precede
/// address and digest syscalls; return data is published only on complete success.
module aea.job_read;

import aea.bytes;
import aea.job_address;
import aea.job_hash;
import aea.job_record;
import aea.job_state;
import aea.loader;
import aea.slonad;

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) nothrow @nogc;

enum size_t jobStatusBytes = 74;

private struct JobAccount
{
    const(ubyte)[] program, key, data;
}

private bool readonlyJob(ref const AccountView account) @safe pure nothrow @nogc
{
    return !account.signer && !account.writable && !account.executable && account.canonicalIndex == 0;
}

private void accountValue(const(ubyte)[] bytes, ref const Frame frame,
        ref Result!JobAccount output) @safe pure nothrow @nogc
{
    ref const AccountView account = frame.accounts[0];
    const program = bytes[frame.programOffset .. frame.programOffset + 32];
    const owned = equalBytes(bytes[account.ownerOffset .. account.ownerOffset + 32], program);
    const value = JobAccount(program, bytes[account.keyOffset .. account.keyOffset + 32],
            bytes[account.dataOffset .. account.dataOffset + account.dataLength]);
    return readonlyJob(account) && owned ? ok(value, output) : fail(ErrKind.badState, JobStatus
            .authority, output);
}

private void loadAccount(const(ubyte)[] bytes, ref Result!JobAccount output) @safe pure nothrow @nogc
{
    Frame frame;
    const status = decodeFrame(bytes, EnvelopeProfile.standard, frame);
    switch (status)
    {
    case DecodeStatus.ok:
        return frame.count == 1 ? accountValue(bytes, frame, output) : fail(ErrKind.badState, JobStatus
                .shape, output);
    default:
        return fail(ErrKind.badState, cast(ulong) status, output);
    }
}

private bool boundRecord(ref const JobAccount account, ref const JobState state)
@safe pure nothrow @nogc
{
    return equalBytes(account.program, state.meta.program[])
        && equalBytes(account.key, state.meta.job[]);
}

private bool canonicalJob(ref const JobState state) @system nothrow @nogc
{
    ubyte[32] address;
    ubyte bump;
    return deriveJobAddress(state.meta.program, state.meta.customer, state.meta.nonce, address, bump)
        && equalBytes(address[], state.meta.job[]);
}

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

private ulong publishStatus(ref const JobState state) @system nothrow @nogc
{
    ubyte[jobStatusBytes] bytes;
    bytes[0] = state.meta.phase;
    bytes[1] = state.meta.reason;
    static foreach (i, field; ["revision", "price", "deliverBy", "completedSlot", "settledSlot"])
        put64(bytes[], 2 + i * 8, __traits(getMember, state.meta, field));
    copyBytes(state.meta.termsHash[], bytes[42 .. 74]);
    return sol_set_return_data(bytes.ptr, bytes.length);
}

private ulong publishResult(ref const JobState state) @system nothrow @nogc
{
    switch (state.meta.phase)
    {
    case JobPhase.earned:
    case JobPhase.paid:
        return sol_set_return_data(state.payload.result.ptr, state.payload.result.length);
    default:
        return JobStatus.phase;
    }
}

private ulong authenticatedReply(ref const JobState state, bool result) @system nothrow @nogc
{
    const status = verifyJobHashes(state);
    switch (status)
    {
    case JobStatus.ok:
        return result ? publishResult(state) : publishStatus(state);
    default:
        return status;
    }
}

private ulong readRecord(ref const JobAccount account, bool result) @system nothrow @nogc
{
    Result!JobState decoded;
    decodeJob(account.data, decoded);
    return decoded.match!((ref const SlonError error) => error.detail,
            (ref const JobState state) {
        return boundRecord(account, state) && canonicalJob(state)
            ? authenticatedReply(state, result) : cast(ulong) JobStatus.authority;
    });
}

/// Entry dispatch must validate the instruction envelope before calling. This
/// boundary re-decodes the full standard frame and accepts exactly one readonly
/// kernel-owned account. No signer or caller-supplied result is trusted.
ulong readJob(const(ubyte)[] bytes, bool result) @system nothrow @nogc
{
    Result!JobAccount account;
    loadAccount(bytes, account);
    return account.match!((ref const SlonError error) => error.detail,
            (ref const JobAccount value) => readRecord(value, result));
}
