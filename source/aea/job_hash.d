/// Commitments for the fixed kernel profile. Digest checks do not authenticate
/// account ownership, current balances, a signer or a canonical job PDA.
module aea.job_hash;

import aea.bytes;
import aea.hashing;
import aea.job_state;
import aea.job_record;

private void put64(ubyte[] bytes, size_t at, ulong value) @safe pure nothrow @nogc
{
    static foreach (i; 0 .. 8)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

bool jobContentHash(bool result, const(ubyte)[] bytes, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[16] domain;
    if (result)
    {
        static foreach (i, ch; "AEA-K1-OUTPUT1")
            domain[i] = ch;
    }
    else
    {
        static foreach (i, ch; "AEA-K1-INPUT1")
            domain[i] = ch;
    }
    const parts = HashInput(domain[], bytes, null);
    return hashParts(parts, output);
}

/// SHA256(domain16 || program/job/customer/worker/beneficiary/refund/payer keys
/// || nonce/price/created/acceptBy/deliverBy/floor/opening/debit LE64 || inputHash).
/// Mutable lifecycle fields are deliberately excluded; original terms survive
/// acceptance, settlement and any later surplus return.
bool jobTermsHash(ref const JobMeta state, ref ubyte[32] output) @system nothrow @nogc
{
    ubyte[304] prefix;
    static foreach (i, ch; "AEA-K1-TERMS1")
        prefix[i] = ch;
    static foreach (i, name; [
        "program", "job", "customer", "worker", "beneficiary", "refund", "payer"
    ])
        copyBytes(__traits(getMember, state, name)[], prefix[16 + i * 32 .. 48 + i * 32]);
    static foreach (i, name; [
        "nonce", "price", "createdSlot", "acceptBy", "deliverBy", "storageFloor",
        "openingBalance", "fundingDebit"
    ])
        put64(prefix[], 240 + i * 8, __traits(getMember, state, name));
    const parts = HashInput(prefix[], state.inputHash[], null);
    return hashParts(parts, output);
}

JobStatus verifyJobHashes(ref const JobState state) @system nothrow @nogc
{
    ubyte[32] inputHash, termsHash, outputHash;
    if (!jobContentHash(false, state.payload.input, inputHash))
        return JobStatus.hash;
    if (!equalBytes(inputHash[], state.meta.inputHash[]))
        return JobStatus.terms;
    if (!jobTermsHash(state.meta, termsHash))
        return JobStatus.hash;
    if (!equalBytes(termsHash[], state.meta.termsHash[]))
        return JobStatus.terms;
    if (state.meta.outputLength == 0)
        return JobStatus.ok;
    if (!jobContentHash(true, state.payload.result, outputHash))
        return JobStatus.hash;
    return equalBytes(outputHash[], state.meta.outputHash[]) ? JobStatus.ok : JobStatus.terms;
}
