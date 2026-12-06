/// Canonical kernel job address. The runtime performs the curve/bump search.
module aea.job_address;

import aea.cpi_abi : SolSeed;

extern (C) ulong sol_try_find_program_address(const(SolSeed)* seeds, ulong count,
        const(ubyte)* program, ubyte* address, ubyte* bump) nothrow @nogc;

/// Seed bytes are domain16 || customer32 || nonceLE8. Only a successful syscall
/// publishes the address and canonical bump to the caller.
bool deriveJobAddress(ref const ubyte[32] program, ref const ubyte[32] customer,
        ulong nonce, ref ubyte[32] address, ref ubyte bump) @system nothrow @nogc
{
    ubyte[16] domain;
    static foreach (i, ch; "aea-k1-job")
        domain[i] = ch;
    ubyte[8] sequence;
    static foreach (i; 0 .. 8)
        sequence[i] = cast(ubyte)(nonce >> (8 * i));
    const SolSeed[3] seeds = [
        SolSeed(domain.ptr, domain.length), SolSeed(customer.ptr, customer.length),
        SolSeed(sequence.ptr, sequence.length)
    ];
    ubyte[32] staged;
    ubyte stagedBump;
    switch (sol_try_find_program_address(seeds.ptr, seeds.length, program.ptr, staged.ptr, &stagedBump))
    {
    case 0:
        address = staged;
        bump = stagedBump;
        return true;
    default:
        return false;
    }
}
