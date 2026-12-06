module cpi_test;
import aea.cpi;
import aea.loader;
import aea.account_layout;
import host.elf : little, writeLE;
import std.stdio : writeln;

private uint calls, derivations, mode;
extern (C) ulong sol_create_program_address(const(SolSeed)* seeds, ulong count, const(ubyte)* program,
        ubyte* output) nothrow @nogc
{
    ++derivations;
    assert(count == 2 && seeds[0].length == 3 && seeds[1].length == 1);
    const bool second = mode == 7 && derivations == 2;
    assert(seeds[0].data[0] == (second ? 21 : 11) && seeds[0].data[2] == (second ? 23 : 13)
            && seeds[1].data[0] == (second ? 253 : 254));
    foreach (i; 0 .. 32)
    {
        assert(program[i] == 42);
        output[i] = cast(ubyte)(mode == 5 ? 8 : second ? 3 : 1);
    }
    return mode == 6 ? 1 : 0;
}

extern (C) ulong sol_invoke_signed_c(const(SolInstruction)* ix, SolAccountInfo* infos, ulong count,
        const(SolSigner)* signers, ulong signerCount) nothrow @nogc
{
    ++calls;
    checkInvocation(ix, infos, count, signers, signerCount);
    if (mode == 1)
    {
        foreach (i; 0 .. 19)
            infos[0].data[i] = cast(ubyte) i;
        foreach (i; 0 .. 8)
            (infos[0].data - 8)[i] = cast(ubyte)(19UL >> (8 * i));
        // A runtime may update SolAccountInfo.length as well, but the adapter
        // deliberately refreshes the authoritative length in serialized input.
        infos[0].length = 19;
    }
    if (mode == 3)
        (cast(ubyte*) infos[0].key)[0] ^= 1;
    if (mode == 4)
        (infos[0].data - 86)[0] = 0; // original writable flag
    return mode == 2 ? 77 : 0;
}

ubyte[] record(ubyte key, ubyte owner, size_t size, ubyte flags)
{
    auto b = new ubyte[96 + size + 10_240 + (8 - size % 8) % 8];
    b[0] = 255;
    b[1] = flags & 1;
    b[2] = (flags >> 1) & 1;
    b[3] = (flags >> 2) & 1;
    b[8 .. 40] = key;
    b[40 .. 72] = owner;
    writeLE(b, 72, 500, 8);
    writeLE(b, 80, size, 8);
    return b;
}

int main()
{
    auto bytes = little(4) ~ record(1, 0, 7, 2) ~ record(2, 9, 0, 4) ~ record(3, 42, 9,
            2) ~ little(0) ~ little(0) ~ new ubyte[32];
    bytes[$ - 32 .. $] = 42;
    AccountLayout layout;
    assert(captureLayout(bytes, EnvelopeProfile.standard, layout) == DecodeStatus.ok);
    CpiRequest req;
    req.targetIndex = 1;
    req.targetKey[] = 2;
    req.targetOwner[] = 9;
    req.count = 1;
    req.accounts[0].index = 0;
    req.accounts[0].key[] = 1;
    req.accounts[0].writable = true;
    req.accounts[0].signer = true;
    req.data = cast(const(ubyte)[])[7, 9];
    req.signerCount = 1;
    req.signers[0].accountIndex = 0;
    req.signers[0].count = 2;
    req.signers[0].lengths[0] = 3;
    req.signers[0].lengths[1] = 1;
    req.signers[0].seeds[0][0 .. 3] = cast(ubyte[])[11, 12, 13];
    req.signers[0].seeds[1][0] = 254;
    CpiResult result;
    size_t cases;
    foreach (m; 0 .. 7)
    {
        auto input = bytes.dup;
        calls = 0;
        derivations = 0;
        mode = m;
        const status = invoke(input, layout, req, result);
        assert(derivations == 1);
        if (m < 2)
        {
            assert(status == CpiStatus.ok && calls == 1 && result.invoked);
            assert(result.frame.accounts[0].dataLength == (m == 1 ? 19 : 7));
            assert(result.frame.accounts[3].dataLength == (m == 1 ? 19 : 7));
        }
        else if (m == 2)
            assert(status == CpiStatus.calleeFailed && calls == 1 && result.calleeCode == 77
                    && result.frame == Frame.init);
        else if (m < 5)
            assert(status == CpiStatus.postLayout && calls == 1 && result.frame == Frame.init);
        else
            assert(status == CpiStatus.derive && calls == 0 && !result.invoked && result.frame == Frame
                    .init);
        cases++;
    }
    cases += rejectedRequests(bytes, layout, req);
    foreach (m; 7 .. 10)
    {
        auto input = bytes.dup;
        auto changed = req;
        AccountLayout local = layout;
        calls = 0;
        derivations = 0;
        mode = m;
        if (m == 7)
        {
            changed.count = 2;
            changed.accounts[1] = changed.accounts[0];
            changed.accounts[1].index = 2;
            changed.accounts[1].key[] = 3;
            changed.accounts[1].owner[] = 42;
            changed.signerCount = 2;
            changed.signers[1] = changed.signers[0];
            changed.signers[1].accountIndex = 2;
            changed.signers[1].seeds[0][0 .. 3] = cast(ubyte[])[21, 22, 23];
            changed.signers[1].seeds[1][0] = 253;
        }
        else
        {
            changed.signerCount = 0;
            if (m == 8)
            {
                input[9] = 1;
                assert(captureLayout(input, EnvelopeProfile.standard, local) == DecodeStatus.ok);
            }
            else
            {
                changed.accounts[0].signer = false;
                changed.accounts[0].writable = false;
            }
        }
        auto before = input.dup;
        assert(invoke(input, local, changed, result) == CpiStatus.ok && calls == 1 && result.invoked);
        assert(derivations == (m == 7 ? 2 : 0) && input == before);
        cases++;
    }
    Frame frame;
    auto native = req;
    native.targetIndex = nativeTarget;
    native.targetKey[] = 0;
    assert(preflight(bytes, layout, native, frame) == CpiStatus.ok);
    writeln("PASS ", cases,
            " CPI cases; C layouts, seed descriptors, exact bindings, " ~
            "permission rejection and post-CPI refresh");
    writeln("Native syscalls are ABI-checking test doubles; no runtime authorization or PDA cryptography is claimed.");
    return 0;
}

private void checkInvocation(const(SolInstruction)* ix, SolAccountInfo* infos, ulong count,
        const(SolSigner)* signers, ulong signerCount) nothrow @nogc
{
    assert(ix.count == (mode == 7 ? 2 : 1) && ix.length == 2 && ix.data[0] == 7 && ix.data[1] == 9);
    foreach (i; 0 .. 32)
    {
        assert(ix.program[i] == 2);
        assert(ix.accounts[0].key[i] == 1);
    }
    assert(ix.accounts[0].signer == (mode == 9 ? 0 : 1) && ix.accounts[0].writable == (mode == 9 ? 0 : 1));
    assert(count == 3 && signerCount == (mode >= 8 ? 0 : mode == 7 ? 2 : 1));
    if (signerCount)
        assert(signers[0].count == 2);
    if (mode == 7)
    {
        assert(signers[1].count == 2 && ix.accounts[1].signer == 1 && ix.accounts[1].writable == 1);
        foreach (i; 0 .. 32)
            assert(ix.accounts[1].key[i] == 3);
    }
    assert(infos[0].length == 7 && infos[0].writable == 1 && infos[0].signer == (mode == 8 ? 1 : 0));
    assert(infos[1].executable == 1 && infos[1].writable == 0 && infos[2].length == 9);
    assert(infos[0].lamports == infos[0].data - 16 && infos[0].owner == infos[0].data - 48);
    foreach (i; 0 .. 6)
        assert(ix.accounts[0].padding[i] == 0);
}

private size_t rejectedRequests(ubyte[] bytes, ref const AccountLayout layout, ref const CpiRequest req)
{
    CpiResult result;
    size_t cases;
    foreach (variant; 0 .. 14)
    {
        CpiRequest changed = req;
        CpiStatus expected;
        switch (variant)
        {
        case 0:
            changed.count = 10;
            expected = CpiStatus.invalid;
            break;
        case 1:
            changed.signerCount = 3;
            expected = CpiStatus.invalid;
            break;
        case 2:
            changed.targetIndex = nativeTarget;
            expected = CpiStatus.target;
            break;
        case 3:
            changed.targetOwner[31] ^= 1;
            expected = CpiStatus.target;
            break;
        case 4:
            changed.targetKey[31] ^= 1;
            expected = CpiStatus.target;
            break;
        case 5:
            changed.accounts[0].owner[0] ^= 1;
            expected = CpiStatus.binding;
            break;
        case 6:
            changed.accounts[0].key[0] ^= 1;
            expected = CpiStatus.binding;
            break;
        case 7:
            changed.signerCount = 0;
            expected = CpiStatus.privilege;
            break;
        case 8:
            changed.signers[0].count = 0;
            expected = CpiStatus.seeds;
            break;
        case 9:
            changed.signers[0].count = 5;
            expected = CpiStatus.seeds;
            break;
        case 10:
            changed.signers[0].lengths[0] = 33;
            expected = CpiStatus.seeds;
            break;
        case 11:
            changed.signers[0].accountIndex = 8;
            expected = CpiStatus.seeds;
            break;
        case 12:
            changed.count = 2;
            changed.accounts[1] = changed.accounts[0];
            changed.accounts[1].index = 3;
            expected = CpiStatus.aliasing;
            break;
        case 13:
            changed.signerCount = 2;
            changed.signers[1] = changed.signers[0];
            expected = CpiStatus.aliasing;
            break;
        default:
            assert(0);
        }
        auto input = bytes.dup;
        calls = 0;
        derivations = 0;
        mode = 0;
        assert(invoke(input, layout, changed, result) == expected);
        assert(calls == 0 && derivations == 0 && !result.invoked);
        assert(input == bytes && result.frame == Frame.init);
        cases++;
    }
    return cases;
}
