/// Bounded test interpreter for the explicitly supported SBF v0 subset.
/// This is a test tool, not Slonana's runtime or an independent chain verifier.
module host.vm;
import host.elf;
import std.exception : enforce;
import std.conv : to;

enum ulong programBase = 0x100000000UL, stackBase = 0x200000000UL, inputBase = 0x400000000UL;
struct VmResult
{
    ulong status, instructions;
    ubyte[] output, input;
    size_t calls;
}

struct SavedFrame
{
    ulong[4] saved;
    size_t pc;
}

alias MemoryAccess = ubyte[]delegate(ulong, size_t, bool);
alias SyscallHook = ulong delegate(string, const(ulong)[], MemoryAccess);

private size_t memoryWidth(ubyte opcode) pure nothrow @safe @nogc
{
    switch (opcode & 0x18)
    {
    case 0:
        return 4;
    case 8:
        return 2;
    case 16:
        return 1;
    default:
        return 8;
    }
}

private ulong aluResult(ulong value, bool wide, ubyte operation) pure nothrow @safe @nogc
{
    if (wide || operation == 0xd0)
        return value;
    // SBF v0 sign-extends add, subtract and multiply32. Other ALU32
    // operations zero-extend. Endian64 retains all bits.
    switch (operation)
    {
    case 0x00:
    case 0x10:
    case 0x20:
        return cast(ulong) cast(long) cast(int) value;
    default:
        return cast(uint) value;
    }
}

VmResult execute(ref ElfImage image, const(ubyte)[] input, bool writable, ubyte fill,
        ulong budget = 200_000, SyscallHook hook = null)
{
    auto data = input.dup;
    auto stack = new ubyte[64 * 4096];
    stack[] = fill;
    auto code = image.data(image.text);
    ulong[11] r;
    r[1] = inputBase;
    r[10] = stackBase + 4096;
    SavedFrame[] frames;
    VmResult result;
    ubyte[] range(ulong address, size_t size, bool store)
    {
        if (address >= inputBase && address - inputBase <= data.length && size <= data.length - (address - inputBase))
        {
            enforce(!store || writable, "write to readonly input");
            return data[cast(size_t)(address - inputBase) .. cast(size_t)(address - inputBase) + size];
        }
        if (address >= stackBase && address - stackBase < 64 * 8192)
        {
            const offset = address - stackBase, page = offset / 8192, within = offset % 8192;
            enforce(within < 4096 && size <= 4096 - within, "stack gap access");
            const at = cast(size_t)(page * 4096 + within);
            return stack[at .. at + size];
        }
        throw new Exception("unmapped VM address " ~ to!string(address));
    }

    void target(size_t pc)
    {
        enforce(pc < code.length && pc % 8 == 0 && image.starts[pc / 8], "invalid instruction target");
    }

    size_t pc = image.entry;
    while (true)
    {
        enforce(result.instructions++ < budget, "instruction budget exhausted");
        target(pc);
        const op = code[pc], dst = code[pc + 1] & 15, src = code[pc + 1] >> 4;
        enforce(dst <= 10 && src <= 10, "invalid register");
        const off = cast(short) readLE(code, pc + 2, 2), imm = cast(int) readLE(code, pc + 4, 4);
        const cls = op & 7, operation = op & 0xf0;
        size_t next = pc + 8;
        switch (cls)
        {
        case 0:
            {
                enforce(op == 0x18, "unsupported wide load");
                enforce(dst != 10, "write to frame pointer");
                r[dst] = readLE(code, pc + 4, 4) | (readLE(code, pc + 12, 4) << 32);
                next += 8;
                break;
            }
        case 1:
        case 2:
        case 3:
            {
                enforce((op & 0xe0) == 0x60, "unsupported memory operation");
                const size = memoryWidth(op);
                const address = r[cls == 1 ? src : dst] + cast(ulong) cast(long) off;
                auto memory = range(address, size, cls != 1);
                if (cls == 1)
                {
                    enforce(dst != 10, "write to frame pointer");
                    r[dst] = readLE(memory, 0, size);
                }
                else
                    writeLE(memory, 0, cls == 2 ? cast(ulong) cast(long) imm : r[src], size);
                break;
            }
        case 4:
        case 7:
            {
                enforce(dst != 10, "write to frame pointer");
                const wide = cls == 7;
                ulong a = wide ? r[dst] : cast(uint) r[dst], b = (op & 8) ? r[src] : cast(ulong) cast(
                        long) imm;
                if (!wide)
                    b = cast(uint) b;
                ulong value;
                switch (operation)
                {
                case 0x00:
                    value = a + b;
                    break;
                case 0x10:
                    value = a - b;
                    break;
                case 0x20:
                    value = a * b;
                    break;
                case 0x30:
                    enforce(b != 0, "division by zero");
                    value = a / b;
                    break;
                case 0x40:
                    value = a | b;
                    break;
                case 0x50:
                    value = a & b;
                    break;
                case 0x60:
                    value = a << (b & (wide ? 63 : 31));
                    break;
                case 0x70:
                    value = a >> (b & (wide ? 63 : 31));
                    break;
                case 0x80:
                    enforce(!(op & 8), "invalid negation");
                    value = 0 - a;
                    break;
                case 0x90:
                    enforce(b != 0, "modulo by zero");
                    value = a % b;
                    break;
                case 0xa0:
                    value = a ^ b;
                    break;
                case 0xb0:
                    value = b;
                    break;
                case 0xc0:
                    value = wide ? cast(ulong)(cast(long) a >> (b & 63)) : cast(uint)(cast(int) a >> (
                            b & 31));
                    break;
                case 0xd0:
                    enforce(!wide && (imm == 16 || imm == 32 || imm == 64), "invalid endian conversion");
                    value = r[dst];
                    if (op & 8)
                    {
                        value = 0;
                        foreach (i; 0 .. imm / 8)
                            value = (value << 8) | ((r[dst] >> (8 * i)) & 255);
                    }
                    else if (imm < 64)
                        value &= (1UL << imm) - 1;
                    break;
                default:
                    throw new Exception("unsupported ALU opcode");
                }
                r[dst] = aluResult(value, wide, cast(ubyte) operation);
                break;
            }
        case 5:
            {
                if (op == 0x85)
                {
                    if (auto name = pc in image.syscalls)
                    {
                        if (*name == "sol_set_return_data")
                        {
                            enforce(r[2] <= 1024 && result.calls == 0, "unexpected return data");
                            result.output = range(r[1], cast(size_t) r[2], false).dup;
                            result.calls++;
                            r[0] = 0;
                        }
                        else
                        {
                            enforce(hook !is null, "unregistered test syscall");
                            r[0] = hook(*name, r[1 .. 6], &range);
                        }
                    }
                    else
                    {
                        enforce(src == 1 && frames.length < 63, "unsupported call or depth");
                        SavedFrame saved;
                        saved.saved[] = r[6 .. 10];
                        saved.pc = next;
                        frames ~= saved;
                        r[10] += 8192;
                        next = cast(size_t)(cast(long) next + cast(long) imm * 8);
                        target(next);
                    }
                }
                else if (op == 0x95)
                {
                    if (!frames.length)
                    {
                        result.status = r[0];
                        result.input = data;
                        return result;
                    }
                    const saved = frames[$ - 1];
                    frames.length--;
                    r[6 .. 10] = saved.saved[];
                    r[10] -= 8192;
                    next = saved.pc;
                }
                else
                {
                    const a = r[dst], b = (op & 8) ? r[src] : cast(ulong) cast(long) imm;
                    bool jump;
                    switch (operation)
                    {
                    case 0x00:
                        enforce(op == 0x05, "invalid unconditional jump");
                        jump = true;
                        break;
                    case 0x10:
                        jump = a == b;
                        break;
                    case 0x20:
                        jump = a > b;
                        break;
                    case 0x30:
                        jump = a >= b;
                        break;
                    case 0x40:
                        jump = (a & b) != 0;
                        break;
                    case 0x50:
                        jump = a != b;
                        break;
                    case 0x60:
                        jump = cast(long) a > cast(long) b;
                        break;
                    case 0x70:
                        jump = cast(long) a >= cast(long) b;
                        break;
                    case 0xa0:
                        jump = a < b;
                        break;
                    case 0xb0:
                        jump = a <= b;
                        break;
                    case 0xc0:
                        jump = cast(long) a < cast(long) b;
                        break;
                    case 0xd0:
                        jump = cast(long) a <= cast(long) b;
                        break;
                    default:
                        throw new Exception("unsupported jump opcode");
                    }
                    if (jump)
                        next = cast(size_t)(cast(long) next + cast(long) off * 8);
                }
                break;
            }
        default:
            throw new Exception("unsupported SBF opcode " ~ to!string(op));
        }
        pc = next;
    }
}
