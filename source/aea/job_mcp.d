/// Accountless discovery for the job kernel's public read operations.
/// Pure selection produces a publication plan; only describe performs a syscall.
module aea.job_mcp;

public import aea.mcp : toolsList, toolsDetail, mcpMalformed, mcpUnknown,
    mcpAccounts, mcpReturn, nameSelector, selector;
import aea.slonad : Result, SlonError, ErrKind, ok, fail, match, pipeline, require;

enum ubyte[] toolOpcodes = [8, 9];
enum string[] toolNames = ["job_status", "job_result"];
private enum root = `{"v":"2024-11-05","name":"aea_job_v1","fee":"0",`;

template indexDocument()
{
    enum indexDocument = root ~ `"detail":"tools/detail","tools":[` ~
        `{"n":"job_status","d":"08"},{"n":"job_result","d":"09"}]}`;
}

template detailDocument(ubyte opcode)
{
    static if (opcode == 8)
        enum detailDocument = root ~ `"tools":[{"n":"job_status","d":"08",` ~
            `"desc":"Read authenticated job status. No instruction parameters. ` ~
            `Returns 74 packed bytes in declared order; integers are little-endian. ` ~
            `terms_hash is an opaque bytes32 digest represented as pubkey, not an account address.",` ~
            `"ret":"phase:u8,reason:u8,revision:u64,price:u64,deliver_by:u64,` ~
            `completed_slot:u64,settled_slot:u64,terms_hash:pubkey","p":{"job_r":"pubkey"}}]}`;
    else static if (opcode == 9)
        enum detailDocument = root ~ `"tools":[{"n":"job_result","d":"09",` ~
            `"desc":"Read authenticated job result. No instruction parameters. ` ~
            `Returns 67..347 raw bytes; requires a bounded result adapter outside the fixed return-type vocabulary. ` ~
            `The return layout is undeclared. Consult the kernel result ABI before decoding.",` ~
            `"p":{"job_r":"pubkey"}}]}`;
    else
        enum detailDocument = "";
}

static assert(indexDocument!().length <= 1024);
static foreach (i, name; toolNames)
{
    static assert(detailDocument!(toolOpcodes[i]).length <= 1024);
    static assert(nameSelector(name) != toolsList && nameSelector(name) != toolsDetail);
}
static assert(nameSelector("job_status") != nameSelector("job_result"));

@safe pure nothrow @nogc
{
    /// The first wire byte is opaque after FNV normalization. Consumers dispatch
    /// on opcode and read payload from wire[1..$], preserving wallet ABI offsets.
    struct CommandView
    {
        const(ubyte)[] wire;
        ubyte opcode;
        ubyte variant;
    }

    private struct CommandInput
    {
        const(ubyte)[] instruction;
    }

    private bool commandPresent(ref const CommandInput input)
    {
        return input.instruction.length != 0;
    }

    private void normalizedCommand(ref const CommandInput input, ref Result!CommandView output)
    {
        switch (selector(input.instruction))
        {
        case nameSelector("job_status"):
            const status = CommandView(input.instruction[7 .. $], 8, 8);
            return ok(status, output);
        case nameSelector("job_result"):
            const result = CommandView(input.instruction[7 .. $], 9, 9);
            return ok(result, output);
        default:
            const wallet = CommandView(input.instruction, input.instruction[0], input.instruction[0]);
            return ok(wallet, output);
        }
    }

    bool commandView(const(ubyte)[] instruction, ref CommandView output)
    {
        const input = CommandInput(instruction);
        Result!CommandView selected;
        pipeline!(require!(commandPresent, mcpMalformed), normalizedCommand)(input, selected);
        return selected.match!((ref const SlonError error) { output = CommandView.init; return false; }, (
                ref const CommandView command) { output = command; return true; });
    }

    private enum Publication : ubyte
    {
        index,
        status,
        result,
    }

    private struct DescriptionInput
    {
        const(ubyte)[] instruction;
        size_t accounts;
    }

    private bool accountless(ref const DescriptionInput input)
    {
        return input.accounts == 0;
    }

    private bool detailShape(ref const DescriptionInput input)
    {
        return input.instruction.length == 9;
    }

    private void selectedPublication(Publication selected, ref Result!Publication output)
    {
        ok(selected, output);
    }

    private void detailSelection(ref const DescriptionInput input, ref Result!Publication output)
    {
        switch (input.instruction[8])
        {
        case 8:
            return selectedPublication(Publication.status, output);
        case 9:
            return selectedPublication(Publication.result, output);
        default:
            return fail(ErrKind.badInstruction, mcpUnknown, output);
        }
    }

    private void descriptionSelection(ref const DescriptionInput input, ref Result!Publication output)
    {
        switch (selector(input.instruction))
        {
        case toolsList:
            return input.instruction.length == 8 ? selectedPublication(Publication.index, output)
                : fail(
                        ErrKind.badInstruction, mcpMalformed, output);
        case toolsDetail:
            return pipeline!(require!(detailShape, mcpMalformed), detailSelection)(input, output);
        default:
            return fail(ErrKind.badInstruction, mcpMalformed, output);
        }
    }
}

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) @system nothrow @nogc;

private ulong publish(string document)() @system nothrow @nogc
{
    ubyte[document.length] bytes = void;
    static foreach (i, ch; document)
        bytes[i] = ch;
    return sol_set_return_data(bytes.ptr, bytes.length) == 0 ? 0 : mcpReturn;
}

private ulong publishSelection(ref const Publication selected) @system nothrow @nogc
{
    switch (selected)
    {
    case Publication.index:
        return publish!(indexDocument!())();
    case Publication.status:
        return publish!(detailDocument!8)();
    case Publication.result:
        return publish!(detailDocument!9)();
    default:
        return mcpUnknown;
    }
}

/// Exact selectors only: tools/list is eight bytes, tools/detail nine. Every
/// rejection precedes publication, including any supplied account metas.
ulong describe(const(ubyte)[] instruction, size_t accounts) @system nothrow @nogc
{
    const input = DescriptionInput(instruction, accounts);
    Result!Publication planned;
    pipeline!(require!(accountless, mcpAccounts), descriptionSelection)(input, planned);
    return planned.match!((ref const SlonError error) => error.detail, publishSelection);
}
