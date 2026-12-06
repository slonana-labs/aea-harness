/// Complete catalog for the funded job interpreter. The read-only checkpoint
/// keeps its own catalog until the entrypoint explicitly selects this release.
module aea.job_paid_mcp;

import readMcp = aea.job_mcp;
public import aea.job_mcp : toolsList, toolsDetail, mcpMalformed, mcpUnknown,
    mcpAccounts, mcpReturn, nameSelector, selector;
import aea.slonad : Result, SlonError, ErrKind, ok, fail, match, pipeline, require;

alias CommandView = readMcp.CommandView;
enum string[] mutationNames = [
    "job_offer", "job_accept", "job_submit", "job_pay", "job_expire", "job_cancel", "job_fail",
    "job_sweep"
];
enum ubyte[] mutationOpcodes = [0, 1, 2, 3, 4, 5, 6, 7];
enum string[] toolNames = readMcp.toolNames ~ mutationNames;
enum ubyte[] toolOpcodes = readMcp.toolOpcodes ~ mutationOpcodes;

private enum root = `{"v":"2024-11-05","name":"aea_job_v1","fee":"0",`;
private enum framing = `"version":"u8","payload_length":"u16",`;
private enum commitment = framing ~ `"revision":"u64","terms_hash":"pubkey"`;
private enum transitionDescription = "v=1; payload_length=40. Integers are little-endian; " ~
    "terms_hash is an opaque bytes32 digest. No return bytes. Requires an authorized mutation adapter. ";

private enum hexOpcode(ubyte opcode) = "0" ~ "0123456789abcdef"[opcode .. opcode + 1];

private template fields(ubyte opcode)
{
    static if (opcode == 0)
        enum fields = `"job_w":"pubkey","customer_s":"pubkey","payer_sw":"pubkey",` ~
            `"kernel_r":"pubkey","programdata_r":"pubkey","system_r":"pubkey",` ~
            framing ~ `"payload":"bytes"`;
    else static if (opcode == 1)
        enum fields = `"job_w":"pubkey","worker_s":"pubkey",` ~ commitment;
    else static if (opcode == 2)
        enum fields = `"job_w":"pubkey",` ~ commitment ~ `,"result_length":"u16","result":"bytes"`;
    else static if (opcode == 3)
        enum fields = `"job_w":"pubkey","beneficiary_w":"pubkey",` ~ commitment;
    else static if (opcode == 4 || opcode == 7)
        enum fields = `"job_w":"pubkey","refund_w":"pubkey",` ~ commitment;
    else static if (opcode == 5)
        enum fields = `"job_w":"pubkey","refund_w":"pubkey","customer_s":"pubkey",` ~ commitment;
    else static if (opcode == 6)
        enum fields = `"job_w":"pubkey","refund_w":"pubkey","worker_s":"pubkey",` ~ commitment;
}

private template description(ubyte opcode)
{
    static if (opcode == 0)
        enum description = "Fund canonical job escrow. v=1; LE integers; payload_length=146+input_length. " ~
            "Raw payload order: nonce,price,accept_by,deliver_by,maximum_rent,maximum_debit (six u64), " ~
            "worker,beneficiary,refund (three bytes32), input_length:u16, input. " ~
            "Input is 43..323 bytes: version=1:u8,unit=0..1:u8,count=1..8:u8, " ~
            "count records of id:bytes32,value:u64. input_length=3+40*count. " ~
            "Customer and payer may alias; distinct customer may also be writable. system_r is executable System. " ~
            "Kernel must be immutable upgradeable deployment; Clock slot after deployment. " ~
            "Fee zero excludes escrow price/rent debit. No return bytes. " ~
            "Raw bytes require a mutation adapter.";
    else static if (opcode == 1)
        enum description = transitionDescription ~
            "Designated worker signs acceptance before accept_by; it may also be writable. " ~
            "Signer may be a controller PDA via CPI.";
    else static if (opcode == 2)
        enum description = "Permissionless submission of the exact deterministic result before deliver_by. " ~
            "v=1; LE integers; payload_length=42+result_length. terms_hash is an opaque bytes32 digest. " ~
            "Result is 67..347 bytes: version=1:u8,unit:u8,count=1..8:u8, sorted id:bytes32,value:u64 records, " ~
            "then sum,min,max:u64; result_length=27+40*count. No return bytes. " ~
            "Requires a bounded mutation adapter; bytes is outside fixed typed admission.";
    else static if (opcode == 3)
        enum description = transitionDescription ~
            "Permissionless payment of earned price to the recorded beneficiary. Receiver must differ from job.";
    else static if (opcode == 4)
        enum description = transitionDescription ~
            "Permissionless refund at accept_by for an unaccepted offer or deliver_by for an accepted job. " ~
            "Only the recorded refund account receives principal; receiver must differ from job.";
    else static if (opcode == 5)
        enum description = transitionDescription ~
            "Customer signs cancellation of an unaccepted offer; principal goes to recorded refund. " ~
            "Refund and customer may alias, combining writable and signer privileges. " ~
            "A distinct customer may also be writable. Receiver must differ from job.";
    else static if (opcode == 6)
        enum description = transitionDescription ~
            "Designated worker signs failure of an accepted job; principal goes to recorded refund. " ~
            "Refund and worker may alias, combining writable and signer privileges. " ~
            "A distinct worker may also be writable. Receiver must differ from job.";
    else static if (opcode == 7)
        enum description = transitionDescription ~
            "After paid/refunded settlement, permissionlessly send surplus above the rent floor to recorded refund. " ~
            "Preserves terminal revision and retained job record. Receiver must differ from job.";
}

template detailDocument(ubyte opcode)
{
    static if (opcode == 8 || opcode == 9)
        enum detailDocument = readMcp.detailDocument!opcode;
    else static if (opcode < 8)
        enum detailDocument = root ~ `"tools":[{"n":"` ~ mutationNames[opcode] ~
            `","d":"` ~ hexOpcode!opcode ~ `","desc":"` ~ description!opcode ~
            `","ret":"","p":{` ~ fields!opcode ~ `}}]}`;
    else
        enum detailDocument = "";
}

template indexDocument()
{
    enum indexDocument = (() {
            string tools;
            static foreach (i, name; toolNames)
                tools ~= (i == 0 ? "" : ",") ~ `{"n":"` ~ name ~ `","d":"` ~
                    hexOpcode!(toolOpcodes[i]) ~ `"}`;
            return root ~ `"detail":"tools/detail","tools":[` ~ tools ~ `]}`;
        })();
}

static assert(indexDocument!().length <= 1024);
static foreach (i, name; toolNames)
{
    static assert(name.length <= 16);
    static assert(detailDocument!(toolOpcodes[i]).length <= 1024);
    static assert(nameSelector(name) != toolsList && nameSelector(name) != toolsDetail);
    static foreach (j; 0 .. i)
        static assert(nameSelector(name) != nameSelector(toolNames[j]));
}

@safe pure nothrow @nogc
{
    /// No instruction bytes are copied or rewritten. Consumers use opcode and
    /// wire[1..$]; the first normalized wire byte is an opaque selector suffix.
    bool commandView(const(ubyte)[] instruction, ref CommandView output)
    {
        switch (selector(instruction))
        {
            static foreach (i, name; mutationNames)
            {
        case nameSelector(name):
                output = CommandView(instruction[7 .. $], mutationOpcodes[i], mutationOpcodes[i]);
                return true;
            }
        default:
            return readMcp.commandView(instruction, output);
        }
    }

    private enum ubyte indexPublication = 255;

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

    private bool listShape(ref const DescriptionInput input)
    {
        return input.instruction.length == 8;
    }

    private void indexSelection(ref const DescriptionInput input, ref Result!ubyte output)
    {
        const selected = indexPublication;
        ok(selected, output);
    }

    private bool knownDetail(ref const DescriptionInput input)
    {
        return input.instruction[8] <= 9;
    }

    private void detailSelection(ref const DescriptionInput input, ref Result!ubyte output)
    {
        ok(input.instruction[8], output);
    }

    private void descriptionSelection(ref const DescriptionInput input, ref Result!ubyte output)
    {
        switch (selector(input.instruction))
        {
        case toolsList:
            return pipeline!(require!(listShape, mcpMalformed), indexSelection)(input, output);
        case toolsDetail:
            return pipeline!(require!(detailShape, mcpMalformed),
                    require!(knownDetail, mcpUnknown), detailSelection)(input, output);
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

private ulong publishSelection(ref const ubyte selected) @system nothrow @nogc
{
    switch (selected)
    {
    case indexPublication:
        return publish!(indexDocument!())();
        static foreach (opcode; toolOpcodes)
        {
    case opcode:
            return publish!(detailDocument!opcode)();
        }
    default:
        return mcpUnknown;
    }
}

/// Discovery remains accountless regardless of the accounts advertised by a
/// tool. Exact list/detail shapes are validated before any return-data syscall.
ulong describe(const(ubyte)[] instruction, size_t accounts) @system nothrow @nogc
{
    const input = DescriptionInput(instruction, accounts);
    Result!ubyte planned;
    pipeline!(require!(accountless, mcpAccounts), descriptionSelection)(input, planned);
    return planned.match!((ref const SlonError error) => error.detail, publishSelection);
}
