/// On-chain MCP discovery and zero-copy wallet/agent instruction selection.
/// Descriptions are compile-time constants emitted into bounded stack storage.
module aea.mcp;

@safe pure nothrow @nogc
{

    enum ulong toolsList = 0xf36aea2738a2b315UL;
    enum ulong toolsDetail = 0xf3ffb0ee861dbad8UL;
    enum ulong mcpMalformed = 740;
    enum ulong mcpUnknown = 741;
    enum ulong mcpAccounts = 742;
    enum ulong mcpReturn = 743;

    enum ubyte[] toolOpcodes = [
        0, 1, 2, 3, 7, 11, 15, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
        0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 5, 6, 8, 0x0e, 0x3d, 0x3e, 9, 10, 0x10, 0x11
    ];
    enum string[] toolNames = [
        "create", "configure", "coordinate", "discover", "expire",
        "pause", "archive", "create_control", "discover_config", "probe_prepare", "probe_run",
        "probe_expire", "probe_prep_raw", "probe_run_raw", "detail_prepare", "detail_run",
        "detail_expire", "detail_prep_raw", "detail_run_raw", "cap_admit", "prepare_read",
        "execute_read", "prepare_infer", "abandon_infer", "issue_infer", "cleanup_infer",
        "consume_infer", "admit_decision", "prepare_worker", "execute_worker"
    ];

    ulong nameSelector(string name)
    {
        ulong hash = 0xcbf29ce484222325UL;
        foreach (ch; name)
            hash = (hash ^ cast(ubyte) ch) * 0x100000001b3UL;
        return hash;
    }

    ulong selector(const(ubyte)[] instruction)
    {
        if (instruction.length < 8)
            return 0;
        ulong value;
        static foreach (i; 0 .. 8)
            value |= cast(ulong) instruction[i] << (8 * i);
        return value;
    }

    /// `wire[0]` is an opaque prefix byte; consumers use opcode instead. The
    /// remaining offsets match the original one-byte ABI, even for an FNV selector.
    struct CommandView
    {
        const(ubyte)[] wire;
        ubyte opcode;
        ubyte variant;
    }

    bool commandView(const(ubyte)[] instruction, ref CommandView output)
    {
        output = CommandView.init;
        if (instruction.length == 0)
            return false;
        output.wire = instruction;
        output.variant = instruction[0];
        const hash = selector(instruction);
        static foreach (i, name; toolNames)
        {
            if (hash == nameSelector(name))
            {
                output.wire = instruction[7 .. $];
                output.variant = toolOpcodes[i];
            }
        }
        switch (output.variant)
        {
        case 0x30:
            output.opcode = 0;
            break;
        case 0x31:
            output.opcode = 3;
            break;
        case 0x32:
        case 0x33:
        case 0x34:
        case 0x35:
        case 0x36:
        case 0x37:
        case 0x38:
        case 0x39:
        case 0x3a:
        case 0x3b:
            output.opcode = 4;
            break;
        default:
            output.opcode = output.variant;
            break;
        }
        return true;
    }
}

private enum digits = "0123456789abcdef";
private enum hexByte(ubyte value) = "" ~ digits[value >> 4] ~ digits[value & 15];

private enum root = `{"v":"2024-11-05","name":"aea_harness_v2","fee":"0",`;
private enum creationAccounts = `"core_w":"pubkey","action_w":"pubkey","receipts_w":"pubkey",` ~
    `"treasury_w":"pubkey","discovery_w":"pubkey",`;
private enum maintenanceAccounts = `"core_w":"pubkey","action_w":"pubkey",` ~
    `"receipts_w":"pubkey","treasury_r":"pubkey",`;
private enum discoveryAccounts = `"core_r":"pubkey","discovery_w":"pubkey","index_r":"pubkey",`;
private enum policyFields = `"reserve_floor":"u64","action_cap":"u64","window_cap":"u64",` ~
    `"window_slots":"u64","last_admission":"u64","mandate_end":"u64"`;
private enum revisions = `"version":"u8","payload_length":"u16",` ~
    `"core_revision":"u64","journal_revision":"u64"`;
private enum workerRevisions = `"version":"u8","payload_length":"u16",` ~
    `"core_revision":"u64","action_revision":"u64"`;
private enum discoveryRevisions = `"version":"u8","payload_length":"u16",` ~
    `"core_revision":"u64","discovery_revision":"u64","operation":"u8"`;
private enum probeAccounts = `"core_r":"pubkey","discovery_w":"pubkey","attempt_w":"pubkey"`;
private enum probeRevisions = `"version":"u8","payload_length":"u16",` ~
    `"core_revision":"u64","discovery_revision":"u64","attempt_revision":"u64","operation":"u8"`;
private enum detailAccounts = `"core_r":"pubkey","parent_r":"pubkey","attempt_w":"pubkey"`;
private enum detailRevisions = `"version":"u8","payload_length":"u16",` ~
    `"core_revision":"u64","parent_revision":"u64","attempt_revision":"u64","operation":"u8"`;
private enum creationFields = `"version":"u8","payload_length":"u16","nonce":"u64",` ~
    `"treasury_target":"u64","maximum_debit":"u64",` ~ policyFields ~
    `,"discovery_page":"pubkey","discovery_interval":"u64"`;

private template fields(ubyte opcode)
{
    enum fields = (() {
            switch (opcode)
            {
            case 0x10:
                return `"core_w":"pubkey","action_w":"pubkey","receipts_r":"pubkey","kernel_r":"pubkey",` ~
                    `"programdata_r":"pubkey","treasury_r":"pubkey","job_r":"pubkey","worker_r":"pubkey",` ~
                    `"admin_s":"pubkey",` ~ workerRevisions ~ `,"job_revision":"u64","deadline":"u64",` ~
                    `"minimum_profit":"u64","maximum_cost":"u64","minimum_slack":"u64",` ~
                    `"minimum_margin_bps":"u16","reserved_zero":"u16","terms_hash":"pubkey"`;
            case 0x11:
                return `"core_w":"pubkey","action_w":"pubkey","treasury_w":"pubkey","kernel_r":"pubkey",` ~
                    `"programdata_r":"pubkey","job_w":"pubkey","worker_r":"pubkey",` ~ workerRevisions;
            case 10:
                return `"core_w":"pubkey","action_w":"pubkey","receipts_r":"pubkey","treasury_r":"pubkey",` ~
                    `"capability_r":"pubkey","target_r":"pubkey","programdata_r":"pubkey","decision_r":"pubkey",` ~
                    revisions ~ `,"decision_revision":"u64","choice_index":"u8",` ~
                    `"choices_length":"u16","choices":"bytes"`;
            case 9:
                return `"core_w":"pubkey","action_w":"pubkey","question_w":"pubkey","treasury_w":"pubkey",` ~
                    `"oracle_purse_w":"pubkey","receipts_r":"pubkey","response_w":"pubkey","decision_w":"pubkey",` ~
                    revisions ~ `,"question_revision":"u64"`;
            case 0x3e:
                return `"core_w":"pubkey","action_w":"pubkey","question_w":"pubkey","treasury_w":"pubkey",` ~
                    `"oracle_purse_w":"pubkey","receipts_r":"pubkey","response_w":"pubkey",` ~
                    revisions ~ `,"question_revision":"u64"`;
            case 0x3d:
                return `"core_r":"pubkey","action_r":"pubkey","question_w":"pubkey","treasury_w":"pubkey",` ~
                    `"oracle_purse_w":"pubkey","receipts_r":"pubkey",` ~
                    `"oracle_registry_w":"pubkey","response_w":"pubkey",` ~
                    revisions ~ `,"question_revision":"u64"`;
            case 0x0e:
                return `"core_w":"pubkey","action_w":"pubkey","question_w":"pubkey",` ~
                    `"receipts_r":"pubkey","treasury_r":"pubkey",` ~
                    revisions ~ `,"question_revision":"u64"`;
            case 8:
                return `"core_w":"pubkey","action_w":"pubkey","question_w":"pubkey","treasury_w":"pubkey",` ~
                    `"oracle_purse_r":"pubkey","receipts_r":"pubkey","admin_s":"pubkey","response_r":"pubkey",` ~
                    revisions ~ `,"deadline":"u64","maximum_debit":"u64","maximum_locked":"u64",` ~
                    `"storage_cap":"u64","profile_hash":"pubkey","candidates_hash":"pubkey",` ~
                    `"response_format":"u8","decision_storage_cap":"u64",` ~
                    `"decision_permission":"u8",` ~
                    `"request_length":"u16","request":"bytes"`;
            case 5:
                return `"core_w":"pubkey","action_w":"pubkey","receipts_r":"pubkey","treasury_r":"pubkey",` ~
                    `"capability_r":"pubkey","target_r":"pubkey","programdata_r":"pubkey","admin_s":"pubkey",` ~
                    revisions ~ `,"capability_revision":"u64","deadline":"u64","expected_output":"pubkey",` ~
                    `"instruction_length":"u16","account_count":"u8","reserved":"u8",` ~
                    `"instruction_and_bindings":"bytes"`;
            case 6:
                return `"core_w":"pubkey","action_w":"pubkey","capability_r":"pubkey","target_r":"pubkey",` ~
                    `"programdata_r":"pubkey","input0_r":"pubkey","input1_r":"pubkey",` ~
                    `"input2_r":"pubkey","input3_r":"pubkey",` ~
                    revisions ~ `,"capability_revision":"u64"`;
            case 0x3c:
                return `"core_r":"pubkey","parent_r":"pubkey","capability_w":"pubkey",` ~
                    `"detail_r":"pubkey","payer_sw":"pubkey","version":"u8","payload_length":"u16",` ~
                    `"core_revision":"u64","parent_revision":"u64","detail_revision":"u64","maximum_debit":"u64"`;
            case 0:
                return creationAccounts ~ `"admin_sw":"pubkey","system_r":"pubkey",` ~ creationFields;
            case 0x30:
                return creationAccounts ~ `"admin_s":"pubkey","payer_sw":"pubkey",` ~
                    `"system_r":"pubkey",` ~ creationFields;
            case 1:
                return maintenanceAccounts ~ `"admin_s":"pubkey",` ~ revisions ~
                    `,"policy_hash":"pubkey",` ~ policyFields;
            case 11:
                return maintenanceAccounts ~ `"admin_s":"pubkey",` ~ revisions ~ `,"paused":"bool"`;
            case 2:
            case 7:
            case 15:
                return maintenanceAccounts ~ revisions;
            case 3:
                return discoveryAccounts ~ discoveryRevisions;
            case 0x31:
                return discoveryAccounts ~ `"admin_s":"pubkey",` ~ discoveryRevisions ~ `,"interval":"u64"`;
            case 0x32:
                return probeAccounts ~ `,"target_r":"pubkey","payer_sw":"pubkey","programdata_r":"pubkey",` ~
                    probeRevisions ~ `,"maximum_debit":"u64"`;
            case 0x35:
                return probeAccounts ~ `,"target_r":"pubkey","payer_sw":"pubkey",` ~
                    probeRevisions ~ `,"maximum_debit":"u64"`;
            case 0x33:
                return probeAccounts ~ `,"target_r":"pubkey","programdata_r":"pubkey",` ~ probeRevisions;
            case 0x36:
                return probeAccounts ~ `,"target_r":"pubkey",` ~ probeRevisions;
            case 0x34:
                return probeAccounts ~ `,` ~ probeRevisions;
            case 0x37:
                return detailAccounts ~ `,"target_r":"pubkey","payer_sw":"pubkey","programdata_r":"pubkey",` ~
                    detailRevisions ~ `,"maximum_debit":"u64","ordinal":"u8"`;
            case 0x3a:
                return detailAccounts ~ `,"target_r":"pubkey","payer_sw":"pubkey",` ~
                    detailRevisions ~ `,"maximum_debit":"u64","ordinal":"u8"`;
            case 0x38:
                return detailAccounts ~ `,"target_r":"pubkey","programdata_r":"pubkey",` ~ detailRevisions;
            case 0x3b:
                return detailAccounts ~ `,"target_r":"pubkey",` ~ detailRevisions;
            case 0x39:
                return detailAccounts ~ `,` ~ detailRevisions;
            default:
                return "";
            }
        })();
}

private template description(ubyte opcode)
{
    enum description = (() {
            switch (opcode)
            {
            case 0x10:
                return "Admin admits one fixed-price BoundedAggregate job for the dedicated worker PDA. " ~
                    "v=1; payload_length=92; job_revision=1; reserved_zero=0. " ~
                    "terms_hash is opaque bytes32. Profit and cost are lamports; deadlines and slack are slots. " ~
                    "Requires pinned immutable kernel and an authorized mutation adapter; no CPI or custody debit.";
            case 0x11:
                return "Execute the prepared job: accept, submit the complete verified result, then collect price. " ~
                    "v=1; payload_length=16. No caller signature. Dedicated worker signs acceptance only; " ~
                    "treasury receives fixed payment. Atomic CPI failure rejects the instruction. " ~
                    "Requires the committed worker profile and authorized mutation adapter.";
            case 10:
                return "Admit the model-selected exact readonly choice after inference archive. " ~
                    "v=1; explicit delegation and matching committed choices required. " ~
                    "No signature or CPI; current policy, code, deadline and one-time sequence checks apply.";
            case 9:
                return "Retain ready advice or parse rejection at the canonical decision PDA; " ~
                    "close response, drain purse and settle costs. v=1, payload_length=24. " ~
                    "Format and storage cap are committed at preparation. Advice grants no execution authority.";
            case 0x3e:
                return "Close failed, expired or stale oracle responses, return the entire purse to treasury " ~
                    "and settle expenses, including while paused. Rejects usable advice; pending needs native Expire.";
            case 0x3d:
                return "Public submission of the exact retained question. " ~
                    "Active mode and Clock must allow Request. " ~
                    "Funds only the quoted purse shortfall within reserved caps; " ~
                    "commits Pending after verified native CPI.";
            case 0x0e:
                return "Abandon a never-issued question after its deadline. v=1, payload_length=24. " ~
                    "Permissionless: record exact storage expense and release the reservation for archive. No CPI.";
            case 8:
                return "Controller reserves an oracle action and funds its retained question from treasury. " ~
                    "v=3; exact native request, no callback; commits format, storage cap and decision permission. " ~
                    "No Request CPI; abandon_infer handles expiry.";
            case 5:
                return "Controller commits a readonly call and exact result hash. v=1; reserved=0. " ~
                    "Tail: instruction bytes then account_count key32/owner32 pairs. " ~
                    "Legacy programdata duplicates target.";
            case 6:
                return "Execute committed readonly call in a later slot. v=1, payload_length=24. " ~
                    "Unused input roles duplicate target. Exact result required; no debit. " ~
                    "Legacy programdata duplicates target.";
            case 0x3c:
                return "Retain typed inventory from authenticated list/detail evidence. " ~
                    "v=1, payload_length=32. Classify readonly eligibility or required adapters; no tool execution.";
            case 0x37:
            case 0x3a:
                return "Fund a detail attempt from an authenticated retained list ordinal; raw uses a legacy loader. " ~
                    "v=1, payload_length=34, parent_revision=2, attempt_revision=0, operation=3.";
            case 0x38:
            case 0x3b:
                return "Fetch committed tool detail in a later slot; pin code before/after and retain the reply. " ~
                    "v=1, payload_length=25, parent_revision=2, operation=4. Raw uses a legacy loader.";
            case 0x39:
                return "After deadline, retain an unresolved detail attempt; parent list remains immutable. " ~
                    "v=1, payload_length=25, parent_revision=2, operation=5.";
            case 0x32:
            case 0x35:
                return "Fund a list probe or retain proven incompatibility and advance the queue. " ~
                    "Raw omits ProgramData. " ~
                    "v=1, payload_length=33, attempt_revision=0, operation=0. Payer caps rent debit.";
            case 0x33:
            case 0x36:
                return "Run the committed accountless list probe in a later slot; raw variant uses a legacy loader. " ~
                    "v=1, payload_length=25, operation=1. Verify code before/after; retain reply and advance queue.";
            case 0x34:
                return "After deadline, retain an inconclusive probe outcome and advance the queue; no fraud claim. " ~
                    "v=1, payload_length=25, operation=2.";
            case 0:
                return "Fund five canonical PDAs; start paused. Admin pays; v=2, payload_length=112. " ~
                    "Targets/cap are lamports; policy times are slots.";
            case 0x30:
                return "Create with controller signer and separate payer; seven distinct accounts. " ~
                    "v=2, payload_length=112. Caller caps payer debit.";
            case 1:
                return "Admin sets policy while paused; v=1, payload_length=96. " ~
                    "policy_hash is 32 raw bytes encoded as a pubkey; limits are lamports/slots.";
            case 2:
                return "Maintenance tick; no scheduler or external execution. " ~
                    "v=1, payload_length=16. Both revisions must match.";
            case 3:
                return "Scan pinned registry page into bounded queue when due. " ~
                    "v=1, payload_length=17, operation=0. Both revisions must match.";
            case 7:
                return "Expire overdue action; does not recover reserved funds. " ~
                    "v=1, payload_length=16. Both revisions must match.";
            case 11:
                return "Admin pause/resume; v=1, payload_length=17, paused=true/false. " ~
                    "Controller must supply its PDA signature through CPI.";
            case 15:
                return "Archive terminal action only after recovery; append receipt before journal clear. " ~
                    "v=1, payload_length=16.";
            case 0x31:
                return "Admin changes scan cadence while paused and queue empty. " ~
                    "v=1, payload_length=25, operation=1. interval is slots.";
            default:
                return "";
            }
        })();
}

template indexDocument()
{
    enum indexDocument = (() {
            string tools;
            static foreach (i, name; toolNames)
            {
                if (i != 0)
                    tools ~= ",";
                tools ~= `{"n":"` ~ name ~ `","d":"` ~ hexByte!(toolOpcodes[i]) ~ `"}`;
            }
            return root ~ `"detail":"tools/detail","tools":[` ~ tools ~ `]}`;
        })();
}

template detailDocument(ubyte opcode)
{
    enum detailDocument = (() {
            static foreach (i, name; toolNames)
                if (toolOpcodes[i] == opcode)
                    return root ~ `"tools":[{"n":"` ~ name ~ `","d":"` ~ hexByte!opcode ~
                        `","desc":"` ~ description!opcode ~ `","ret":"","p":{` ~ fields!opcode ~ `}}]}`;
            return "";
        })();
}

static assert(nameSelector("tools/list") == toolsList);
static assert(nameSelector("tools/detail") == toolsDetail);
static foreach (i, name; toolNames)
{
    static assert(name.length <= 16);
    static assert(detailDocument!(toolOpcodes[i]).length <= 1024);
    static assert(nameSelector(name) != toolsList && nameSelector(name) != toolsDetail);
    static foreach (j; 0 .. i)
        static assert(nameSelector(name) != nameSelector(toolNames[j]));
}
static assert(indexDocument!().length <= 1024);

extern (C) ulong sol_set_return_data(const(ubyte)* data, ulong length) @system nothrow @nogc;

private ulong publish(string document)() @system nothrow @nogc
{
    ubyte[document.length] data = void;
    static foreach (i, ch; document)
        data[i] = ch;
    return sol_set_return_data(data.ptr, data.length) == 0 ? 0 : mcpReturn;
}

/// Accountless, read-only interpreter for exact list/detail selectors.
ulong describe(const(ubyte)[] instruction, size_t accounts) @system nothrow @nogc
{
    if (accounts != 0)
        return mcpAccounts;
    switch (selector(instruction))
    {
    case toolsList:
        return instruction.length == 8 ? publish!(indexDocument!())() : mcpMalformed;
    case toolsDetail:
        if (instruction.length != 9)
            return mcpMalformed;
        switch (instruction[8])
        {
            static foreach (opcode; toolOpcodes)
            {
        case opcode:
                return publish!(detailDocument!opcode)();
            }
        default:
            return mcpUnknown;
        }
    default:
        return mcpMalformed;
    }
}
