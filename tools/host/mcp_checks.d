/// Execute the harness's actual public MCP entrypoint, with no state/sysvar hooks.
module host.mcp_checks;

import host.creation_checks : harnessImports;
import host.elf;
import host.mcp_fixtures;
import host.persistence_fixtures : accountFixture;
import host.vm;
import std.algorithm : max, canFind;
import std.conv : to;
import std.exception : enforce;
import std.file : read;
import std.json : JSONValue, parseJSON;
import std.string : format, indexOf, endsWith;

/// Shared independent ABI expectation for MCP publication and consumption tests.
string parameterType(string name)
{
    const keys = [
        "policy_hash", "discovery_page", "expected_output", "profile_hash", "candidates_hash",
        "terms_hash"
    ];
    if (name.endsWith("_w", "_r", "_s", "_sw") || keys.canFind(name))
        return "pubkey";
    switch (name)
    {
    case "version":
    case "response_format":
    case "decision_permission":
    case "choice_index":
    case "operation":
    case "ordinal":
    case "account_count":
    case "reserved":
        return "u8";
    case "payload_length":
    case "instruction_length":
    case "request_length":
    case "choices_length":
    case "minimum_margin_bps":
    case "reserved_zero":
        return "u16";
    case "paused":
        return "bool";
    case "instruction_and_bindings":
    case "request":
    case "choices":
        return "bytes";
    default:
        return "u64";
    }
}

private JSONValue document(const(ubyte)[] bytes)
{
    enforce(bytes.length > 0 && bytes.length <= 1024, "bounded MCP reply");
    auto result = parseJSON(cast(const(char)[]) bytes);
    enforce(result["v"].str == "2024-11-05", "MCP version");
    enforce(result["name"].str == "aea_harness_v2", "harness identity");
    enforce(result["fee"].str == "0", "no service fee");
    return result;
}

string[] parameterNames(size_t i)
{
    const workerRevisions = ["version", "payload_length", "core_revision", "action_revision"];
    switch (opcodes[i])
    {
    case 0x10:
        return [
            "core_w", "action_w", "receipts_r", "kernel_r", "programdata_r", "treasury_r",
            "job_r", "worker_r", "admin_s"
        ] ~ workerRevisions ~ [
            "job_revision", "deadline",
            "minimum_profit", "maximum_cost", "minimum_slack", "minimum_margin_bps", "reserved_zero",
            "terms_hash"
        ];
    case 0x11:
        return [
            "core_w", "action_w", "treasury_w", "kernel_r", "programdata_r", "job_w", "worker_r"
        ] ~ workerRevisions;
    default:
        break;
    }
    if (opcodes[i] >= 0x37 && opcodes[i] <= 0x3b)
        return detailParameters(opcodes[i]);
    if (opcodes[i] >= 0x32 && opcodes[i] <= 0x36)
        return probeParameters(opcodes[i]);
    return instructionParameters(opcodes[i]);
}

private string[] instructionParameters(ubyte opcode)
{
    auto oracle = oracleParameters(opcode);
    if (oracle.length)
        return oracle;
    string[] policy = [
        "reserve_floor", "action_cap", "window_cap", "window_slots",
        "last_admission", "mandate_end"
    ];
    string[] accounts = ["core_w", "action_w", "receipts_w", "treasury_r"];
    string[] revisions = ["version", "payload_length", "core_revision", "journal_revision"];
    switch (opcode)
    {
    case 5:
        return [
            "core_w", "action_w", "receipts_r", "treasury_r", "capability_r", "target_r",
            "programdata_r", "admin_s"
        ] ~
            revisions ~ [
                "capability_revision", "deadline", "expected_output", "instruction_length",
                "account_count", "reserved", "instruction_and_bindings"
        ];
    case 6:
        return [
            "core_w", "action_w", "capability_r", "target_r", "programdata_r", "input0_r", "input1_r",
            "input2_r", "input3_r"
        ] ~
            revisions ~ ["capability_revision"];
    case 0x3c:
        return [
            "core_r", "parent_r", "capability_w", "detail_r", "payer_sw", "version",
            "payload_length", "core_revision", "parent_revision", "detail_revision", "maximum_debit"
        ];
    case 0:
    case 0x30:
        return ["core_w", "action_w", "receipts_w", "treasury_w", "discovery_w"] ~
            (opcode == 0 ? ["admin_sw", "system_r"] : ["admin_s", "payer_sw", "system_r"]) ~
            ["version", "payload_length", "nonce", "treasury_target", "maximum_debit"] ~ policy ~
            ["discovery_page", "discovery_interval"];
    case 1:
        return accounts ~ ["admin_s"] ~ revisions ~ ["policy_hash"] ~ policy;
    case 11:
        return accounts ~ ["admin_s"] ~ revisions ~ ["paused"];
    case 3:
    case 0x31:
        return ["core_r", "discovery_w", "index_r"] ~
            (opcode == 0x31 ? ["admin_s"] : []) ~
            ["version", "payload_length", "core_revision", "discovery_revision", "operation"] ~
            (
                    opcode == 0x31 ? ["interval"] : []);
    default:
        return accounts ~ revisions;
    }
}

private string[] oracleParameters(ubyte opcode)
{
    string[] revisions = ["version", "payload_length", "core_revision", "journal_revision"];
    switch (opcode)
    {
    case 10:
        return [
            "core_w", "action_w", "receipts_r", "treasury_r", "capability_r", "target_r",
            "programdata_r", "decision_r"
        ] ~ revisions ~ ["decision_revision", "choice_index", "choices_length", "choices"];
    case 9:
        return [
            "core_w", "action_w", "question_w", "treasury_w", "oracle_purse_w", "receipts_r",
            "response_w", "decision_w"
        ] ~ revisions ~ ["question_revision"];
    case 0x3e:
        return [
            "core_w", "action_w", "question_w", "treasury_w", "oracle_purse_w", "receipts_r",
            "response_w"
        ] ~ revisions ~ ["question_revision"];
    case 0x3d:
        return [
            "core_r", "action_r", "question_w", "treasury_w", "oracle_purse_w", "receipts_r",
            "oracle_registry_w", "response_w"
        ] ~ revisions ~ ["question_revision"];
    case 0x0e:
        return ["core_w", "action_w", "question_w", "receipts_r", "treasury_r"] ~ revisions ~ [
            "question_revision"
        ];
    case 8:
        return [
            "core_w", "action_w", "question_w", "treasury_w", "oracle_purse_r", "receipts_r",
            "admin_s", "response_r"
        ] ~ revisions ~ [
            "deadline", "maximum_debit", "maximum_locked", "storage_cap", "profile_hash",
            "candidates_hash", "response_format", "decision_storage_cap", "decision_permission",
            "request_length", "request"
        ];
    default:
        return null;
    }
}

private void checkDetail(const(ubyte)[] data, size_t i)
{
    const doc = document(data);
    enforce(doc["tools"].array.length == 1, "one tool per detail");
    const tool = doc["tools"].array[0];
    enforce(tool["n"].str == names[i], "advertised name");
    enforce(tool["d"].str == format("%02x", opcodes[i]), "advertised opcode");
    enforce(tool["ret"].str.length == 0, "maintenance returns no payload");
    enforce(tool["desc"].str.length > 20, "tool semantics included");
    const params = tool["p"].object;
    const expected = parameterNames(i);
    enforce(params.length == expected.length, "exact parameter set");
    ptrdiff_t previous = -1;
    const text = cast(const(char)[]) data;
    foreach (name; expected)
    {
        const at = text.indexOf(`"` ~ name ~ `":`);
        enforce(at > previous, "ABI parameter ordering: " ~ name);
        previous = at;
        const type = params[name].str;
        enforce(type == parameterType(name), "exact ABI type for " ~ name);
    }
}

private void negativeChecks(ref ElfImage image, ref size_t runs, ref ulong maximum)
{
    void reject(const(ubyte)[] input, ubyte fill, ulong expected)
    {
        const result = execute(image, input, true, fill, 200_000);
        enforce(result.status == expected, "negative MCP status");
        enforce(result.calls == 0 && result.input == input, "no publication or mutation on rejection");
        maximum = max(maximum, result.instructions);
        ++runs;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        foreach (hash; [fnv("tools/list"), fnv("tools/detail")])
        {
            auto wire = little(hash) ~ (hash == fnv("tools/detail") ? [cast(ubyte) 0] : []);
            auto record = new ubyte[10_336];
            record[0] = 255;
            reject(little(1) ~ record ~ little(wire.length) ~ wire ~ new ubyte[32], fill, 742);
            size_t calls;
            ulong syscall(string name, const(ulong)[] args, MemoryAccess memory)
            {
                enforce(name == "sol_set_return_data", "only publication allowed");
                document(memory(args[0], cast(size_t) args[1], false));
                ++calls;
                return 7;
            }

            const input = accountless(wire);
            const result = execute(image, input, true, fill, 200_000, &syscall, true);
            enforce(result.status == 743 && calls == 1, "publication failure propagates");
            enforce(result.input == input, "publication failure never mutates input");
            maximum = max(maximum, result.instructions);
            ++runs;
        }
        foreach (opcode; [cast(ubyte) 0x30, cast(ubyte) 0x31])
        {
            const input = accountFixture(0, opcode).bytes;
            const status = opcode == 0x30 ? 641UL : 701UL;
            reject(input, fill, status);
            reject(agentEnvelope(input, instructionOffset(input)), fill, status);
        }
    }
}

JSONValue mcpChecks()
{
    auto image = inspectElf(cast(ubyte[]) read("build/sbf/harness.so"), harnessImports.dup);
    ulong maximum;
    size_t runs;
    VmResult run(const(ubyte)[] wire, ubyte fill, ulong expected)
    {
        const input = accountless(wire);
        auto result = execute(image, input, true, fill, 200_000);
        enforce(result.status == expected, "MCP status " ~ to!string(result.status));
        enforce(result.input == input, "MCP never mutates its input");
        enforce(result.calls == (expected == 0 ? 1 : 0), "one publication only on success");
        maximum = max(maximum, result.instructions);
        ++runs;
        return result;
    }

    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
    {
        const list = run(little(fnv("tools/list")), fill, 0);
        const index = document(list.output);
        enforce(index["detail"].str == "tools/detail", "index detail dispatch");
        enforce(index["tools"].array.length == names.length, "only implemented tools");
        foreach (i, name; names)
        {
            const tool = index["tools"].array[i];
            enforce(tool["n"].str == name, "index tool name");
            enforce(tool["d"].str == format("%02x", opcodes[i]), "index opcode");
            auto result = run(little(fnv("tools/detail")) ~ [opcodes[i]], fill, 0);
            checkDetail(result.output, i);
        }
        foreach (value; 0 .. 256)
            if (!opcodes.canFind(cast(ubyte) value))
                run(little(fnv("tools/detail")) ~ [cast(ubyte) value], fill, 741);
        run(little(fnv("tools/detail")), fill, 740);
        foreach (size_t extra; 1 .. 10)
        {
            run(little(fnv("tools/list")) ~ new ubyte[extra], fill, 740);
            run(little(fnv("tools/detail")) ~ new ubyte[extra + 1], fill, 740);
        }
    }
    negativeChecks(image, runs, maximum);
    auto report = parseJSON("{}");
    report["runs"] = runs;
    report["maximum_vm_instructions"] = maximum;
    report["stackFill"] = JSONValue([0, 165]);
    report["tools"] = JSONValue(names);
    report["accountless"] = true;
    report["fullPostimagesChecked"] = true;
    report["liveSlonanaExecution"] = false;
    return report;
}

private string[] detailParameters(ubyte opcode)
{
    string[] detail = ["core_r", "parent_r", "attempt_w"];
    if (opcode != 0x39)
        detail ~= "target_r";
    if (opcode == 0x37 || opcode == 0x3a)
        detail ~= "payer_sw";
    if (opcode == 0x37 || opcode == 0x38)
        detail ~= "programdata_r";
    detail ~= [
        "version", "payload_length", "core_revision", "parent_revision", "attempt_revision",
        "operation"
    ];
    if (opcode == 0x37 || opcode == 0x3a)
        detail ~= ["maximum_debit", "ordinal"];
    return detail;
}

private string[] probeParameters(ubyte opcode)
{
    string[] probe = ["core_r", "discovery_w", "attempt_w"];
    if (opcode != 0x34)
        probe ~= "target_r";
    if (opcode == 0x32 || opcode == 0x35)
        probe ~= "payer_sw";
    if (opcode == 0x32 || opcode == 0x33)
        probe ~= "programdata_r";
    probe ~= [
        "version", "payload_length", "core_revision", "discovery_revision", "attempt_revision",
        "operation"
    ];
    if (opcode == 0x32 || opcode == 0x35)
        probe ~= "maximum_debit";
    return probe;
}
