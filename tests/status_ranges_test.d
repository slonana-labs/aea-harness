module status_ranges_test;

import aea.aggregate : Status;
import aea.capability : CapabilityStatus;
import aea.cpi_abi : CpiStatus;
import aea.creation_policy : CreationStatus;
import aea.decision : DecisionStatus;
import aea.decision_choice : ChoiceStatus;
import aea.descriptor : DescriptorStatus;
import aea.discovery : DiscoveryStatus;
import aea.executable : ExecutableStatus;
import aea.job_state : JobStatus;
import aea.json : JsonStatus;
import aea.loader : DecodeStatus;
import aea.oracle_abandon_input : OracleAbandonStatus;
import aea.oracle_action : OracleActionStatus;
import aea.oracle_cleanup_input : OracleCleanupStatus;
import aea.oracle_close : OracleCloseStatus;
import aea.oracle_funding : OracleFundingStatus;
import aea.oracle_intent : OracleIntentStatus;
import aea.oracle_issue_input : OracleIssueStatus;
import aea.oracle_prepare_input : OraclePrepareStatus;
import aea.oracle_request : OracleRequestStatus;
import aea.oracle_response : OracleStatus;
import aea.persistence : PersistenceStatus;
import aea.probe : ProbeStatus;
import aea.probe_state : AttemptStatus;
import aea.protocol : WireStatus;
import aea.read_action : ReadActionStatus;
import aea.receipts : ReceiptStatus;
import aea.registry : RegistryStatus;
import aea.snapshot : SnapshotStatus;
import aea.state : StateStatus;
import aea.tool_call : ToolStatus;
import aea.worker_job : WorkerStatus;
import std.algorithm : maxElement, minElement;
import std.conv : to;
import std.array : join;
import std.file : readText;
import std.string : indexOf;
import std.stdio : writeln;
import std.meta : AliasSeq;
import std.traits : EnumMembers;

private struct Owner
{
    string name;
    ulong[] codes;
}

private Owner owner(E)()
{
    ulong[] codes;
    static foreach (member; EnumMembers!E)
        static if (cast(ulong) member != 0)
            codes ~= cast(ulong) member;
    return Owner(E.stringof, codes);
}

/// Listed pairs reuse codes on purpose: the opcode already tells the caller which one it got.
private enum string[2][] knownOverlaps = [["JobStatus", "OracleAbandonStatus"]];

private bool known(string a, string b)
{
    foreach (pair; knownOverlaps)
        if ((pair[0] == a && pair[1] == b) || (pair[0] == b && pair[1] == a))
            return true;
    return false;
}

int main()
{
    Owner[] owners;
    static foreach (E; AliasSeq!(Status, CapabilityStatus, CpiStatus, CreationStatus, DecisionStatus,
            ChoiceStatus, DescriptorStatus, DiscoveryStatus, ExecutableStatus, JobStatus, JsonStatus,
            DecodeStatus, OracleAbandonStatus, OracleActionStatus, OracleCleanupStatus,
            OracleCloseStatus, OracleFundingStatus, OracleIntentStatus, OracleIssueStatus,
            OraclePrepareStatus, OracleRequestStatus, OracleStatus, PersistenceStatus, ProbeStatus,
            AttemptStatus, WireStatus, ReadActionStatus, ReceiptStatus, RegistryStatus,
            SnapshotStatus, StateStatus, ToolStatus, WorkerStatus))
        owners ~= owner!E();
    string[] clashes;
    foreach (i, first; owners)
        foreach (second; owners[i + 1 .. $])
            foreach (code; first.codes)
                foreach (other; second.codes)
                    if (code == other && !known(first.name, second.name))
                        clashes ~= first.name ~ " and " ~ second.name ~ " both return " ~ code.to!string;
    assert(clashes.length == 0, clashes[0]);
    auto table = readText("docs/STATUS_CODES.md");
    string[] missing;
    foreach (o; owners)
    {
        auto row = "| " ~ o.name ~ " | " ~ o.codes.minElement.to!string ~ " | " ~ o.codes.maxElement
            .to!string ~ " |";
        if (table.indexOf(row) < 0)
            missing ~= row;
    }
    assert(missing.length == 0, "docs/STATUS_CODES.md lacks:\n" ~ missing.join("\n"));
    writeln("PASS ", owners.length, " status enums return disjoint codes");
    return 0;
}
