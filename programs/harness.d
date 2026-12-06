/// Funded creation, discovery, verified actions, and the fixed-price worker adapter.
module harness;

import aea.loader;
import aea.persistence;
import aea.runtime_input;
import aea.creation;
import aea.discovery_input;
import aea.mcp;
import aea.probe_input;
import aea.capability_input;
import aea.read_action_input;
import aea.oracle_prepare_input;
import aea.oracle_abandon_input;
import aea.oracle_issue_input;
import aea.oracle_cleanup_input;
import aea.worker_job_accounts;

extern (C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    size_t extent;
    const status = workerRuntimeExtent(input, extent);
    if (status != DecodeStatus.ok)
        return cast(ulong) status;
    auto bytes = input[0 .. extent];
    Frame frame;
    const decoded = decodeWorkerFrame(bytes, EnvelopeProfile.standard, frame);
    if (decoded != DecodeStatus.ok)
        return cast(ulong) decoded;
    const wire = bytes[frame.instructionOffset .. frame.programOffset];
    CommandView command;
    const selected = commandView(wire, command);
    if (selected && (command.opcode == 0x10 || command.opcode == 0x11))
        return runWorkerJobInstruction(bytes);
    // decodeWorkerFrame checks the ordinary limit for every role except 4.
    // Restoring that one limit makes the captured frame valid for older calls.
    if (frame.count > 4 && frame.accounts[4].dataLength > maxAccountData)
        return DecodeStatus.limit;
    const hash = selector(wire);
    if (hash == toolsList || hash == toolsDetail)
        return describe(wire, frame.count);
    if (!selected)
        return runPersistedInstruction(bytes);
    switch (command.opcode)
    {
    case 0:
        return runCreateInstruction(bytes);
    case 3:
        return runDiscoveryInstruction(bytes);
    case 4:
        return runProbeInstruction(bytes);
    case 0x3c:
        return runCapabilityInstruction(bytes);
    case 5:
    case 6:
    case 10:
        return runReadActionInstruction(bytes);
    default:
        return oracleOrMaintenance(bytes, command.opcode);
    }
}

private ulong oracleOrMaintenance(ubyte[] bytes, ubyte opcode) @system nothrow @nogc
{
    switch (opcode)
    {
    case 8:
        return runOraclePrepareInstruction(bytes);
    case 0x0e:
        return runOracleAbandonInstruction(bytes);
    case 0x3d:
        return runOracleIssueInstruction(bytes);
    case 0x3e:
        return runOracleCleanupInstruction(bytes);
    case 9:
        return runOracleConsumeInstruction(bytes);
    default:
        return runPersistedInstruction(bytes);
    }
}
