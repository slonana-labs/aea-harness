/// Pure funding arithmetic for a deployment. No network or key access.
module host.deploy;

import std.algorithm : map, sum;
import std.array : array;
import std.json : JSONValue;

enum ulong bufferHeader = 37, programDataHeader = 45, programBytes = 36;
enum ulong registryEntryBytes = 256, writeChunk = 900;

struct Artifact
{
    string name;
    string sha256;
    ulong elfBytes;
    /// ProgramData capacity after the header. It cannot shrink later.
    ulong capacity;
}

/// Upload buffer, ProgramData, Program and registry entry.
ulong[4] accountBytes(Artifact artifact)
{
    return [
        artifact.elfBytes + bufferHeader, artifact.capacity + programDataHeader, programBytes,
        registryEntryBytes
    ];
}

/// One write per chunk, plus buffer creation, deploy, registration and one authority change.
ulong signatures(Artifact artifact)
{
    return (artifact.elfBytes + writeChunk - 1) / writeChunk + 4;
}

JSONValue artifactCost(Artifact artifact, ulong delegate(ulong) rent, ulong feePerSignature)
{
    const sizes = accountBytes(artifact);
    const rents = sizes[].map!(bytes => rent(bytes)).array;
    const fees = signatures(artifact) * feePerSignature;
    return JSONValue([
        "name": JSONValue(artifact.name),
        "sha256": JSONValue(artifact.sha256),
        "elfBytes": JSONValue(artifact.elfBytes),
        "programDataCapacity": JSONValue(artifact.capacity),
        "uploadBufferRent": JSONValue(rents[0]),
        "programDataRent": JSONValue(rents[1]),
        "programRent": JSONValue(rents[2]),
        "registryEntryRent": JSONValue(rents[3]),
        "signatures": JSONValue(signatures(artifact)),
        "fees": JSONValue(fees),
        "lamports": JSONValue(rents.sum + fees)
    ]);
}

/// The upload buffer is counted in full: both it and ProgramData are funded before either is reclaimed.
JSONValue fundingPlan(Artifact[] artifacts, ulong delegate(ulong) rent, ulong feePerSignature, ulong balance)
{
    auto costs = artifacts.map!(artifact => artifactCost(artifact, rent, feePerSignature)).array;
    const required = costs.map!(cost => cost["lamports"].get!ulong).sum;
    return JSONValue([
        "artifacts": JSONValue(costs),
        "feePerSignature": JSONValue(feePerSignature),
        "requiredLamports": JSONValue(required),
        "balanceLamports": JSONValue(balance),
        "shortfallLamports": JSONValue(required > balance ? required - balance : 0),
        "funded": JSONValue(required <= balance)
    ]);
}
