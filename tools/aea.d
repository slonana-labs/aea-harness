/// Repository command runner. All build/test orchestration is implemented in D.
module aea_tool;
import host.elf;
import host.vm;
import host.network;
import host.loader_survey : brokenAssumptions;
import host.deploy : Artifact;
import std.array : join;
import std.parallelism : parallel;
import std.range : iota;
import std.string : split;
import host.corpus;
import host.docs;
import host.cpi_checks;
import host.state_checks;
import host.persistence_checks;
import host.creation_checks;
import host.snapshot_checks;
import host.registry_checks;
import host.discovery_checks;
import host.description_checks;
import host.mcp_checks;
import host.json_checks;
import host.descriptor_checks;
import host.executable_checks;
import host.probe_lifecycle_checks;
import host.tool_checks;
import host.read_action_checks;
import host.oracle_checks;
import host.oracle_request_checks;
import host.oracle_close_checks;
import host.oracle_intent_checks;
import host.oracle_prepare_checks;
import host.oracle_abandon_checks;
import host.oracle_issue_checks;
import host.oracle_cleanup_checks;
import host.oracle_consume_checks;
import host.decision_checks;
import host.decision_choice_checks;
import host.job_checks;
import host.kernel_checks;
import host.worker_checks;
import host.worker_mutations;
import host.kernel_mutations;
import aea.worker_kernel_id : workerKernelBytes, workerKernelSha256;
import host.style;
import std.stdio : writeln, stderr;
import std.file : read, readText, write, mkdirRecurse, exists, dirEntries, SpanMode;
import std.path : buildPath, baseName, dirName;
import std.process : execute, environment;
import std.json : JSONValue, parseJSON, toJSON;
import std.digest.sha : sha256Of;
import std.digest : toHexString;
import std.string : split, strip, toLower, startsWith, endsWith;
import std.conv : to;
import std.exception : enforce;
import std.algorithm : max, canFind;
import std.zip : ZipArchive;
import std.datetime.systime : Clock;
import core.time : MonoTime;

string digest(const(ubyte)[] data)
{
    return toHexString(sha256Of(data)).toLower;
}

string fileDigest(string p)
{
    return digest(cast(ubyte[]) read(p));
}

JSONValue jsonObject()
{
    return parseJSON("{}");
}

void save(string path, JSONValue value)
{
    write(path, toJSON(value, true) ~ "\n");
}

string run(string[] args)
{
    const result = execute(args, maxOutput: 8 * 1024 * 1024);
    enforce(result.status == 0, args[0] ~ " failed:\n" ~ result.output);
    return result.output;
}

void timed(string label, void delegate() work)
{
    const start = MonoTime.currTime;
    work();
    stderr.writeln("TIME ", label, " ", (MonoTime.currTime - start).total!"msecs", " ms");
}

string resolve(string name)
{
    if (name.canFindSlash)
    {
        enforce(exists(name), "missing tool: " ~ name);
        return name;
    }
    foreach (p; environment.get("PATH", "").split(":"))
    {
        auto candidate = buildPath(p, name);
        if (exists(candidate))
            return candidate;
    }
    throw new Exception("executable not found: " ~ name);
}

bool canFindSlash(string s)
{
    foreach (c; s)
        if (c == '/')
            return true;
    return false;
}

struct Tools
{
    string ldc, linker;
    JSONValue lock;
}

Tools toolchain()
{
    Tools t;
    t.lock = parseJSON(readText("toolchain/lock.json"));
    t.ldc = resolve(environment.get("LDC", "ldc2"));
    t.linker = resolve(environment.get("SBF_LINKER", buildPath(environment.get("HOME"),
            ".cache/solana/v1.52/platform-tools/llvm/bin/ld.lld")));
    enforce(fileDigest(t.ldc) == t.lock["ldc"]["sha256"].str, "compiler hash mismatch");
    enforce(fileDigest(t.linker) == t.lock["linker"]["sha256"].str, "linker hash mismatch");
    enforce(fileDigest("vendor/slonana/sbf.ld") == t.lock["linkerScript"]["sha256"].str, "linker script hash mismatch");
    return t;
}

JSONValue digests(string[] files)
{
    auto j = jsonObject();
    foreach (p; files)
        j[p] = fileDigest(p);
    return j;
}

ubyte[] unhex(string s)
{
    if (s == "-")
        return [];
    enforce(s.length % 2 == 0, "odd hex");
    auto b = new ubyte[s.length / 2];
    foreach (i; 0 .. b.length)
        b[i] = to!ubyte(s[2 * i .. 2 * i + 2], 16);
    return b;
}

void fixtures()
{
    static immutable hashes = [
        "aggregate.tsv": "1652b08afa803c6e9c1fda07462c8b8a88aae103a1b05325b073b41d6a59cf55",
        "protocol-native.tsv": "e11a0ed5a9928d896896514aabfd672a6184cbbd71f47d33f82856b0fa390345",
        "protocol-sbf.tsv": "36574100fe29536e82a8221d1f7ba4b683c114d5f4ab6a0b80e3d72856a87da6"
    ];
    enforce(fileDigest("tests/fixtures/reference.zip")
            == "8e4518076405100ae157ced1195029a3ceca7b24a82f2503ab83485dde4f321b",
            "reference archive changed");
    auto archive = new ZipArchive(read("tests/fixtures/reference.zip"));
    enforce(archive.directory.length == hashes.length, "unexpected fixture entries");
    mkdirRecurse("build/fixtures");
    foreach (name, expected; hashes)
    {
        enforce(name in archive.directory, "missing fixture");
        auto data = archive.expand(archive.directory[name]);
        enforce(digest(data) == expected, "fixture digest mismatch: " ~ name);
        write("build/fixtures/" ~ name, data);
    }
    write("build/fixtures/aggregate-generated.tsv", generatedAggregate());
}

JSONValue inspection(ref ElfImage image)
{
    auto j = jsonObject();
    j["bytes"] = image.bytes.length;
    j["textBytes"] = image.text.size;
    j["imports"] = JSONValue(image.imports);
    j["mutableGlobals"] = false;
    j["indirectCalls"] = false;
    return j;
}

private string[] artifactImports(string name)
{
    switch (name)
    {
    case "cpi":
        return ["sol_set_return_data", "sol_invoke_signed_c", "sol_create_program_address"];
    case "harness":
        return harnessImports.dup;
    case "snapshot":
        return snapshotImports.dup;
    case "description":
        return descriptionImports.dup;
    case "executable":
        return executableImports.dup;
    case "tool":
        return toolImports.dup;
    case "oracle":
        return oracleImports.dup;
    case "oracle_request":
        return oracleRequestImports.dup;
    case "oracle_close":
        return oracleCloseImports.dup;
    case "oracle_intent":
        return oracleIntentImports.dup;
    case "job":
        return jobImports.dup;
    case "kernel":
        return kernelImports.dup;
    default:
        return ["sol_set_return_data"];
    }
}

private string[] oracleSources(string name)
{
    string[] sources = [
        "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
        "source/aea/protocol.d", "source/aea/slonad.d", "source/aea/state.d",
        "source/aea/hashing.d", "source/aea/oracle_response.d"
    ];
    if (name == "oracle")
        return sources;
    sources ~= [
        "source/aea/oracle_request.d", "source/aea/account_layout.d",
        "source/aea/cpi.d", "source/aea/cpi_abi.d"
    ];
    if (name == "oracle_request")
        return sources;
    sources ~= "source/aea/oracle_close.d";
    if (name == "oracle_intent")
        sources ~= [
        "source/aea/oracle_intent.d", "source/aea/oracle_intent_record.d",
        "source/aea/oracle_intent_hash.d", "source/aea/handler.d", "source/aea/oracle_action.d",
        "source/aea/snapshot.d", "source/aea/snapshot_hash.d"
    ];
    return sources;
}

private string[] initialSources(string name)
{
    switch (name)
    {
    case "aggregate":
        return ["source/aea/aggregate.d"];
    case "kernel":
    case "harness":
        string[] imports;
        foreach (token; readText("build/sbf/" ~ name ~ ".deps").split())
            if (token.startsWith("source/") && !imports.canFind(token))
                imports ~= token;
        const required = name == "kernel" ? "source/aea/job_offer.d" : "source/aea/worker_job_accounts.d";
        enforce(imports.canFind(required), "missing compiled program dependencies: " ~ required);
        return imports;
    case "state":
        return [
            "source/aea/bytes.d", "source/aea/state.d",
            "source/aea/slonad.d", "source/aea/handler.d"
        ];
    case "job":
        return [
            "source/aea/bytes.d", "source/aea/aggregate.d", "source/aea/slonad.d",
            "source/aea/job_state.d", "source/aea/job_record.d", "source/aea/job.d",
            "source/aea/job_hash.d", "source/aea/hashing.d", "source/aea/loader.d",
            "source/aea/runtime_input.d"
        ];
    default:
        return [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/protocol.d"
        ];
    }
}

private string[] dependencyFlags(string name)
{
    return name == "kernel" || name == "harness" ? ["--makedeps=build/sbf/" ~ name ~ ".deps"] : null;
}

private void verifyWorkerPin(string name, scope const(ubyte)[] elf)
{
    if (name == "kernel")
        enforce(elf.length == workerKernelBytes && digest(elf) == workerKernelSha256,
                "The harness worker pin must match the independently linked kernel ELF.");
}

enum string[] sbfLinkerFlags = [
    "-z", "notext", "-T", "vendor/slonana/sbf.ld", "--shared", "--Bsymbolic",
    "--entry=entrypoint", "--version-script=toolchain/entrypoint.exports", "--gc-sections"
];

string[] sbfFlags(string include, string source)
{
    return [
        "-betterC", "-Oz", "-boundscheck=off", "-mtriple=bpfel-none-none",
        "--bpf-stack-size=4096", "-I" ~ include, "-i", "--singleobj", "-c", source
    ];
}

/// LDC emits a generic BPF object; the machine field is patched to SBF before linking.
void linkSbf(Tools t, const(string)[] flags, string obj, string artifact)
{
    run([t.ldc] ~ flags ~ ["-of=" ~ obj]);
    auto bytes = cast(ubyte[]) read(obj);
    enforce(bytes.length >= 64, "truncated compiler object");
    enforce(bytes[0 .. 6] == [127, 69, 76, 70, 2, 1], "ELF64 little-endian object required");
    enforce(readLE(bytes, 16, 2) == 1, "relocatable compiler object required");
    enforce(readLE(bytes, 18, 2) == 247, "unpatched BPF object required");
    writeLE(bytes, 18, 263, 2);
    write(obj, bytes);
    run([t.linker] ~ sbfLinkerFlags ~ [obj, "-o", artifact]);
}

void buildSbf(Tools t)
{
    mkdirRecurse("build/sbf");
    foreach (name; [
        "aggregate", "protocol", "cpi", "state", "harness", "snapshot", "registry", "description",
        "json", "descriptor", "executable", "tool", "oracle", "oracle_request", "oracle_close",
        "oracle_intent", "decision", "job", "kernel"
    ])
    {
        const production = name == "harness" || name == "kernel";
        const stem = production ? name : name ~ "_entry";
        const source = (production ? "programs/" : "probes/") ~ stem ~ ".d";
        const obj = "build/sbf/" ~ stem ~ ".o", artifact = "build/sbf/" ~ stem ~ ".so";
        auto flags = sbfFlags("source", source) ~ dependencyFlags(name);
        linkSbf(t, flags, obj, artifact);
        auto image = inspectElf(cast(ubyte[]) read(artifact), artifactImports(name));
        verifyWorkerPin(name, image.bytes);
        string[] sources = initialSources(name);
        if (name == "cpi")
            sources ~= ["source/aea/account_layout.d", "source/aea/cpi.d", "source/aea/cpi_abi.d"];
        if (name == "snapshot")
            sources = [
            "source/aea/bytes.d", "source/aea/state.d", "source/aea/slonad.d",
            "source/aea/handler.d", "source/aea/hashing.d", "source/aea/snapshot.d",
            "source/aea/snapshot_hash.d", "source/aea/action_record.d", "source/aea/action_layout.d"
        ];
        if (name == "registry")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/state.d", "source/aea/slonad.d", "source/aea/registry.d",
            "source/aea/registry_input.d"
        ];
        if (name == "description")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/account_layout.d", "source/aea/cpi_abi.d", "source/aea/state.d",
            "source/aea/slonad.d", "source/aea/probe.d"
        ];
        if (name == "json")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/slonad.d", "source/aea/json.d", "source/aea/json_unicode.d"
        ];
        if (name == "descriptor")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/slonad.d", "source/aea/json.d", "source/aea/json_unicode.d",
            "source/aea/descriptor.d"
        ];
        if (name == "decision")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/slonad.d", "source/aea/state.d", "source/aea/json.d",
            "source/aea/json_unicode.d", "source/aea/descriptor.d", "source/aea/decision.d",
            "source/aea/decision_values.d", "source/aea/decision_codec.d",
            "source/aea/decision_record.d"
        ];
        if (name == "executable")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/slonad.d", "source/aea/state.d", "source/aea/hashing.d",
            "source/aea/executable.d"
        ];
        if (name == "tool")
            sources = [
            "source/aea/bytes.d", "source/aea/loader.d", "source/aea/runtime_input.d",
            "source/aea/slonad.d", "source/aea/state.d", "source/aea/hashing.d",
            "source/aea/executable.d", "source/aea/snapshot.d", "source/aea/descriptor.d",
            "source/aea/json.d", "source/aea/json_unicode.d", "source/aea/probe_state.d",
            "source/aea/discovery.d", "source/aea/registry.d", "source/aea/executable_rejection.d",
            "source/aea/capability.d", "source/aea/capability_hash.d",
            "source/aea/capability_record.d",
            "source/aea/account_layout.d", "source/aea/cpi_abi.d", "source/aea/probe.d",
            "source/aea/tool_call.d", "source/aea/tool_invoke.d"
        ];
        if (name.startsWith("oracle"))
            sources = oracleSources(name);
        if (sources.canFind("source/aea/decision.d") || sources.canFind("source/aea/oracle_intent.d"))
            sources ~= "source/aea/decision_format.d";
        if (sources.canFind("source/aea/snapshot.d") || sources.canFind("source/aea/oracle_request.d"))
            sources ~= "source/aea/oracle_keys.d";
        sources ~= [
            source, "vendor/slonana/sbf.ld", "toolchain/entrypoint.exports",
            "tools/aea.d", "tools/host/elf.d"
        ];
        auto report = jsonObject();
        report["profile"] = name == "cpi" ? "C ABI probe; no custody or live-runtime attestation"
            : name ~ " probe; no custody, CPI or autonomous runtime";
        if (name == "harness")
            report["profile"] = "Funded PDA creation, durable discovery, readonly actions " ~
                "and maintenance/admin program; " ~
                "paid action execution and actual-runtime verification pending";
        if (name == "kernel")
            report["profile"] = "Public fixed-price job kernel, System provisioning and direct settlement";
        if (name == "description")
            report["profile"] = "Accountless AEA description transport; " ~
                "test bindings and ABI hooks, no public admission";
        if (name == "tool")
            report["profile"] = "Typed readonly CPI adapter; synthetic admission, no public action or bank proof";
        if (name == "oracle")
            report["profile"] = "Polled oracle response authentication; " ~
                "synthetic expected intent, no request CPI or public admission";
        if (name == "oracle_request")
            report["profile"] = "Capped native Request CPI with exact funding postconditions; " ~
                "synthetic permission, no public admission or durable intent";
        if (name == "oracle_close")
            report["profile"] = "Authenticated native Close with exact refund postconditions; " ~
                "synthetic expected intent, no durable lifecycle or bank rollback proof";
        if (name == "oracle_intent")
            report["profile"] = "Retained question codecs, authenticated reload and pure Core-bound plans; " ~
                "synthetic account context, no public admission or funding";
        report["toolchain"] = t.lock;
        report["flags"] = JSONValue(flags);
        report["linkerFlags"] = JSONValue(sbfLinkerFlags);
        report["sourceDigests"] = digests(sources);
        report["artifactSha256"] = digest(image.bytes);
        report["inspection"] = inspection(image);
        save("build/sbf/" ~ (name == "aggregate" ? "build-report.json" : name ~ "-build-report.json"),
                report);
        writeln(name, ": ", image.bytes.length, " bytes; sha256 ", digest(image.bytes));
    }
}

void nativeTests(Tools t)
{
    fixtures();
    mkdirRecurse("build/native");
    foreach (name; ["aggregate", "protocol"])
    {
        auto binary = "build/native/" ~ name ~ "-tests";
        run([
            t.ldc, "-O2", "-boundscheck=on", "-Isource", "-i", "tests/" ~ name ~ "_test.d",
            "-of=" ~ binary
        ]);
        writeln(run([
            binary,
            "build/fixtures/" ~ (name == "aggregate" ? "aggregate.tsv" : "protocol-native.tsv")
        ]).strip);
        if (name == "aggregate")
            writeln(run([binary, "build/fixtures/aggregate-generated.tsv"]).strip);
    }
    foreach (name; [
        "style", "statement_style", "loader_survey", "deploy", "status_ranges", "bytes",
        "account_layout", "cpi",
        "state",
        "slonad",
        "persistence", "creation", "snapshot",
        "registry", "discovery", "probe", "mcp", "json", "descriptor", "executable", "probe_lifecycle",
        "capability", "tool_call", "executable_rejection", "oracle", "oracle_intent", "decision",
        "decision_choice", "job", "job_wire", "job_mcp", "job_read", "job_offer", "job_transition",
        "job_paid_mcp", "kernel_layout", "worker_job", "worker_bounds", "worker_mcp"
    ])
    {
        auto binary = "build/native/" ~ name ~ "-tests";
        run([
            t.ldc, "-O2", "-boundscheck=on", "-Isource", "-Itools", "-i", "tests/" ~ name ~ "_test.d",
            "-of=" ~ binary
        ]);
        writeln(run([binary]).strip);
    }
}

void vmChecks(Tools t)
{
    mkdirRecurse("build/native");
    run([
        t.ldc, "-O2", "-boundscheck=on", "-Itools", "-i", "tests/vm_test.d",
        "-of=build/native/vm-tests"
    ]);
    writeln(run(["build/native/vm-tests"]).strip);
    auto evidence = cpiChecks();
    evidence["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    evidence["artifactSha256"] = fileDigest("build/sbf/cpi_entry.so");
    evidence["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/cpi_checks.d",
        "tests/account_layout_test.d", "tests/cpi_test.d", "tests/vm_test.d"
    ]);
    save("build/sbf/cpi-execution.json", evidence);
    writeln(toJSON(evidence, true));
    auto state = stateChecks();
    state["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    state["artifactSha256"] = fileDigest("build/sbf/state_entry.so");
    state["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/state_checks.d",
        "tests/bytes_test.d", "tests/state_test.d", "tests/slonad_test.d"
    ]);
    save("build/sbf/state-execution.json", state);
    writeln(toJSON(state, true));
    auto persistence = persistenceChecks();
    persistence["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    persistence["artifactSha256"] = fileDigest("build/sbf/harness.so");
    persistence["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/persistence_checks.d",
        "tools/host/persistence_fixtures.d", "tools/host/snapshot_fixtures.d",
        "tests/persistence_test.d", "tools/host/mcp_fixtures.d"
    ]);
    save("build/sbf/harness-execution.json", persistence);
    writeln(toJSON(persistence, true));
    auto creation = creationChecks();
    creation["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    creation["artifactSha256"] = fileDigest("build/sbf/harness.so");
    creation["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/creation_checks.d",
        "tools/host/creation_fixtures.d", "tools/host/registry_fixtures.d",
        "tests/creation_test.d", "docs/research/discovery-pda.json", "tools/host/mcp_fixtures.d"
    ]);
    save("build/sbf/creation-execution.json", creation);
    writeln(toJSON(creation, true));
    auto snapshot = snapshotChecks();
    snapshot["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    snapshot["artifactSha256"] = fileDigest("build/sbf/snapshot_entry.so");
    snapshot["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/snapshot_checks.d",
        "tools/host/snapshot_fixtures.d", "tests/snapshot_test.d"
    ]);
    save("build/sbf/snapshot-execution.json", snapshot);
    writeln(toJSON(snapshot, true));
    auto registry = registryChecks();
    registry["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    registry["artifactSha256"] = fileDigest("build/sbf/registry_entry.so");
    registry["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/registry_checks.d",
        "tools/host/registry_fixtures.d", "tests/registry_test.d", "docs/research/registry-live.json",
        "tools/host/style.d", "tests/style_test.d", "dscanner.ini", ".editorconfig"
    ]);
    save("build/sbf/registry-execution.json", registry);
    writeln(toJSON(registry, true));
    auto discovery = discoveryChecks();
    discovery["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    discovery["artifactSha256"] = fileDigest("build/sbf/harness.so");
    discovery["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/discovery_checks.d",
        "tools/host/discovery_fixtures.d", "tools/host/creation_fixtures.d",
        "tools/host/creation_checks.d",
        "tools/host/registry_fixtures.d", "tests/discovery_test.d", "tools/host/mcp_fixtures.d",
        "docs/research/discovery-pda.json"
    ]);
    save("build/sbf/discovery-execution.json", discovery);
    writeln(toJSON(discovery, true));
    auto description = descriptionChecks();
    description["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    description["artifactSha256"] = fileDigest("build/sbf/description_entry.so");
    description["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/description_checks.d",
        "tools/host/description_fixtures.d", "tests/probe_test.d", "tests/vm_test.d",
        "docs/research/probe-sources.json"
    ]);
    save("build/sbf/description-execution.json", description);
    writeln(toJSON(description, true));
    auto mcp = mcpChecks();
    mcp["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    mcp["artifactSha256"] = fileDigest("build/sbf/harness.so");
    mcp["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/mcp_checks.d",
        "tools/host/mcp_fixtures.d", "tests/mcp_test.d", "source/aea/mcp.d",
        "tools/host/persistence_fixtures.d", "tools/host/snapshot_fixtures.d",
        "tools/host/creation_checks.d", "docs/research/mcp-sources.json"
    ]);
    save("build/sbf/mcp-execution.json", mcp);
    writeln(toJSON(mcp, true));
    auto json = jsonChecks();
    json["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    json["artifactSha256"] = fileDigest("build/sbf/json_entry.so");
    json["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/json_checks.d",
        "tools/host/json_fixtures.d", "tools/host/mcp_fixtures.d", "tests/json_test.d",
        "source/aea/mcp.d"
    ]);
    save("build/sbf/json-execution.json", json);
    writeln(toJSON(json, true));

    auto decision = decisionChecks();
    decision["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    decision["artifactSha256"] = fileDigest("build/sbf/decision_entry.so");
    decision["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/decision_checks.d",
        "tools/host/decision_fixtures.d", "tools/host/mcp_fixtures.d",
        "tools/host/executable_fixtures.d", "tests/decision_test.d"
    ]);
    save("build/sbf/decision-execution.json", decision);
    writeln(toJSON(decision, true));

    auto descriptor = descriptorChecks();
    descriptor["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    descriptor["artifactSha256"] = fileDigest("build/sbf/descriptor_entry.so");
    descriptor["harnessArtifactSha256"] = fileDigest("build/sbf/harness.so");
    descriptor["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/descriptor_checks.d",
        "tools/host/descriptor_fixtures.d", "tools/host/mcp_fixtures.d", "tests/descriptor_test.d",
        "probes/descriptor_entry.d", "source/aea/mcp.d", "tools/host/mcp_checks.d",
        "tools/host/creation_checks.d"
    ]);
    save("build/sbf/descriptor-execution.json", descriptor);
    writeln(toJSON(descriptor, true));

    auto executable = executableChecks();
    executable["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    executable["artifactSha256"] = fileDigest("build/sbf/executable_entry.so");
    executable["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/executable_checks.d",
        "tools/host/executable_fixtures.d", "tests/executable_test.d", "probes/executable_entry.d",
        "docs/research/executable-sources.json"
    ]);
    save("build/sbf/executable-execution.json", executable);
    writeln(toJSON(executable, true));

    auto lifecycle = probeLifecycleChecks();
    lifecycle["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    lifecycle["artifactSha256"] = fileDigest("build/sbf/harness.so");
    lifecycle["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/probe_lifecycle_checks.d",
        "tools/host/probe_lifecycle_fixtures.d", "tests/probe_lifecycle_test.d",
        "tools/host/creation_fixtures.d", "tools/host/discovery_fixtures.d",
        "tools/host/executable_fixtures.d",
        "tools/host/mcp_fixtures.d", "docs/research/probe-pda.json", "docs/research/detail-pda.json",
        "tools/host/capability_fixtures.d", "tests/capability_test.d",
        "docs/research/capability-pda.json", "tools/host/rejection_fixtures.d",
        "tests/executable_rejection_test.d", "docs/research/probe-next-pda.json"
    ]);
    save("build/sbf/probe-lifecycle-execution.json", lifecycle);
    writeln(toJSON(lifecycle, true));

    auto tool = toolChecks();
    tool["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    tool["artifactSha256"] = fileDigest("build/sbf/tool_entry.so");
    tool["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/tool_checks.d",
        "tools/host/tool_fixtures.d", "tests/tool_call_test.d", "tools/host/capability_fixtures.d",
        "tools/host/probe_lifecycle_fixtures.d", "tools/host/executable_fixtures.d",
        "tools/host/creation_fixtures.d", "tools/host/discovery_fixtures.d",
        "tools/host/mcp_fixtures.d"
    ]);
    save("build/sbf/tool-execution.json", tool);
    writeln(toJSON(tool, true));

    auto readAction = readActionChecks();
    readAction["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    readAction["artifactSha256"] = fileDigest("build/sbf/harness.so");
    readAction["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/read_action_checks.d",
        "tools/host/read_action_fixtures.d", "tools/host/tool_fixtures.d",
        "tools/host/capability_fixtures.d",
        "tools/host/oracle_consume_fixtures.d", "tools/host/decision_fixtures.d",
        "docs/research/decision-pdas.json",
        "tools/host/probe_lifecycle_fixtures.d", "tools/host/executable_fixtures.d",
        "tools/host/creation_fixtures.d", "tools/host/discovery_fixtures.d",
        "tools/host/mcp_fixtures.d"
    ]);
    save("build/sbf/read-action-execution.json", readAction);
    writeln(toJSON(readAction, true));

    auto oracle = oracleChecks();
    oracle["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    oracle["artifactSha256"] = fileDigest("build/sbf/oracle_entry.so");
    oracle["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_checks.d",
        "tools/host/oracle_fixtures.d", "tools/host/executable_fixtures.d", "tests/oracle_test.d",
        "docs/research/oracle-account.json"
    ]);
    save("build/sbf/oracle-execution.json", oracle);
    writeln(toJSON(oracle, true));

    auto request = oracleRequestChecks();
    request["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    request["artifactSha256"] = fileDigest("build/sbf/oracle_request_entry.so");
    request["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_request_checks.d",
        "tools/host/oracle_request_fixtures.d", "tools/host/oracle_fixtures.d",
        "tools/host/executable_fixtures.d"
    ]);
    save("build/sbf/oracle_request-execution.json", request);
    writeln(toJSON(request, true));

    auto closed = oracleCloseChecks();
    closed["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    closed["artifactSha256"] = fileDigest("build/sbf/oracle_close_entry.so");
    closed["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_close_checks.d",
        "tools/host/oracle_close_fixtures.d", "tools/host/oracle_fixtures.d",
        "tools/host/executable_fixtures.d"
    ]);
    save("build/sbf/oracle_close-execution.json", closed);
    writeln(toJSON(closed, true));

    auto intent = oracleIntentChecks();
    intent["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    intent["artifactSha256"] = fileDigest("build/sbf/oracle_intent_entry.so");
    intent["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_intent_checks.d",
        "tools/host/oracle_intent_fixtures.d", "tools/host/oracle_fixtures.d",
        "tools/host/executable_fixtures.d", "tools/host/snapshot_fixtures.d",
        "tests/oracle_intent_test.d"
    ]);
    save("build/sbf/oracle_intent-execution.json", intent);
    writeln(toJSON(intent, true));

    auto preparation = oraclePrepareChecks();
    preparation["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    preparation["artifactSha256"] = fileDigest("build/sbf/harness.so");
    preparation["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_prepare_checks.d",
        "tools/host/oracle_prepare_fixtures.d", "tools/host/oracle_intent_fixtures.d",
        "tools/host/oracle_fixtures.d", "tools/host/creation_fixtures.d",
        "tools/host/creation_checks.d",
        "tools/host/mcp_fixtures.d", "tools/host/executable_fixtures.d",
        "tools/host/snapshot_fixtures.d", "docs/research/oracle-pdas.json"
    ]);
    save("build/sbf/oracle-prepare-execution.json", preparation);
    writeln(toJSON(preparation, true));

    auto recovery = oracleAbandonChecks();
    recovery["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    recovery["artifactSha256"] = fileDigest("build/sbf/harness.so");
    recovery["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_abandon_checks.d",
        "tools/host/oracle_abandon_fixtures.d", "tools/host/oracle_prepare_checks.d",
        "tools/host/oracle_prepare_fixtures.d", "tools/host/oracle_intent_fixtures.d",
        "tools/host/oracle_fixtures.d", "tools/host/creation_checks.d",
        "tools/host/creation_fixtures.d", "tools/host/mcp_fixtures.d",
        "tools/host/executable_fixtures.d", "tools/host/snapshot_fixtures.d",
        "docs/research/oracle-pdas.json"
    ]);
    save("build/sbf/oracle-abandon-execution.json", recovery);
    writeln(toJSON(recovery, true));

    auto issued = oracleIssueChecks();
    issued["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    issued["artifactSha256"] = fileDigest("build/sbf/harness.so");
    issued["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_issue_checks.d",
        "tools/host/oracle_issue_fixtures.d", "tools/host/oracle_prepare_checks.d",
        "tools/host/oracle_prepare_fixtures.d", "tools/host/oracle_intent_fixtures.d",
        "tools/host/oracle_fixtures.d", "tools/host/creation_checks.d",
        "tools/host/creation_fixtures.d", "tools/host/mcp_fixtures.d",
        "tools/host/executable_fixtures.d", "tools/host/snapshot_fixtures.d",
        "docs/research/oracle-pdas.json"
    ]);
    save("build/sbf/oracle-issue-execution.json", issued);
    writeln(toJSON(issued, true));

    auto cleanup = oracleCleanupChecks();
    cleanup["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    cleanup["artifactSha256"] = fileDigest("build/sbf/harness.so");
    cleanup["sourceDigests"] = digests([
        "tools/aea.d", "tools/host/vm.d", "tools/host/elf.d", "tools/host/oracle_cleanup_checks.d",
        "tools/host/oracle_cleanup_fixtures.d", "tools/host/oracle_abandon_fixtures.d",
        "tools/host/oracle_consume_fixtures.d", "tools/host/decision_fixtures.d",
        "docs/research/decision-pdas.json",
        "tools/host/oracle_issue_checks.d", "tools/host/oracle_issue_fixtures.d",
        "tools/host/oracle_prepare_checks.d", "tools/host/oracle_prepare_fixtures.d",
        "tools/host/oracle_intent_fixtures.d", "tools/host/oracle_fixtures.d",
        "tools/host/creation_checks.d", "tools/host/creation_fixtures.d",
        "tools/host/mcp_fixtures.d", "tools/host/executable_fixtures.d",
        "tools/host/persistence_fixtures.d", "tools/host/snapshot_fixtures.d",
        "docs/research/oracle-pdas.json"
    ]);
    save("build/sbf/oracle-cleanup-execution.json", cleanup);
    writeln(toJSON(cleanup, true));
    auto consumed = oracleConsumeChecks();
    consumed["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    consumed["artifactSha256"] = fileDigest("build/sbf/harness.so");
    auto consumeSources = cleanup["sourceDigests"].object;
    foreach (file, hash; digests([
        "tools/host/oracle_consume_checks.d", "tools/host/oracle_consume_fixtures.d",
        "tools/host/decision_fixtures.d", "docs/research/decision-pdas.json"
    ]).object)
        consumeSources[file] = hash;
    consumed["sourceDigests"] = JSONValue(consumeSources);
    save("build/sbf/oracle-consume-execution.json", consumed);
    writeln(toJSON(consumed, true));
    auto choices = decisionChoiceChecks();
    choices["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    choices["artifactSha256"] = fileDigest("build/sbf/harness.so");
    auto choiceSources = consumed["sourceDigests"].object.dup;
    foreach (file, hash; digests([
        "tools/host/decision_choice_checks.d", "tools/host/decision_choice_fixtures.d",
        "tests/decision_choice_test.d", "tools/host/read_action_checks.d",
        "tools/host/read_action_fixtures.d", "tools/host/tool_fixtures.d",
        "tools/host/capability_fixtures.d", "tools/host/probe_lifecycle_fixtures.d",
        "tools/host/discovery_fixtures.d"
    ]).object)
        choiceSources[file] = hash;
    choices["sourceDigests"] = JSONValue(choiceSources);
    save("build/sbf/decision-choice-execution.json", choices);
    writeln(toJSON(choices, true));
    auto jobs = jobChecks();
    jobs["artifactSha256"] = fileDigest("build/sbf/job_entry.so");
    jobs["sourceDigests"] = digests([
        "probes/job_entry.d", "source/aea/bytes.d", "source/aea/aggregate.d",
        "source/aea/slonad.d", "source/aea/job_state.d", "source/aea/job_record.d",
        "source/aea/job.d", "source/aea/job_hash.d", "source/aea/hashing.d",
        "source/aea/loader.d", "source/aea/runtime_input.d", "tools/host/job_fixtures.d",
        "tools/host/job_checks.d", "tools/host/elf.d", "tools/host/vm.d", "tests/job_test.d"
    ]);
    save("build/sbf/job-execution.json", jobs);
    writeln(toJSON(jobs, true));
    auto kernel = kernelChecks();
    kernel["artifactSha256"] = fileDigest("build/sbf/kernel.so");
    kernel["sourceDigests"] = digests([
        "tools/host/kernel_checks.d", "tools/host/job_fixtures.d",
        "tools/host/vm.d", "tools/host/elf.d"
    ]);
    save("build/sbf/kernel-execution.json", kernel);
    writeln(toJSON(kernel, true));
    auto worker = workerChecks();
    worker["harnessSha256"] = fileDigest("build/sbf/harness.so");
    worker["kernelSha256"] = fileDigest("build/sbf/kernel.so");
    worker["sourceDigests"] = digests([
        "tools/host/worker_checks.d", "tools/host/worker_fixtures.d",
        "tools/host/job_fixtures.d", "tools/host/snapshot_fixtures.d",
        "tools/host/vm.d", "tools/host/elf.d"
    ]);
    save("build/sbf/worker-execution.json", worker);
    writeln(toJSON(worker, true));
}

JSONValue runCorpus(string name)
{
    const raw = name == "protocol", artifact = "build/sbf/" ~ name ~ "_entry.so";
    auto image = inspectElf(cast(ubyte[]) read(artifact));
    const build = parseJSON(readText("build/sbf/" ~ (raw ? "protocol-build-report.json" : "build-report.json")));
    enforce(digest(image.bytes) == build["artifactSha256"].str, "stale artifact");
    foreach (file, hash; build["sourceDigests"].object)
        enforce(fileDigest(file) == hash.str, "rebuild after changing " ~ file);
    const fixture = "build/fixtures/" ~ (raw ? "protocol-sbf.tsv" : "aggregate.tsv");
    auto rows = readText(fixture).strip.split("\n");
    if (!raw)
        rows ~= readText("build/fixtures/aggregate-generated.tsv").strip.split("\n");
    size_t runs;
    ulong maximum;
    foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        foreach (line; rows)
        {
            const f = line.split("\t");
            enforce(f.length == (raw ? 6 : 4), "fixture columns");
            auto body = unhex(f[1]);
            const expectedStatus = to!ulong(f[2]);
            auto expected = unhex(f[3]);
            auto data = raw ? body : little(0) ~ little(body.length) ~ body ~ new ubyte[32];
            auto post = data.dup;
            if (raw)
            {
                const at = to!size_t(f[4]);
                auto change = unhex(f[5]);
                enforce(at <= post.length && change.length <= post.length - at, "postimage range");
                post[at .. at + change.length] = change;
            }
            VmResult result;
            try
            {
                result = host.vm.execute(image, data, raw, fill);
            }
            catch (Exception e)
            {
                throw new Exception(f[0] ~ ": " ~ e.msg);
            }
            enforce(result.status == expectedStatus, f[0] ~ ": status " ~ to!string(result.status));
            enforce(result.output == expected, f[0] ~ ": return bytes");
            enforce(result.input == post, f[0] ~ ": account postimage");
            enforce(result.calls == (expectedStatus == 0 ? 1 : 0), f[0] ~ ": return call count");
            maximum = max(maximum, result.instructions);
            runs++;
        }
    if (!raw)
        foreach (fill; [cast(ubyte) 0, cast(ubyte) 165])
        {
            auto result = host.vm.execute(image, little(1), false, fill);
            enforce(result.status == 101 && result.calls == 0, "nonzero account rejection");
            runs++;
        }
    auto report = jsonObject();
    report["capturedAt"] = Clock.currTime.toUTC.toISOExtString();
    report["artifactSha256"] = digest(image.bytes);
    report["runtime"] = "D bounded SBF v0 test interpreter; not Slonana's runtime";
    report["runs"] = runs;
    report["fixtures"] = rows.length;
    report["maximum_vm_instructions"] = maximum;
    report["modes"] = JSONValue(["interpreter"]);
    report["stack_fill"] = JSONValue([0, 165]);
    report["heap_bytes"] = 0;
    report["return_bytes_checked"] = true;
    report["input_postimage_checked"] = true;
    report["jitExecution"] = false;
    report["liveSlonanaExecution"] = false;
    report["cpiExecution"] = false;
    report["fixtureSha256"] = fileDigest(fixture);
    report["sourceDigests"] = digests(["tools/aea.d", "tools/host/elf.d", "tools/host/vm.d"]);
    if (!raw)
    {
        report["generatedFixtureSha256"] = fileDigest("build/fixtures/aggregate-generated.tsv");
        report["generatorSha256"] = fileDigest("tools/host/corpus.d");
    }
    save("build/sbf/" ~ name ~ "-d-execution.json", report);
    writeln(toJSON(report, true));
    return report;
}

private Artifact builtArtifact(string name, ulong capacityFactor)
{
    const path = "build/sbf/" ~ name ~ ".so";
    enforce(exists(path), "missing " ~ path ~ "; run make build-sbf first");
    const elf = cast(const(ubyte)[]) read(path);
    verifyWorkerPin(name, elf);
    return Artifact(name, digest(elf), elf.length, elf.length * capacityFactor);
}

/// Read-only. Takes the deployer's address, never its key.
void deployPreflightCommand()
{
    const deployer = environment.get("SLON_DEPLOYER", "");
    enforce(deployer.length != 0, "set SLON_DEPLOYER to the deploying wallet's address");
    // The worker adapter accepts the kernel only at exact capacity; the harness keeps room to grow.
    auto report = deployPreflight(environment.get("SLON_RPC", "https://rpc.slonana.com"), deployer,
            [builtArtifact("kernel", 1), builtArtifact("harness", 2)]);
    mkdirRecurse("build");
    save("build/deploy-preflight.json", report);
    writeln(toJSON(report["funding"], true));
    const broken = brokenAssumptions(report["upgradeableLoader"]);
    enforce(broken.length == 0,
            "the harness assumes what this network does not do (docs/RESEARCH.md R-13): " ~ broken.join(
            "; "));
    enforce(report["funding"]["funded"].boolean, "the deployer is short by "
            ~ report["funding"]["shortfallLamports"].toString ~ " lamports");
    writeln("PASS deploy preflight: rules match the network and the deployer covers rent and fees");
}

/// Breaks one kernel rule at a time through an overlay of that single file and requires a red test.
void kernelMutants(Tools t)
{
    string[] sources;
    foreach (name; ["job", "job_transition", "job_offer", "job_state", "worker_job"])
        sources ~= readText("source/aea/" ~ name ~ ".d");
    const unbroken = unbrokenRules(sources);
    enforce(unbroken.length == 0, "no mutation breaks these rules and no waiver excuses them: " ~ unbroken
            .join(", "));
    bool[string] seen;
    string[] tests;
    foreach (ref mutation; kernelMutations)
        foreach (name; mutation.kills)
            if (name !in seen)
            {
                seen[name] = true;
                tests ~= name;
            }
    mkdirRecurse("build/kernel-mutants");
    foreach (name; parallel(tests, 1))
    {
        const binary = "build/kernel-mutants/baseline-" ~ name;
        run([
            t.ldc, "-O2", "-boundscheck=on", "-Isource", "-Itools", "-i",
            "-od=build/kernel-mutants/baseline-" ~ name ~ "-obj", "tests/" ~ name ~ "_test.d",
            "-of=" ~ binary
        ]);
        const result = execute([binary], maxOutput: 8 * 1024 * 1024);
        enforce(result.status == 0, "the unmodified " ~ name ~ " test must pass before mutants mean anything");
    }
    string[] controls;
    foreach (ref mutation; kernelMutations)
        foreach (name; mutation.kills)
            if (!controls.canFind(mutation.file ~ "|" ~ name))
                controls ~= mutation.file ~ "|" ~ name;
    const mutantCount = kernelMutations.length;
    auto caught = new bool[mutantCount];
    auto how = new string[mutantCount];
    auto clean = new bool[controls.length];

    auto testRun(string overlay, string name)
    {
        const binary = overlay ~ name;
        run([
            t.ldc, "-O2", "-boundscheck=on", "-I" ~ overlay ~ "source", "-Isource", "-Itools",
            "-i", "-od=" ~ overlay ~ name ~ "-obj", "tests/" ~ name ~ "_test.d", "-of=" ~ binary
        ]);
        return execute([binary], maxOutput: 8 * 1024 * 1024);
    }

    // Controls run beside the mutants: an unmodified overlay must stay green if the runs are isolated.
    foreach (index; parallel(iota(mutantCount + controls.length), 1))
    {
        if (index >= mutantCount)
        {
            const parts = controls[index - mutantCount].split("|");
            const overlay = "build/kernel-mutants/control-" ~ (index - mutantCount).to!string ~ "/";
            mkdirRecurse(dirName(buildPath(overlay, parts[0])));
            write(buildPath(overlay, parts[0]), readText(parts[0]));
            clean[index - mutantCount] = testRun(overlay, parts[1]).status == 0;
            continue;
        }
        ref mutation = kernelMutations[index];
        const overlay = "build/kernel-mutants/" ~ index.to!string ~ "/";
        const target = buildPath(overlay, mutation.file);
        mkdirRecurse(dirName(target));
        write(target, mutated(readText(mutation.file), mutation));
        bool red, asserts;
        string other;
        foreach (name; mutation.kills)
        {
            const result = testRun(overlay, name);
            if (result.status == 0)
                continue;
            red = true;
            if (result.output.canFind("AssertError"))
                asserts = true;
            else if (other.length == 0)
                other = "status " ~ result.status.to!string ~ ": " ~ result.output.split("\n")[0];
        }
        caught[index] = red;
        how[index] = asserts ? "" : other;
    }
    foreach (index, ok; clean)
        enforce(ok, "an unmodified copy of " ~ controls[index] ~ " fails, so parallel runs are not isolated");
    string[] missed;
    size_t asserted;
    foreach (index, ref mutation; kernelMutations)
    {
        writeln(caught[index] ? "caught  " : "MISSED  ", mutation.rule,
                how[index].length ? "  [" ~ how[index] ~ "]" : "");
        if (!caught[index])
            missed ~= mutation.rule;
        else if (how[index].length == 0)
            asserted++;
    }
    enforce(missed.length == 0, "no native test fails for: " ~ missed.join("; "));
    writeln("PASS ", kernelMutations.length, " deliberate kernel defects, each caught by a native test (",
            asserted, " by an assertion); ", controls.length, " unmodified controls stayed green");
}

/// Breaks one adapter rule at a time in a copy of the source and requires red checks.
void workerMutants(Tools t)
{
    enforce(exists("build/sbf/kernel.so") && exists("build/sbf/harness.so"), "run make build-sbf first");
    enforce(workerFailures("build/sbf/harness.so").length == 0, "the unmodified harness must pass");
    JSONValue[] rows;
    string[] missed;
    foreach (index, ref mutation; workerMutations)
    {
        const root = "build/mutants/" ~ index.to!string;
        foreach (tree; ["source", "programs"])
            foreach (entry; dirEntries(tree, "*.d", SpanMode.depth))
            {
                const target = buildPath(root, entry.name);
                mkdirRecurse(dirName(target));
                const text = readText(entry.name);
                write(target, entry.name == mutation.file ? mutated(text, mutation) : text);
            }
        const artifact = root ~ "/harness.so";
        linkSbf(t, sbfFlags(root ~ "/source", root ~ "/programs/harness.d"), root ~ "/harness.o", artifact);
        const failures = workerFailures(artifact);
        const alive = survivors(mutation, failures);
        foreach (name; alive)
            missed ~= mutation.rule ~ ": no failing case mentions \"" ~ name ~ "\"";
        rows ~= JSONValue([
            "rule": JSONValue(mutation.rule),
            "file": JSONValue(mutation.file),
            "failingCases": JSONValue(failures.length),
            "caughtWhereIntended": JSONValue(alive.length == 0)
        ]);
        writeln(alive.length == 0 ? "caught  " : "MISSED  ", mutation.rule, " (", failures.length, " failing cases)");
    }
    auto report = parseJSON("{}");
    report["mutations"] = JSONValue(rows);
    report["harnessSha256"] = fileDigest("build/sbf/harness.so");
    report["sourceDigests"] = digests([
        "tools/host/worker_mutations.d", "tools/host/worker_fixtures.d", "tools/host/worker_checks.d"
    ]);
    save("build/sbf/worker-mutants.json", report);
    enforce(missed.length == 0, missed.join("\n"));
    writeln("PASS ", rows.length, " deliberate worker adapter defects, each caught by the case written for it");
}

int main(string[] args)
{
    try
    {
        enforce(args.length == 2, "usage: aea-tool fixtures|test|build-sbf|test-sbf|check|check-docs"
                ~ "|inspect-network|deploy-preflight|test-worker-mutants|test-kernel-mutants|format|lint");
        const command = args[1];
        if (command == "format" || command == "lint")
        {
            checkStyle(command == "format");
            return 0;
        }
        if (command == "fixtures")
        {
            fixtures();
            return 0;
        }
        if (command == "check-docs")
        {
            checkDocs();
            return 0;
        }
        if (command == "deploy-preflight")
        {
            deployPreflightCommand();
            return 0;
        }
        if (command == "inspect-network")
        {
            mkdirRecurse("build");
            auto report = inspectNetwork(environment.get("SLON_RPC", "https://rpc.slonana.com"));
            save("build/network-observation.json", report);
            writeln(toJSON(report, true));
            const broken = brokenAssumptions(report["upgradeableLoader"]);
            enforce(broken.length == 0,
                    "the harness assumes what this network does not do (docs/RESEARCH.md R-13): " ~ broken
                    .join(
                        "; "));
            return 0;
        }
        auto t = toolchain();
        switch (command)
        {
        case "test":
            nativeTests(t);
            break;
        case "build-sbf":
            buildSbf(t);
            break;
        case "test-sbf":
            fixtures();
            buildSbf(t);
            vmChecks(t);
            runCorpus("aggregate");
            runCorpus("protocol");
            break;
        case "test-kernel-mutants":
            kernelMutants(t);
            break;
        case "test-worker-mutants":
            workerMutants(t);
            break;
        case "check":
            timed("style", () => checkStyle(false));
            timed("native tests", () => nativeTests(t));
            timed("build sbf", () => buildSbf(t));
            timed("kernel mutants", () => kernelMutants(t));
            timed("vm checks", () => vmChecks(t));
            timed("aggregate corpus", () { runCorpus("aggregate"); });
            timed("protocol corpus", () { runCorpus("protocol"); });
            break;
        default:
            throw new Exception("unknown command: " ~ command);
        }
        return 0;
    }
    catch (Exception e)
    {
        stderr.writeln(e.msg);
        return 1;
    }
}
