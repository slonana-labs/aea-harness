# The harness as an on-chain MCP program

The harness both consumes AEA tools and exposes its own tools. Its executable
answers accountless `tools/list` and `tools/detail` instructions through return
data. Descriptions live in the compiled D program; a web server or repository
manifest cannot replace them. The node's MCP gateway translates those descriptions
into an unsigned instruction blueprint. A wallet or another program supplies the
accounts, encodes the arguments, and signs according to the harness's rules.

The implementation is in [mcp.d](../source/aea/mcp.d) and the
[public entrypoint](../programs/harness.d). It follows the
[AEA protocol](https://slonana.com/docs/aea). Local compiled execution is covered
by the [MCP evidence receipt](research/mcp-execution.json). Deployment, actual
gateway discovery and AEA registration remain release requirements; this repository
does not yet identify a deployed harness program.

The [deployment preflight](research/deployment-preflight.json) records the checked
network, artifact and rent estimates. The configured signer had zero SLON at the
recorded slot; deployment awaits a funded signer. These observations are dated,
not a current balance or final cost guarantee.

```mermaid
sequenceDiagram
    participant Client as Wallet or agent
    participant Registry as AEA registry
    participant Gateway as Node MCP gateway
    participant Harness as D harness program
    Client->>Registry: Find registered program and authority
    Registry-->>Client: Program ID, kind, name, URI
    Client->>Gateway: tools/list for program ID
    Gateway->>Harness: Accountless tools/list
    Harness-->>Gateway: Index in return data
    loop Each advertised opcode
        Gateway->>Harness: Accountless tools/detail + opcode
        Harness-->>Gateway: Ordered typed fields and roles
    end
    Gateway-->>Client: MCP tools and unsigned instruction blueprint
    Client->>Harness: Signed wallet opcode or agent name selector
    Harness->>Harness: Authenticate accounts, revisions and policy
    Harness->>Harness: Pure handler then bounded effect interpretation
```

## Discovery and dispatch

| Request | Exact instruction bytes | Accounts | Result |
|---|---|---|---|
| `tools/list` | `15 b3 a2 38 27 ea 6a f3` | None | Versioned index of implemented tools |
| `tools/detail` | `d8 ba 1d 86 ee b0 ff f3`, then one opcode | None | Full document containing exactly one tool |
| Wallet mutation | One opcode, then ABI fields in `p` order | Exact declared roles | Existing authenticated mutation path |
| Agent mutation | Eight-byte little-endian FNV-1a of the tool name, then the same ABI fields | Same roles | Same handler and account postimage as wallet dispatch |

Every document includes version `2024-11-05` and fits the 1,024-byte return-data
ceiling. Unknown detail opcodes, trailing selector bytes and descriptions supplied
with accounts are rejected. Discovery performs no CPI, clock read or state write.
Publication failure is an error. Literal bytes are emitted into bounded stack
storage; descriptions require no heap or runtime JSON generation.

The 30-tool index uses 971 bytes and 161 JSON tokens. The harness's bounded
[JSON parser](JSON.md) accepts at most 163 tokens within the same 1,024-byte input
ceiling. Catalog tests check both limits and parse every published document;
adding a tool requires preserving both bounds without dropping canonical fields.
Syntax acceptance is separate from generic capability admission: `prepare_worker`
has nine accounts and requires its specialized worker adapter. The generic
descriptor adapter retains its eight-account limit and rejects that layout with
an explicit capacity error. Its public MCP description remains discoverable.

Agent selection borrows a view of the existing instruction. It neither rewrites
the instruction buffer nor moves account data. The effective opcode is separate
from that view's opaque prefix byte. Both paths retain all exact-length, version,
revision, authority, deadline and balance checks in the existing interpreters.

## Enabled tools

The hexadecimal opcode is distinct from a payload's decimal length. All integers
use little-endian encoding. Boolean data is one byte, `0` or `1`. A data `pubkey`
is exactly 32 bytes, not an additional account. The caller must encode each
`p` field in its emitted order; the gateway blueprint does not sign or broadcast.

| Name | Opcode | Roles, in order | Required version / payload length |
|---|---|---|---|
| `create` | `00` | Five writable PDAs (Core, action, receipts, treasury, discovery), admin signer/writable and payer, readonly System executable | `2 / 112` |
| `create_control` | `30` | Same five writable PDAs, admin signer, distinct payer signer/writable, readonly System executable | `2 / 112` |
| `configure` | `01` | Core, action, receipts writable; treasury readonly; admin signer | `1 / 96` |
| `coordinate` | `02` | Core, action, receipts writable; treasury readonly | `1 / 16` |
| `discover` | `03` | Core readonly; discovery writable; registry index readonly | `1 / 17`, operation `0` |
| `discover_config` | `31` | Same discovery roles plus admin signer | `1 / 25`, operation `1` |
| `prepare_read` | `05` | Core/action writable; receipts/treasury/capability/target/ProgramData readonly; admin signer | `1 / 68 + instruction_length + account_count * 64` |
| `execute_read` | `06` | Core/action writable; capability/target/ProgramData and four input slots readonly | `1 / 24` |
| `probe_prepare` | `32` | Core readonly; discovery/attempt writable; target readonly executable; payer signer/writable; ProgramData readonly | `1 / 33`, operation `0` |
| `probe_run` | `33` | Core readonly; discovery/attempt writable; target readonly executable; ProgramData readonly | `1 / 25`, operation `1` |
| `probe_expire` | `34` | Core readonly; discovery/attempt writable | `1 / 25`, operation `2` |
| `probe_prep_raw` | `35` | Preparation roles without ProgramData, for legacy loaders | `1 / 33`, operation `0` |
| `probe_run_raw` | `36` | Run roles without ProgramData, for legacy loaders | `1 / 25`, operation `1` |
| `detail_prepare` | `37` | Core/parent list readonly; child writable; target readonly executable; payer signer/writable; ProgramData readonly | `1 / 34`, operation `3` |
| `detail_run` | `38` | Core/parent list readonly; child writable; target readonly executable; ProgramData readonly | `1 / 25`, operation `4` |
| `detail_expire` | `39` | Core/parent list readonly; child writable | `1 / 25`, operation `5` |
| `detail_prep_raw` | `3a` | Detail preparation roles without ProgramData, for legacy loaders | `1 / 34`, operation `3` |
| `detail_run_raw` | `3b` | Detail run roles without ProgramData, for legacy loaders | `1 / 25`, operation `4` |
| `cap_admit` | `3c` | Core/parent list readonly; fresh capability writable; detail readonly; payer signer/writable | `1 / 32` |
| `expire` | `07` | Core, action, receipts writable; treasury readonly | `1 / 16` |
| `prepare_infer` | `08` | Core/action/question/treasury writable; purse/receipts readonly; admin signer; response readonly | `3 / 124 + request_length` |
| `issue_infer` | `3d` | Core/action readonly; question/treasury/purse writable; receipts readonly; native registry/response writable; no signer | `1 / 24` |
| `cleanup_infer` | `3e` | Core/action/question/treasury/purse/response writable; receipts readonly; no signer | `1 / 24` |
| `consume_infer` | `09` | Core/action/question/treasury/purse/response/decision writable; receipts readonly; no signer | `1 / 24` |
| `admit_decision` | `0a` | Core/action writable; receipts/treasury/capability/target/ProgramData/decision readonly; no signer | `1 / 27 + choices_length` |
| `pause` | `0b` | Maintenance roles plus admin signer | `1 / 17` |
| `abandon_infer` | `0e` | Core/action/question writable; receipts/treasury readonly; no signer | `1 / 24` |
| `archive` | `0f` | Core, action, receipts writable; treasury readonly | `1 / 16` |
| `prepare_worker` | `10` | Core/action writable, receipts/kernel/ProgramData/treasury/job/worker readonly, admin signer | `1 / 92` |
| `execute_worker` | `11` | Core/action/treasury writable, kernel/ProgramData readonly, job writable, worker readonly | `1 / 16` |

Both worker instructions begin their payload with the expected Core and action
revisions (LE64). Preparation appends five LE64 values in sequence. These are the offered-job
revision, last execution slot, minimum profit in lamports, maximum quoted cost
in lamports and minimum preparation slack in slots. Two LE16 values follow
(minimum margin in basis points and reserved zero), then the 32-byte terms hash.
The worker accepts the exact compiled kernel under an immutable upgradeable-loader
ProgramData account with exact ELF capacity. See [funded work](OBLIGATIONS.md#working-for-a-funded-job).

The creation fields and derivations are specified in [CREATION](CREATION.md).
Maintenance uses [PERSISTENCE](PERSISTENCE.md), and discovery uses
[REGISTRY](REGISTRY.md). `30` and `31` provide fixed role descriptions for existing
controller creation and administrator cadence configuration. The older `00`
seven-account form and `03` configuration subcommand remain accepted for existing
callers. The controller wrapper requires a separate payer; the cadence wrapper
rejects the scan subcommand. Proposed job/swarm opcodes retain their assignments.
Probe aliases select the exact operation and role count for the generic `04`
[durable lifecycle](PROBING.md#public-lifecycle). They expose list observation and
timeout, not paid tool execution. The payer cap covers preparation's rent deficit;
no payer or treasury authority reaches the probed executable.
List preparation can instead persist an [incompatible-head observation](PROBING.md#incompatible-queue-heads)
and advance the queue without target CPI. `probe_prep_raw` covers observations
without ProgramData, including missing targets and self-discovery. Supported
upgradeable targets still require their exact ProgramData account.
Detail aliases use a retained list account and ordinal to select their opcode.
They verify the parent response hash and preserve both records; a successful
description fetch confers no capability or spending authority.

`cap_admit` authenticates retained list/detail evidence and persists a canonical
typed inventory record under a fresh PDA. Its payload binds Core, list and detail
revisions and a maximum rent debit. The [capability contract](CAPABILITIES.md)
defines its classifications and commitments. Admission grants no signer or
execution authority; the payer only funds the inventory account.

The [readonly action ABI](READ_ACTIONS.md) specifies preparation's compact `bytes`
tail, the exact-result digest, and execution's duplicate target placeholders.
Preparation requires the configured controller signature; execution is permissionless
for an authenticated committed intent. Both retain revision and deadline checks.

[`prepare_infer`](ORACLE_INTENTS.md#public-preparation) reserves an action and
funds its retained question from the treasury. The controller signs the exact
native request and commitment hashes. [`issue_infer`](ORACLE_INTENTS.md#native-request-submission)
funds the exact purse shortfall and submits that retained request to the native
oracle, publishing Pending only after verified CPI. Neither step retains a
decision. `abandon_infer` handles a never-issued question strictly after its
deadline: verify its admitted commitments, account for storage cost, release the
reservation and preserve evidence for archival. It performs no CPI and cannot
cancel a Pending request. [`cleanup_infer`](ORACLE_INTENTS.md#issued-request-cleanup)
handles failed, native-expired or stale issued requests: authenticate terminal
evidence, Close, drain the purse to the treasury and settle expenses. It preserves
usable advice and requires external native Expire for overdue pending responses.
[`consume_infer`](DECISIONS.md#public-consumption-and-custody) retains a ready
response as owned advice or parse-rejection evidence before Close. Preparation
commits its response format and storage cap. Consumption provisions the decision
PDA, drains the purse and settles exact costs; it does not execute model proposals.
[`admit_decision`](DECISION_CHOICES.md) checks a retained call against an explicitly
delegated menu and prepares one next readonly action. Permission is committed
before inference; retained advice without that permission cannot authorize a call.

No descriptor advertises paid tool execution,
disputes or swarms before those instructions exist. `coordinate` currently performs maintenance;
it does not install a timer. `expire` does not release reserved funds. `archive`
cannot bypass recovery. The declared zero service fee does not mean a transaction
is free: transaction fees and capped creation/probe/inventory/question funding still apply.

Multisig control is an authenticated program signature, not a boolean argument.
A controller executes the harness instruction through CPI and signs its configured
admin PDA. Human co-signers satisfy the controller's own policy. They do not
directly substitute for that PDA. A separate payer funds controller creation;
the harness still enforces the submitted debit cap and rent requirements.

The descriptors expose instance-dependent roles through typed `p` fields. They
do not invent fixed addresses for Core, action or discovery accounts. A consumer
that understands only the legacy compact `a` field cannot safely construct these
calls; it must support typed role binding or reject them. Descriptor text never
grants permission to substitute a payer, treasury or administrator.

## Registration and release identity

Register the **deployed executable program ID**, with kind `Agent` (`1`), name
`aea_harness_v2`, and the versioned documentation URI. A Core PDA is an agent
instance, not a separate executable; registering it as an executable MCP program
would produce an unusable discovery endpoint. Instance identity and future metrics
must bind both the program and canonical Core PDA.

```mermaid
flowchart LR
    Build["Pinned D build and passing receipts"] --> Verify["Actual loader and account semantics"]
    Verify --> Deploy["Deploy program; record code digest and upgrade authority"]
    Deploy --> Register["AEA entry and shared index membership"]
    Register --> Discover["Read back listing; query live list and every detail"]
    Discover --> Manifest["Release manifest binds program, registry, schemas and transaction evidence"]
    Manifest --> Create["Create paused wallet/controller instances"]
```

The CLI supports deployment with AEA registration. The inspected gateway and
deployment behavior is pinned in the [source manifest](research/mcp-sources.json).
The release command must use the reviewed artifact and explicit network, signer
and program identity:

```sh
slonana -u https://rpc.slonana.com -k "$DEPLOY_SIGNER" program deploy build/sbf/harness.so \
  --program-keypair "$HARNESS_PROGRAM_KEYPAIR" --aea-kind Agent \
  --aea-name aea_harness_v2 \
  --aea-uri "https://github.com/slonana-labs/aea-harness/blob/$HARNESS_RELEASE_COMMIT/docs/MCP.md"
```

This is an actual deployment command, not a dry run. The release must pin network
genesis, quote rent/fees, select upgrade authority and artifact capacity, and record
the resulting executable/ProgramData identities. A successful process exit is
insufficient: read back the registry entry and shared index membership, compare
program/authority/kind/name/URI, and obtain every live descriptor through
`https://rpc.slonana.com/mcp/<PROGRAM_ID>`. Record transaction signatures, confirmed
slots, deployed code digest and descriptor digests in the deployment manifest.
Use a commit-pinned documentation URI in that manifest.

Registration proves discoverability, not executable control, safe economics or
audited code. Another party can create registry entries; a conflicting listing
must be reconciled with its authority rather than silently accepted. After an
upgrade, recheck code identity, descriptors and registry binding. A registration
failure after deployment is a partial release requiring repair and readback, not
permission to deploy a second identity automatically. The harness must not be
reported as registered until these observations exist.
