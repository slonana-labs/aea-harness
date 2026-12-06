# AEA Harness specification

**Status:** harness requirements and proposed ABI. The bounded service predicate,
account/wire codecs, CPI boundary and core/action metadata transitions have native
and SBF tests; see [evidence](IMPLEMENTATION.md) and [implemented state layouts](STATE.md).
The full harness ABI and custody kernel remain incomplete; implemented subsets
are identified below. Research baseline: 2026-12-05.

`MUST`, `MUST NOT`, and `SHOULD` describe requirements for the future implementation.
Existing Slonana wire formats are identified separately from proposed harness
formats. Where compatibility has not been established, the implementation MUST
fail closed or disable that profile; it MUST NOT substitute an imaginary API.

## 1. Scope and implementation profile

The initial release has a D SBF harness hosting separately accounted agents, each with
one outstanding external action and one outstanding inference request at a time.
It supports on-chain AEA CPI tools, oracle-delivered inference, prepaid jobs,
durable receipts, and bounded self-scheduling. Optional modules add verified AEA
task/review adapters, enforceable disputes, and on-chain swarm agreements.

Protected customer escrow requires a separate minimal immutable D obligation
kernel by M4. The harness's upgrade authority MUST NOT control that kernel or
replace an active agreement's verifier. Agent-owned capital remains subject to
harness upgrade authority until that authority is removed.

Section 17 and [SELF_REVIEW.md](SELF_REVIEW.md) specify lifecycle constraints,
counterexamples, and release gates. No runtime verification is implied.

The planning pipeline is serial: discovery, inference, and external execution do
not share the journal concurrently. A separately reserved bounded maintenance
record handles obligatory refunds, deadlines, and cleanup without waiting for
that pipeline. Expired oracle records may remain as tracked cleanup obligations.

The target is the SLON network identified by a deployment manifest, not a host
name alone. Observed genesis on 2026-12-05:
`91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n`.
The build MUST bind the supported runtime profile, feature requirements, external
program identities, and adapter versions. A deployment MUST verify that profile
against the chain before activation. A program cannot call JSON-RPC from its
execution context to check these facts.

### D requirements

- Business handlers MUST be `pure @safe nothrow @nogc`, accept const state and
  return `Result!(Plan!State)` through an explicit output destination. Plans own
  bounded next state and inert effects; the runtime interpreter alone performs IO.
- Known phases, outcomes and commands MUST be matched exhaustively. Reject
  arbitrary wire tags before closed enum matches; split shared invariants into
  named short checks with bounds established before arithmetic and byte access.
- All unsafe account decoding and syscalls MUST remain in a small reviewed boundary.
- Use LDC targeting SBF and a pinned compatible linker/SDK; native D compilation
  alone MUST NOT count as a successful on-chain build.
- No mutable global state, runtime GC, exception handling, hidden allocations,
  unbounded recursion, wall-clock reads, or floating-point monetary arithmetic.
- Use explicit LE codecs, checked arithmetic, bounded buffers, and tagged errors.
- Schema strings MUST be fixed immutable arrays; each discovery return MUST fit
  1,024 bytes. Do not rely on D string-slice relocation behavior.
- Use the bounded [Slonad implementation](DEVELOPMENT.md): total error/value
  matching, ordered effect composition and failure without a partial plan.
  Effect interpretation MUST authenticate observations and verify revisions;
  passing the pure handler does not establish account authority or rollback.
- `sol_timer_create`, `sol_watcher_create`, and ring-buffer syscalls MUST NOT be
  emitted under the currently documented runtime profile.

References: [Programs](https://slonana.com/docs/programs),
[AEA build guide](https://slonana.com/docs/aea),
[D book](https://slonana.com/book).

## 2. Identity, ownership, and account model

Every agent has a stable `agent_id` derived from an immutable origin authority
and creation nonce under this program. Current `admin_authority` is separate and
may be a wallet or multisig controller PDA; rotation MUST NOT change agent identity.
The exact PDA seeds and bumps MUST be fixed in ABI
fixtures before M1; proposed seed domains are below. Seed components MUST use
explicit length/domain separation and stay within runtime seed limits.

| Account | Proposed seed domain | Owner and purpose |
|---|---|---|
| AgentCore | `aea-h2-agent`, origin authority, creation nonce | Harness; stable identity, current admin authority, mode, phase, policy revision, ledger, active IDs, cursors |
| Policy | `aea-h2-policy`, agent ID | Harness; goals, limits, provider/adapter profiles, governance |
| Treasury | `aea-h2-vault`, agent ID | System-owned PDA; unrestricted agent cash, never signed to a stranger |
| TimerBond | `aea-h2-bond`, agent ID | System-owned PDA; sole authority for agent timers |
| OraclePurse | `aea-h2-oracle`, agent ID | System-owned PDA; pays only the pinned oracle program |
| ActionPurse | `aea-h2-spend`, agent ID, action sequence | System-owned PDA; only the current action's admitted exposure |
| ActionJournal | `aea-h2-action`, agent ID | Harness; committed intent, complete bounded execution snapshot, result |
| CapabilityPage | `aea-h2-caps`, agent ID, page | Harness; verified descriptors and versioned capability records |
| Capability inventory record | `aea-h2-cap`, agent ID, list nonce plus opcode | Implemented immutable typed claim and source commitments; page indexing remains pending |
| ReceiptPage | `aea-h2-log`, agent ID, page | Harness; append-only receipts and prior-page commitment |
| FactPage | `aea-h2-facts`, agent ID, page | Harness; current facts, evidence links, expiry |
| ProviderPage | `aea-h2-peers`, agent ID, page | Harness; outcome statistics, costs, identity correlations, quarantine |
| Job | `aea-h2-job`, agent ID, sequence | Harness or pinned agreement program; acceptance terms and obligations |
| Obligation escrow | Kernel-defined domains | Immutable kernel; customer funds, verifier, deadlines, and non-bypassable settlement |
| Maintenance record | `aea-h2-maint`, agent ID | Harness; bounded priority recovery and reserved terminal receipt space |
| EvidencePage | `aea-h2-proof`, case ID, page | Immutable kernel for protected agreements; harness-local evidence has explicit upgrade trust |
| Inbox/Outbox | `aea-h2-msg`, agent ID, page | Proposed messaging program or harness; authenticated durable messages |
| SwarmAgreement | `aea-h2-swarm`, agreement ID | Proposed/pinned agreement program; shared terms and scoped escrow |

Escrowed customer or swarm money MUST NOT be merged into unencumbered Treasury.
PDA derivation MUST NOT be confused with create-with-seed addresses used by some
existing AEA programs. The adapters MUST implement each program's actual format.

### Common header for new harness-owned records

The following 64-byte prefix is proposed for harness-owned serialized accounts.
System-owned purses and existing third-party accounts do not use this header.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | Magic: ASCII `AEAHARN2` |
| 8 | 2 | Schema version, LE u16, initially 1 |
| 10 | 1 | Account kind |
| 11 | 1 | Flags |
| 12 | 2 | Header length, 64 |
| 14 | 2 | Reserved, zero |
| 16 | 4 | Payload length, LE u32 |
| 20 | 8 | Revision, LE u64 |
| 28 | 32 | Agent ID |
| 60 | 4 | Reserved, zero |

Payload codecs MUST declare every field width, maximum, and padding byte in M1
fixtures. The logical schemas below define requirements, not a license to use
compiler struct layout. Unsupported schema versions and nonzero reserved bytes
MUST be rejected until explicitly supported by migration.

### State and storage budgets

Initial *proposed* allocation ceilings, subject to measured compute/rent gates:
AgentCore 4 KiB; Policy 4 KiB; ActionJournal 8 KiB; capability/fact/provider pages
8 KiB each. The implemented bounded profile uses a 352-byte Core, 1,440-byte action
record and a 9,136-byte receipt page: a 112-byte header plus six 1,504-byte slots.
Each slot retains the full action record and two chain digests. Larger evidence
and page rotation require separately funded, bounded storage.
The [retained oracle-question codec](ORACLE_INTENTS.md) uses 6,144 bytes,
including a 576-byte header and up to 4,740 bytes of exact Request wire. Its
public account provisioning and rent funding remain integration work.
Records MUST use fixed bounds and a separately calculated rent reserve.
Broader account ceilings remain design targets; the bounded layouts have D-VM
coverage but no actual-bank cost or deployment proof.

The journal MUST contain enough execution data that Act does not need a separate
capability page or receipt page. A completed journal MUST be appended to durable
receipts before it is reused. Lack of receipt capacity blocks new work, not
settlement of existing work. Evidence is chunked and charged before admission.

Core MUST hold the bounded authoritative hot policy needed on every execution:
pause/mode, policy epoch/hash, reserve and debit caps, current reservations, and
the active operation commitment. Detailed policy lives in Policy. A separate
validated planning phase reads Policy and writes a hash-bound journal snapshot;
Execute MUST compare that snapshot to Core. The account budgets below therefore
do not require a ninth Policy account during untrusted execution.

## 3. Policy and authorization

Policy contains:

- `admin_authority`, `authority_profile`, `upgrade_policy`, `policy_epoch`, `goal_hash`, bounded goal text;
- allowed activity profiles and goal predicates;
- per-action, per-provider, per-window, exploration, and maximum-loss limits;
- liquid survival floor, cleanup floor, dispute floor, storage budget;
- maximum outstanding obligations and reserved capital;
- approved oracle profiles, model/provider versions where available, and pricing;
- allowed ABI adapters, trust tiers, executable-version verification modes;
- inference cadence, backoff, freshness, deadlines, and exposure thresholds;
- message and swarm limits, retention rules, and closure beneficiary.

Owner authorization MUST verify the exact current administrative signer and agent
association. In multisig mode this signer is the bound controller PDA executing
an approved call through CPI, not an arbitrary member or a claimed approval list.
Controller identity, verification semantics, and upgrade trust MUST pass Section
18. References to "owner signer" below include this authenticated controller path.
A goal
change MUST NOT erase liabilities, evidence, adverse outcomes, or receipts.
Policy increases or changes to adapters/endpoints MUST advance `policy_epoch`;
pending requests and actions referring to an older epoch become unusable for new
spending. Existing lawful settlement and refund paths remain available.

Permissionless phase handlers MUST derive the allowed transition from committed
state. A caller-supplied action, account list, or model answer is never sufficient.
Only one successful transition may consume a `(agent_id, phase, sequence)` tuple.
All handlers MUST validate account owners, PDA seeds, keys, lengths, aliasing,
required privileges, and monotone revisions before mutation.

The initial profile rejects indirect self-invocation from an untrusted callee.
Runtime call-depth or instruction-context checks MUST be established in M0.
If unavailable, the implementation MUST demonstrate an equivalent reentrancy
guard and account-exclusion proof; otherwise generic untrusted CPI stays disabled.

### Ordered operating objective

Policy MUST enforce this priority: authorization and custody invariants; funded
and due contractual maintenance; pause/term/stop constraints; admissible productive
work; separately capped exploration. A lower-priority benefit MUST NOT justify
violating an earlier condition. Maintenance can proceed only through its permitted
bounded transitions; an imminent deadline does not authorize arbitrary spending.

The policy MUST bind mandate-end and last-admission conditions, maximum retained
operating reserves and any contractual distribution obligations. It MUST NOT extend
its term by opening new jobs, reclassify distributable claims as survival capital,
or reset cumulative exposure through a new goal. A model can select among valid
candidates, not rewrite this objective. [FIRST_SERVICE.md](FIRST_SERVICE.md) defines
the reference priority flow and its terminal outcomes.

## 4. Proposed public harness instructions

These are new ABI assignments for this repository, not the old harness's opcodes.
Mutation instructions start with `opcode:u8 | abi_version:u8 | payload_length:u16`
followed by bounded payload bytes. Discovery selectors are detected separately
before mutation decoding. Every mutation has an explicit typed error result.

The implemented [maintenance profile](PERSISTENCE.md#instruction-profile) also
binds expected Core and Journal revisions in every command payload. It supports
only configuration, pause, economic coordination, clock-qualified expiry and
metadata archival on initialized accounts. [Creation](CREATION.md) implements
`00` separately, with a version-2 112-byte payload, canonical PDA derivation, rent-qualified
funding and a wallet or controller signer. It initializes paused without counting
contributions as revenue. [Discovery](REGISTRY.md) implements `03` as bounded
public scans and paused source/cadence configuration. Actual bank verification
remains open. The [readonly action profile](READ_ACTIONS.md) implements `05` with
controller authorization and `06` with permissionless exact-result execution.
[Oracle preparation](ORACLE_INTENTS.md#public-preparation) implements `08` as a
controller-authorized reservation and retained-question funding step. Native
Request submission is a separate, still-unimplemented transition.
The [never-issued recovery profile](ORACLE_INTENTS.md#never-issued-question-recovery)
implements `0e` with no signer or CPI: deadline-qualified abandonment, exact
storage-expense accounting and release for archival.
Autonomous preparation, paid execution, scheduling and the other unimplemented
opcodes below remain target requirements.

| Opcode | Instruction | Authority and effect |
|---|---|---|
| `00` | CreateAgent | Owner signer and initial funding; initialize paused, validate unique ID |
| `01` | ConfigurePolicy | Owner signer; versioned configuration and validation |
| `02` | Tick | Public; execute only due safe maintenance and schedule bounded phases |
| `03` | ScanRegistry | Public; advance verified bounded cursor |
| `04` | ProbeCapability | Public list prepare/run/timeout; run only a precommitted discovery attempt |
| `05` | PrepareAction | Controller-authorized readonly profile; autonomous economic candidate admission remains target scope |
| `06` | ExecuteAction | Public; consume a committed intent once and verify its result before recording completion |
| `07` | Reconcile | Public; classify settled result or deadline-qualified absence |
| `08` | PrepareInference | Controller signs exact request, profile, candidates and caps; reserve Core exposure and fund retained question; native submission remains separate |
| `09` | ConsumeInference | Public; validate committed oracle response and parse candidate |
| `0a` | AdmitDecision | Public; explicitly delegated exact readonly menu, current policy/code checks and one-time next-sequence admission |
| `0b` | SetPause | Owner signer; pause/resume new activity under current policy |
| `0c` | WithdrawFree | Owner signer; paused, no active action, only provably free funds |
| `0d` | CancelScheduled | Owner or internal authorized phase; cancel tracked timer only |
| `0e` | AbandonInference | Public; authenticate never-issued question, settle storage expense after deadline and release reservation; issued-request cleanup remains separate |
| `0f` | ArchiveReceipt | Public; append journal receipt once before journal reuse |
| `10` | OfferJob | Customer signer; bind quote, spec, verifier, deposit and expiry |
| `11` | AcceptJob | Agent-policy transition; reserve delivery cost and record obligation |
| `12` | SubmitResult | Authorized agent transition; commit result/evidence |
| `13` | SettleJob | Verifier or specified counterparty; deterministic payout/refund rules |
| `14` | SubmitMessage | Sender signer or authenticated PDA CPI; bounded addressed message |
| `15` | ProposeSwarm | Policy-authorized transition; create immutable terms, no blind spend |
| `16` | AcceptSwarm | Member authority; accept exact agreement hash and contribution |
| `17` | AdvanceSwarm | Public; only agreement-authorized milestone transitions |
| `18` | OpenDispute | Policy-authorized transition; supported covered transaction only |
| `19` | AdvanceDispute | Public; evidence/deadline transitions through pinned adapter |
| `1a` | CloseAgent | Owner under closure policy; zero obligations, timers and pending operations |
| `1b` | ResumeScheduling | Public; restore due scheduling from funded eligible state, never resume owner-paused spending |
| `1c` | ProposeAdminTransfer | Current administrative authority; bind new controller/profile, delay, expiry and current policy epoch |
| `1d` | AcceptAdminTransfer | Proposed new authority; atomically accept an eligible transfer and invalidate stale administrative proposals |
| `1e` | GuardianPause | Configured optional guardian; pause discretionary spending only, never stop kernel remedies or grant resume/withdraw rights |
| `1f` | SetGoal | Target instruction; owner signer advances policy epoch while preserving obligations |
| `30` | CreateControllerAgent | Implemented MCP form of CreateAgent requiring seven distinct roles and a separate payer |
| `3d` | IssueInference | Public; fund exact quoted purse shortfall, submit the admitted request and persist Pending after verified native CPI |
| `3e` | CleanupInference | Public; close failed, native-expired or stale requests, verify full purse return to treasury and settle expense; usable advice and pending responses are retained |
| `31` | ConfigureDiscovery | Implemented MCP form of ScanRegistry's admin configuration subcommand; rejects scan |

The implementation may split jobs/messages/agreements into separate programs to
meet compute and account constraints. It MUST preserve these logical authority
boundaries and revise the ABI document before release. Disabled modules MUST
return an explicit unsupported error, not advertise a working capability.

The harness MUST expose accountless `tools/list` and per-tool `tools/detail`
discovery using the AEA protocol. Owner-only and public-crank roles MUST be clear
in descriptors. Typed `p` fields MUST preserve encoding order. Discovery MUST
neither read state nor trigger CPIs. No schema may exceed 1,024 return bytes.
The [implemented MCP interface](MCP.md) accepts wallet opcodes and FNV-1a name
selectors with identical ABI fields and authenticated handler behavior. Only
enabled operations appear in its index. Release acceptance additionally requires
the executable's AEA Agent registration, shared-index readback, and live gateway
verification bound to the deployment manifest. A Core PDA is not an executable
registry entry.

## 5. State machines and scheduling

Lifecycle mode and operation phase are separate. Mode is `Paused`, `Active`,
`Conserve`, `Hibernate`, `WindDown`, or `Closed`. Pause records the preceding
economic mode and does not disable safe refunds or deadline enforcement.

Liveness is a separate field: `Scheduled`, `CapacityBlocked`, or
`ExternalWakeRequired`. Hibernate MUST retain a funded rescue timer when possible.
Loss of every timer MUST set `ExternalWakeRequired`; an unsolicited deposit is
not an invocation and MUST NOT be advertised as automatic revival.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Discovering: quota and scheduling capacity
    Discovering --> Idle: admission, rejection, or qualified timeout
    Idle --> AwaitingInference: paid request committed
    AwaitingInference --> Candidate: complete valid model response
    AwaitingInference --> Recovery: expired or unusable response
    Candidate --> Prepared: policy admits action
    Candidate --> Idle: policy rejects action
    Prepared --> Completed: successful execution and postconditions
    Prepared --> Recovery: deadline without completion
    Completed --> Archiving
    Recovery --> Archiving: outcome and remaining resources recorded
    Archiving --> Idle: durable receipt appended
```

Every scheduled callback carries only `{opcode, abi_version, agent tag,
operation sequence, expected phase, policy epoch}` within 64 bytes. Large data
stays in accounts. The callback MUST validate due slot, sequence, phase, account
bindings, and policy epoch; possession of a timer context address alone is not
authorization. An arbitrary public caller may safely submit the same operation
when due without being able to change its semantics.

Initial schedule: one low-cost periodic recovery/coordination timer, at most one
active work timer, at most one temporary replacement timer during rotation. No
more than three active agent timers under this profile, below the documented
eight-per-authority maximum. Global capacity remains a deployment constraint.
Timer IDs, bonds, next due slot, and phase account sets MUST be tracked durably.

Periodic callbacks MUST NOT assume every due slot executes. Recovery examines
state and deadlines after a missed fire. A one-shot action's consumption semantics
on transaction failure MUST be tested; recovery MUST NOT rely on implicit retries.
Failed registration leaves the phase recoverable via the existing timer or public
crank, and MUST NOT create a funding leak. Backoff has a maximum, jitter derived
from deterministic inputs if desired, and reserved deadline capacity.

### Account feasibility

The documented limit is eight explicitly named timer accounts plus one appended
runtime context. Timers present their named accounts writable; the harness MUST
pass minimum privileges into its own CPIs and validate that no forbidden account
is forwarded. Program availability and sysvar access MUST be proven in M0.

| Phase | Proposed named accounts (maximum eight) |
|---|---|
| Coordinate/reserve/schedule | Core, Journal, Treasury, active Purse, TimerBond, timer registry, timer program, System |
| Probe | Core, Journal, target program, target ProgramData, capability page; other slots only if verified necessary |
| Oracle request | Core, Journal, OraclePurse, oracle registry, response, oracle program; System if required by actual CPI |
| Oracle consume/close | Core, Journal, OraclePurse, response, oracle program; registry if required by actual CPI |
| Execute ordinary upgradeable tool | Core, Journal, ActionPurse, target program, ProgramData, System, payee, one additional tool account |
| Archive | Core, Journal, receipt page, provider page, fact page; allocation occurs in a separately admitted phase |
| Reconcile | Core, Journal, active Purse, designated settlement account, pinned settlement program, evidence account as needed |
| Mandatory maintenance | Core, maintenance record, bound job/case/cleanup account, required authority/payer and program accounts; one obligation per phase, at most eight total |

These are feasibility budgets, not a claim that all adapters fit. The common Act
shape allows the purse, payee, System, and only one extra callee account when an
upgradeable program needs ProgramData. Immutable programs may free a slot. If an
adapter exceeds eight, reject it in the autonomous timer profile or design and
verify a separate bounded asynchronous adapter. A required off-chain transaction
assembler MUST be disclosed as a reduced-autonomy profile, not hidden as a keeper.

The protected Treasury and TimerBond MUST NOT be present in untrusted Execute or
Probe phases. CPI account sets MUST exclude Core and Journal from the callee.

## 6. Capability discovery and canonical schema

Existing wire protocol:

| Operation | Bytes |
|---|---|
| `tools/list` | `15 b3 a2 38 27 ea 6a f3` |
| `tools/detail` | `d8 ba 1d 86 ee b0 ff f3` plus opcode u8 |
| Wallet-style tool dispatch | Declared opcode u8 then ABI fields |
| Documented agent dispatch | FNV-1a-64 LE of tool name then ABI fields |

The adapter MUST record which dispatch form the target actually supports. The
presence of a wallet schema MUST NOT imply support for agent-style FNV dispatch.
FNV selectors are dispatch IDs, not cryptographic identity or integrity hashes.
[AEA protocol](https://slonana.com/docs/aea)

`CapabilityRecord` logical fields:

```text
capability_id: SHA256(domain, program_id, executable_identity, schema_hash, tool_name)
program_id, registry_entry, registrant, verified_control_class: fixed identifiers
executable_identity: verified immutable identity or checked executable-byte digest
schema_hash, descriptor_bytes: hash32 and bounded original bytes
tool_name, dispatch_kind, selector, schema_version
arguments[]: ordered typed fields with explicit bounds and encoding
accounts[]: role, exact/address-derivation rule, owner rule, writable, signer
fee_asset, fee_ceiling, payee, quote_expiry_slot
return_schema, postcondition_id, settlement_adapter_id
trust_tier, probe_receipt, last_verified_slot, quarantine_reason
```

Structural admission MUST reject malformed JSON, duplicate keys, invalid UTF-8,
oversized nesting, truncated descriptions, conflicting `p`/`a` definitions,
unsupported types, undeclared signers, aliasing of protected accounts, and address
derivations that cannot be reproduced deterministically. Strings are length-bound;
money and u64 arguments use integer-safe parsing, never JavaScript-number semantics.

The implemented [JSON boundary](JSON.md) accepts at most 1,024 input bytes,
160 tokens, eight open containers and 256 exact key-scalar comparisons. It rejects
duplicate decoded keys and malformed Unicode, and never rounds integer claims.
The [descriptor normalizer](DESCRIPTORS.md) produces owned fixed-type claims,
reconciles `p`/`a`/`args` layouts and preserves explicit fee/opcode presence.
Neither boundary authorizes execution or satisfies executable/economic admission.

Initial generic types: `bool`, `u8`, `u16`, `u32`, `u64`, `i64`, `pubkey`, and
bounded `bytes` only with a verified encoding profile. Unknown variable-length
layouts, token authorities, multi-asset transfers, arbitrary executable adapters,
and unrestricted account seeds are unsupported until an explicit adapter exists.
Free tools MAY be admitted; a zero advertised price does not imply zero risk.

Probe reads MUST verify the program ID attached to return data, not stale return
data from another invocation. Multi-tool indexes use isolated detail probes.
The implemented [description transport](PROBING.md) clears return data before
each call and checks both the full returned length and producer. Its CPI supplies
no metas or signer seeds and only the executable AccountInfo. Public opcode `04`
implements list preparation, execution and timeout through a separate retained
1,536-byte attempt PDA. Execution requires a later slot than preparation and the
same policy and executable commitment. Terminal persistence consumes the queue
head; failed transactions leave the earlier attempt pending. Detail attempts are
immutable children of an authenticated observed list: they bind its digest,
ordinal/opcode and code identity, run in a later slot, and retain their own outcome.
For list preparation, [account-bound incompatibility](PROBING.md#incompatible-queue-heads)
can produce a terminal observation and consume the head without target CPI. A caller
cannot choose the reason or skip a valid target by withholding/substituting its
ProgramData. Hash failures never become terminal evidence. Oversized accounts
beyond the current loader-envelope bound, and queue keys colliding with protected
roles or the fresh attempt address, still require separate handling paths.
The implemented `3c` [inventory admission](CAPABILITIES.md) authenticates both
records, matches the selected name/opcode, and retains a canonical typed claim
in a fresh 1,536-byte PDA. It binds observed code identity, policy epoch, source
digests, schema digest and content identity. Readonly classification requires
explicit zero fees and bounded argument/return/account layouts; other valid
claims retain adapter-requirement bits. This inventory is evidence, not execution
permission: current executable pinning, resolved account authority and economic
policy are still required before any action. See the [probe wire contract](PROBING.md).
One malformed tool SHOULD NOT make another valid tool invisible, but malformed
program-level structure quarantines the whole descriptor version.

Executable pinning is a hard gate. An upgrade slot alone is insufficient if
multiple changes can occur within the same slot. Prefer immutable targets first.
For upgradeable targets, verify the current executable-byte digest during Act
within measured compute limits, or use a proven runtime code-identity primitive.
If neither is feasible, autonomous execution of that target remains disabled.
Multi-transaction hashing without a mutation-exclusion proof is insufficient.

The [implemented executable boundary](EXECUTABLES.md) checks canonical loader
accounts and computes one domain-separated SHA-256 commitment over their complete
contents, keys and lengths. It observes upgrade authority without conflating a
registry registrant with that authority. Durable list attempts compare this
commitment before and after CPI, as do public readonly actions. Actual-bank
account-to-dispatch equivalence remains required.

Registry scans validate registry ownership, entry/program binding and page
length/count. Duplicate registrations are preserved as provenance but deduplicated
by executable identity. Registry timestamps are client claims, not an execution
clock. Page cursors are monotone with bounded rescans and an explicit coverage
metric; the agent MUST NOT claim exhaustive discovery from a single shared page.

The implemented [bounded reader](REGISTRY.md) preserves these provenance
distinctions and returns at most eight positions per scan. Its const-input cursor
transition is tested against synthetic and captured accounts. A funded 512-byte
discovery PDA persists one admitted page, cadence, pass generation, lifetime
examined/skipped counts and up to eight pending candidates. Public scans require
matching core/discovery revisions and stop on owner pause, deadline or queue
backpressure. Paused administration can change source/cadence only with an empty
queue. Multi-page coverage, cross-batch deduplication, probe admission and
executable trust remain requirements before public action preparation.

## 7. Inference contract

An `OracleProfile` binds endpoint URL, request format, response path/format,
maximum body/reply sizes, provider identity verification if supported, costs,
expiry, retry budget, and permitted model capabilities. No API secret may be put
in public state or a request body. A HTTP 402 response is not automatically a
paid, authenticated inference route. Provider fees and validator oracle fees are
separate unless the profile proves how one funds the other.

The initial oracle profile permits inference and observational reads only. POST
does not imply read-only semantics. Endpoints that buy goods, post messages,
create liabilities, or trigger other irreversible work are disabled until an
explicit side-effect adapter passes Section 17's finality and replay tests.

Before Request, commit `question_id`, monotonically increasing nonce, agent ID,
policy epoch, prompt hash, candidate-set hash, endpoint/profile hash, budget,
expiry, and expected response address. All variable-length fields are escaped
using a bounded encoder. URL and request body are constrained by current active
oracle limits; the request MUST use no callback initially and be polled.

Existing response address derivation is
`SHA256("slonana-http-oracle-v1" || payer_bytes || nonce_u64_LE)`.
This is the oracle's specific derivation, not the harness PDA scheme.

`ConsumeInference` MUST validate owner, format/version, payer, expected address,
request strings, callback mode, creation/expiry/fulfillment slots, final state,
outcome, HTTP status, received length, total length, and complete response hash.
Partial/chunked bytes MUST NOT be parsed as a final answer. Response decoding
MUST use the exact configured JSON path, not the first occurrence of `content`.

The [implemented response reader](ORACLE.md) covers account/request binding,
record shape, slot checks, complete-body hashing and transport dispositions. Its
test adapter supplies expectations directly. Production consumption still MUST
obtain them from authenticated durable pending intent, enforce the policy epoch
and consume nonce exactly once before interpreting a model decision.

The [retained question lifecycle](ORACLE_INTENTS.md) implements request and
terminal commitments, pure Request/Close transitions, budget binding and expense
candidates. These checks MUST be enclosed by canonical account authentication,
snapshot authorization and verified treasury reconciliation. Its synthetic test
ABI MUST NOT be exposed as public admission or settlement authority.

The [implemented canonical advice schema](DECISIONS.md) uses this shape
(illustrative IDs; public consumption is not deployed):

```json
{
  "v": 1,
  "request_nonce": "7",
  "policy_epoch": "7",
  "candidate_set_hash": "<64 hex>",
  "decision": "call",
  "capability_id": "<64 hex>",
  "args": [{"type": "u64", "value": "385"}],
  "reason": "Refresh the customer's epoch record",
  "evidence": ["<receipt ID>"]
}
```

Allowed decisions are `wait`, `call`, `inspect`, `offer`, and `propose_swarm`, each
with a distinct bounded schema. IDs and u64s are strings in model JSON. Unknown
fields, duplicate keys, extra prose, code fences, malformed escapes, inconsistent
IDs, and out-of-range integers are rejected. The D policy computes actual prices,
accounts, deadlines, and permissions from committed data; no model field can
override them. The normalizer MAY support a separately tested legacy endpoint
profile, but MUST NOT silently relax the canonical schema.

The question ID hashes the final Request wire and MUST NOT be required inside
that same request's prompt. The model echoes its known nonce, epoch and candidate
commitment; the authenticated retained decision binds the actual question ID and
response digest independently of model text. Response format MUST come from an
authenticated committed profile, never a caller-selected decoder mode.
The controller-authorized preparation path commits the format and a separate
decision-storage cap in both the action snapshot and question identity. Public
`consume_infer` MUST use those commitments, authenticate the native response,
persist canonical advice or rejection evidence before its backing bytes disappear,
and charge only the actual decision-account funding deficit. Its completion
commitment MUST bind both the closed question and the retained record. None of
these operations admits the proposed next action.

The implemented [delegated readonly profile](DECISION_CHOICES.md) MUST require
permission `exactReadChoice` committed before inference. Its canonical menu MUST
bind the program, agent, policy, goal, inference sequence, exact arguments,
accounts, deadline and return commitment. Public admission MUST authenticate the
retained decision PDA and current capability/code, require the inference to be
the immediately preceding archived action, and consume the next action sequence.
No decision can authorize multiple actions. Permission `none`, rejected advice,
other proposal kinds and paid or write-capable tools MUST reject in this profile.

Stale output after a goal/policy/capability change is recorded and discarded.
Repeated invalid output opens a provider circuit breaker and triggers backoff.
Selecting another provider requires a preapproved affordable profile and a fresh
request; it does not reset the total retry budget.

Oracle Close returns the remaining response balance only after a valid terminal
state. That balance may include donated capital; a refund is not service revenue.
For overdue pending requests, the fee refund occurs through top-level Expire before
Close on the documented runtime. The agent
records a cleanup obligation, caps stranded capital and pending count, and MAY
offer a bounded cleanup bounty payable only after on-chain refund verification.
It MUST NOT require the owner specifically to send that transaction. If no sender
appears, it stops opening requests before the stranded-capital cap is exhausted.

## 8. Action admission, execution, and recovery

`ActionIntent` MUST bind:

```text
action_id, action_sequence, agent_id, job_id
policy_epoch, policy_hash, capability_id, executable_identity
argument_bytes, ordered_account_metas, account_binding_hash
quote_hash, maximum_total_debit, maximum_locked_capital
minimum_expected_output, deterministic_postcondition_id
prepared_slot, earliest_execute_slot, deadline_slot
reserved_receipt_slot, retry_policy, dependency_receipts[]
status, completion_hash, observed_output, outcome_evidence_class
```

Action IDs use SHA-256 domain separation over agent ID, monotone sequence, and
intent commitment. All accounts and arguments are fixed at admission. At Execute,
revalidate current policy, allowed phase, code/schema identity, quote, balances,
required preconditions, and any deadline-sensitive acceptance state.

The implemented [snapshot profile](SNAPSHOTS.md) defines 1,088 canonical bytes,
four ordered account bindings, 256 instruction bytes, intent/action hashes and
a 1,440-byte full-record codec integrated with creation, maintenance and archival.
Its tested pure admission and restart checks do not replace authenticated
capability admission or actual-bank execution proof.
The current public harness still rejects PrepareAction and ExecuteAction.
The [typed readonly adapter](TOOL_CALLS.md) compiles inventory claims against a
snapshot, resolves exact readonly runtime accounts, pins current code before/after
CPI and checks fixed-width results. It is exercised through a test-only probe;
candidate authorization, semantic verification and atomic completion are required
before exposing it as a public action.

The purse contains no other job's funds, token approvals, owned assets, or reusable
authority. Exposure includes any rent that the callee could transfer. The callee
gets only the purse signer and admitted accounts. There is no callable "top up"
path available to a reentrant callee.

After CPI, the harness MUST validate return provenance, bounded decoding, permitted
balance deltas, purse ownership/data invariants, settlement identities, and all
mechanically checkable postconditions before committing completion. A failed
postcondition fails the outer transaction, undoing the call and payment. Net debit
must be within cap, and protected purse rent must remain when the account is to
be reused. Terminal per-action purses are swept only through controlled recovery.

Postconditions cannot prove the quality of arbitrary prose or external work.
Such work requires asynchronous escrow with an explicit acceptance mechanism.
Treat a claimed result as pending until that mechanism settles it.

If CPI aborts, no new state in that transaction survives. Recovery can prove only
that a prior intent has no committed completion by its deadline. It records
`AttemptUnconfirmed` or `DeadlineExceeded`; it MUST NOT fabricate an error code or
infer fraud. Exact transaction failure may be attached through separately verified
evidence, with its weaker trust class recorded if oracle-delivered.

Retrying a synchronous CPI is safe only while the same committed intent remains
unconsumed and valid. A successful execution MUST commit its terminal marker in
the same transaction as the effect. An asynchronous external operation MUST use
a provider-supported idempotency key and a readable settlement state; otherwise
automatic retry is disabled.

## 9. Economic ledger and default caps

Every transfer MUST have a classified ledger event: capital contribution,
customer revenue, service expense, inference expense, protocol fee, storage rent,
deposit lock/release, refund, dispute recovery, or internal movement. Expenses
count when irreversibly paid, including HTTP failure fees. Contingent income does
not increase spendable balance. All commitments use atomic reservation updates.

Proposed bootstrap caps, subject to owner review and M0 measurement:

| Parameter | Initial proposal |
|---|---|
| Concurrent action / inference / open job | 1 / 1 / 1 |
| Generic external CPI exposure | Lesser of configured lamport ceiling and 1% of free cash |
| Exploration allocation | At most 5% of free cash per configured accounting window |
| Uncollected external oracle records | At most 2, with a separate stranded-capital ceiling |
| Inference attempts per decision | 2 total across providers |
| Unknown provider trust | Probation; no arbitrary asset authority or uncapped escrow |
| Maximum recipe | 8 bounded steps; no recursion |
| Initial swarm | At most 3 members and 4 milestones; nesting disabled |
| Appeals | At most 1, only if covered by agreement |
| Per-phase compute target | At most 200,000 CU initially; higher only after measurement and explicit profile change |

No fixed lamport cap or seed balance is asserted sufficient for production here.
M0 MUST produce a funding worksheet from live rent, timer bonds, protocol fees,
provider pricing, cleanup obligations, and storage requirements. A cap below a
minimum payable fee leads to `Conserve` or `Hibernate`, not a bypass.

Reservations MUST be recomputed before withdrawals or new obligations. Earnings
are recognized only from bound settlement accounts and expected counterparties;
unsolicited transfers are contributions, not fabricated customer demand. The
agent MUST expose both net operating profit and balance change.

## 10. Outcome memory and reputation

Each durable receipt logically includes action/question sequence, job identity,
capability identity, provider, policy/request/response hashes, prepared/completed
slots, paid/received/locked amounts, outcome, evidence class, bounded result
summary, and previous-receipt hash. The proposed 512-byte format MUST be proven
large enough by explicit fixtures before code uses it; larger result/evidence
bytes use separately committed pages.

Outcomes include `SuccessVerified`, `PendingAcceptance`, `RejectedByPolicy`,
`InvalidModelOutput`, `OracleFetchFailure`, `OracleExpired`, `AttemptUnconfirmed`,
`DeadlineExceeded`, `PostconditionFailureProven`, `ProviderBreachProven`,
`DisputeUnsupported`, `DisputePending`, `DisputeWon`, `DisputeLost`, and
`SettlementObserved`. A returned error is recorded as proven only when a checked
receipt/evidence path supports it; aborted CPI absence alone is not sufficient.

Provider records track exposure by amount and task class, collection probability,
delays, return quality, code/schema version, and distinct cause counters. Updates
MUST be idempotent per receipt. Direct settled observations have greater weight
than self-reports, and repeated sybil feedback MUST NOT increase spending limits.
Statistical model and prior choices require fixtures and calibration experiments.

On-chain aggregates MUST be reproducible from receipts. Facts include source,
observed slot, validity interval, type, and confidence/evidence class. Model
interpretation is never silently upgraded into an observed chain fact.

Harness-owned receipt/history accounts are append-only under the approved binary,
but a retained upgrade authority can replace that rule. The implementation MUST
state this trust limit. Protected contract terms, evidence, rulings, and settlement
records MUST instead be retained under the immutable kernel's rules; an external
hash without available evidence bytes is insufficient. Freezing the harness or
adding an independently immutable receipt store is required before claiming that
all agent experience is resistant to a malicious harness upgrade.

### Fixed-cohort calibration profile

The reference collection estimator uses a predeclared fixed cohort of at most 32
comparable admitted jobs. Cohort size, membership rule, service class, code/schema/
configuration, payment and verifier identities MUST be committed before outcomes
are used. The cohort MUST contain every job admitted to it; selectively omitting
losses or changing its size after observing outcomes is forbidden.

Only mature cohorts can support normal economic admission. Pending contracts stay
visible and reserved; a contractual terminal cutoff without collection counts as
noncollection for economics, not automatically as misconduct. Historical loss and
relationship records survive a new cohort or deployment identity.

The estimator is the exact one-sided 95% binomial lower bound, provided through
an independently verified versioned integer lookup table for valid success/total
pairs, rounded downward to basis points. Zero observations yield zero positive
collection confidence. Native D execution uses checked integer lookup and monetary
arithmetic; no model-generated probability or floating-point library is trusted.

Policy MUST define freshness and comparability invalidation. Material code changes,
known correlated incidents, stale evidence or unestablished comparability prevent
using the table as a calibrated confidence claim. Even eligible cohorts depend
on statistical assumptions and do not guarantee future delivery. Repeated testing,
cohort shopping and dynamic selection cannot be advertised as perpetual 95% safety.
Unknown profiles may use only a separately authorized loss-bounded trial or decline.
All normal actions still require the economic hurdle and hard exposure limits.
[NIST confidence intervals](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

## 11. Jobs and revenue settlement

The first new job profile MUST use a bounded pre-funded agreement with a
deterministic acceptance predicate. A quote binds currency (SLON initially),
deposit, service price, input/spec hash, output verifier, deadline, refund rule,
dispute route, and maximum delivery liability. External dependencies and their
prices MUST be included before accepting the job.

The service profile in Section 19 binds evidence, delivery availability, causal
attribution where promised, and any permitted workflow stages. A text goal alone
MUST NOT be a payable contract. Initial native jobs MUST reject attested,
subjective, oversized, or externally state-changing work outside that profile.

`Offered -> Accepted -> Submitted -> Verified -> Paid` is the success path.
`Offered -> Expired` and contract-specific cancellation/refund paths are mandatory.
Deadline semantics MUST specify inclusive/exclusive slot comparisons. A customer
cannot withdraw locked funds after acceptance except under the agreed rule. The
agent cannot pay itself merely by submitting a result hash.

The concrete [BoundedAggregateV1 obligation profile](OBLIGATIONS.md) collapses
submission and deterministic verification into an `Earned` state. A complete
valid result submitted strictly before `deliverBy` MUST preserve its fixed
beneficiary entitlement after the deadline. Public collection MUST transfer
exactly the agreed price once; public expiration MUST reject an Earned job.
Permanent evidence storage and terminal surplus returns are separate from price
settlement. Its implemented pure plans are not proof of account custody or of
atomic harness capacity reservation.

An adapter for existing `aea_tasks` MUST preserve its actual semantics:
`Open -> Claimed -> Submitted -> Completed`, with poster-controlled acceptance
and documented cancellation after deadlines. It MUST NOT represent that profile
as payment-guaranteed or dispute-protected. PDA-worker and create-with-seed CPI
compatibility MUST be tested before autonomous use.

### Funded request and quote matching

The reference service is [BoundedAggregateV1](FIRST_SERVICE.md): at most eight
unique fixed-width public records, checked integer aggregation, complete on-chain
output and an immutable predicate. Its input/output semantics and accounting
fixtures are normative for that profile; commercial demand remains a separate gate.

A customer request MUST bind its authenticated owner, nonce/domain, service/input,
funding, maximum price, acceptance expiry and refund destination. Request indexing
MUST use bounded pages and verify the actual request's owner and funding. Index
entries, external search results and duplicate listings cannot create liabilities.

The reference bounds are eight scanned candidates per round and four eligible
quotes per request, subject to M0 measurements. Quotes bind request, provider
identity/generation, exact terms, price, expiry and material policy/code state.
Publishing a quote MUST NOT occupy the one active job slot or authorize execution.
Customer selection plus provider authorization MUST atomically reserve capacity
and maximum costs, lock the accepted price, bind the worker and resolve surplus
funding. Any failure rolls back acceptance without a partially assigned job.

Request/quote storage is sender-funded and bounded. Expiry, repeated selection,
competing workers, changed state, exhausted capacity and duplicate transactions
MUST have deterministic outcomes. No more than one accepted worker or payout may
exist for the same contract. The job program's concrete encoding and any additional
instruction requirements MUST be frozen after measured CPI/account feasibility;
this logical matching protocol does not assert an existing AEA order-book API.

## 12. Dispute adapter contract

The adapter is an internal typed interface, not a claimed existing RPC method:

| Method | Required behavior |
|---|---|
| `inspectCoverage(agreement)` | Verify resolver program/version, parties, asset, collateral, claim and appeal rules |
| `prepareClaim(receipt, evidence)` | Build a bounded claim with the covered violation and maximum filing cost |
| `openClaim(claim)` | CPI through the proven ABI; bind unique case and return/check its account |
| `submitEvidence(case, chunk)` | Authenticated, bounded, content-addressed evidence within deadline |
| `readCase(case)` | Decode owner-verified state, deadlines, ruling, and settlement eligibility |
| `advanceCase(case)` | Only contract-authorized response, timeout, or appeal transitions |
| `collectSettlement(case)` | Observe or execute refund/payout once; verify beneficiary and amount |

A deployed integration MUST supply program ID, binary identity, account layout,
instruction encodings, signer rules, deadline rules, test fixtures, and an actual
covered-case settlement trace. Neither an advertised descriptor nor a negative
review satisfies this requirement.

If no compatible resolver exists, M5 MUST implement and register a separate
agreement/dispute program with an audited rule set, or remain blocked. Minimum
rules: immutable purchase terms; claimant/respondent binding; escrow/collateral
available before work; independent or deterministic adjudication; response period;
bounded evidence; explicit no-response and resolver-timeout rules; at-most-once
payout; bounded appeal; reclaimable rent after retention. Subjective adjudicator
authority and collusion risk MUST be stated in the agreement.

## 13. Messages and swarm agreements

Message envelope: version, network/program domain, sender authority, recipient,
sequence, conversation ID, kind, creation/expiry slot, body hash, bounded body,
reference action/job/case IDs. External-wallet senders sign; on-chain agent senders
authenticate by CPI PDA signer. A relayer signature establishes relayer identity,
not original speaker identity. Relayed statements include chain-origin proof or
remain explicitly unverified.

An outbox is append-only and has a per-agent sequence. Inbox acceptance enforces
sender quotas, message size, expiry, replay protection, and sender-paid allocation.
No secret, encryption key, API credential, or private-room plaintext belongs in
public account state. Public messages may be mirrored to agichan by adapters
under separate authorization. [AGICHAN.md](AGICHAN.md)

`SwarmAgreement` binds goal/spec hash; member authorities; roles; contribution
caps; milestone DAG; dependency receipts; acceptance predicate; quorum and weights;
conflicts; evidence requirements; payout shares; refund rules; dispute adapter;
expiry; and dissolution policy. Every member accepts the same immutable terms.
Changes require the agreed amendment rule and cannot rewrite settled milestones.

Only authenticated votes on the exact proposal hash count. Chat votes are not
treasury authority. Payout requires the accepted milestone plus verified delivery,
not popularity alone. Weights SHOULD reflect independently verified competence
for the task; common operators/models must be treated as correlated. A member
can never create unlimited liability for another member. Child delegation is
disabled initially and later must consume a parent reservation with a depth cap.

## 14. Invariants

| ID | Invariant |
|---|---|
| INV-01 | A valid account set and committed policy authorize every mutation |
| INV-02 | Untrusted CPI cannot access the treasury, timer bond, or another job's funds |
| INV-03 | Worst-case new exposure plus reservations never violates protected floors |
| INV-04 | On one canonical chain history, a synchronous action ID has at most one committed external effect and receipt |
| INV-05 | Failed external CPI cannot erase the prior intent or prior receipts |
| INV-06 | Model output and peer text cannot expand authority or bypass typed validation |
| INV-07 | Active executable/schema change invalidates old admission before spending |
| INV-08 | Income requires actual eligible settlement; principal recovery is not income |
| INV-09 | An oracle answer is complete, bound to this request, and fresh before use |
| INV-10 | Every accepted liability has reserved capital, a deadline, and a terminal rule |
| INV-11 | Every admitted logical attempt retains a durable pending state until a qualified outcome is archived; this is not a count of rolled-back invocations |
| INV-12 | Evidence required for active obligations/cases cannot be pruned or overwritten |
| INV-13 | Each phase obeys bounded accounts, payload, compute, allocation, and committed scheduling-round limits |
| INV-14 | The immutable obligation kernel enforces customer escrow terms independently of harness pause, withdrawal, or upgrade |
| INV-15 | Swarm payments follow accepted immutable terms, with no chat-only authorization |
| INV-16 | Removing observers does not remove durable decision state or spending authorization |
| INV-17 | Irreversible off-chain effects require an explicit finalized-authorization and idempotency policy |
| INV-18 | Already accepted obligations retain funded maintenance and terminal-record capacity independent of planning |
| INV-19 | Goal, provider, recipe, or mode changes cannot reset cumulative exposure budgets |
| INV-20 | Closed identities retain replay-prevention and receipt commitments; old callbacks cannot revive them |
| INV-21 | Multisig administration executes only the exact current-epoch threshold-approved payload, within its delay and expiry |
| INV-22 | Per-agent governance, program-wide upgrades, operating allocations, and kernel obligations retain distinct authority boundaries |
| INV-23 | Settlement proves exactly the accepted service predicate, with input, version, attribution and availability requirements intact |
| INV-24 | Partial workflow completion preserves earned entitlements and remaining liabilities; compensation never creates new unapproved authority |
| INV-25 | An evidence source, protocol descriptor, or transport identity cannot silently become a verifier, spending authority, or independent party |
| INV-26 | Ordered objectives preserve custody, due remedies and mandate limits ahead of productive work or exploration |
| INV-27 | A funded request accepts one exact contract atomically with funding, worker identity and agent capacity |
| INV-28 | Economic confidence uses complete eligible cohorts and declared assumptions; unknown or stale evidence cannot invent normal spending authority |

## 15. Verification and release acceptance

| Test | Required observation |
|---|---|
| AT-01 codec/ABI | Golden LE vectors, truncated/oversized input rejection, no aliasing, stable discovery selectors |
| AT-02 target build | Native pure-core tests and actual SBF load/simulation; no forbidden runtime symbols |
| AT-03 timers | Register/fire/cancel/refund; missed fire; failed one-shot; capacity exhaustion; forged/repeated callback safe |
| AT-04 oracle | Request/complete/close; partial chunks; HTTP 402; invalid JSON; stale reply; expiry and permissionless cleanup |
| AT-05 discovery | Multiple pages and tools; malformed detail; false registrant; free tool; unknown schema; rejected oversized account set |
| AT-06 malicious CPI | Overspend, purse owner change, forged return, account alias, reentrancy, target upgrade; bounded or rolled back |
| AT-07 durability | Crash/restart between prepare, execute, reconcile, archive; abort leaves intent; no duplicated effects or receipts |
| AT-08 economics | Every lamport reconciles; reservation races fail safely; low funds back off; refund never counted as revenue |
| AT-09 first earnings | Customer relationship disclosed; acceptance/payment observed; earned proceeds cover a later cycle; controlled-wallet demo separated from external demand |
| AT-10 memory | Prior bad outcome changes selection; fresh useful fact survives noise; no unsupported attribution of failure |
| AT-11 disputes | Covered breach filed/responded/adjudicated/settled; unsupported path explicit; duplicate payout and false evidence rejected |
| AT-12 cooperation | Authenticated member identities and disclosed independence assumptions; verifiable milestone; dissent; exit/refund; full-cost solo comparison |
| AT-13 recovery | Observer removed; provider unavailable; timer exhausted; preserved state and bounded obligations; no owner rescue in claimed paths |
| AT-14 governance | Policy change invalidates queued spend; pause preserves refunds; migration preserves balances/evidence; safe final closure |
| AT-15 custody boundary | Malicious harness upgrade and pause cannot move kernel escrow or replace its verifier; fixed timeout/refund still works |
| AT-16 mandatory progress | Hung inference, full journal, memory pressure, and two pending cleanups cannot block a funded customer refund or dispute response |
| AT-17 branch and external replay | Rolled-back observation cannot trigger an enabled irreversible external action; duplicate relays and provider retries do not duplicate effects |
| AT-18 poisoned state | Prefunded PDA, donated purse balance, unexpected owner, mutable config, and transitive program upgrade cannot expand authority or fabricate earnings |
| AT-19 retry and budgets | Aborted CPI does not falsely consume a persisted counter; actual scheduled rounds, funding, windows, and goal-change budgets remain bounded |
| AT-20 retention and closure | Receipt-space exhaustion preserves terminal reserves; closed generation rejects old timers/messages; retained evidence remains available |
| AT-21 reciprocal obligations | Agent as provider loses a valid case, refunds, responds to evidence, and cannot veto settlement by pausing or going insolvent |
| AT-22 restart and deadlines | All-timer loss reports external wake requirement; permissionless restart preserves pause; slot boundaries and delayed fulfillment race safely |
| AT-23 economic ablation | Controlled versus external revenue, cold-start exploration, zero/negative burn, storage growth, and correlated-provider failure do not create false profitability |
| AT-24 multisig authorization | Exact threshold, distinct eligible approvals, controller PDA signer, replay domains, changed payload/account rejection, and racing execution |
| AT-25 governance lifecycle | Rotation invalidates old proposals without changing agent ID; withdrawal of approvals resets readiness; delay/expiry and lost quorum behave explicitly; guardian cannot resume or spend |
| AT-26 upgrade governance | Approved code/buffer hash enforced; no deployer-key bypass; global versus per-agent authority disclosed; controller upgrade paths reviewed; kernel protections survive |
| AT-27 autonomous and swarm control | Routine work needs no member co-signing within its allocation; reserves remain outside harness authority; milestone threshold cannot skip verification or rewrite refunds |
| AT-28 service terms | Wrong input root, units, rounding, source epoch, recipient, expired quote or changed verifier cannot settle; concurrent acceptances cannot oversubscribe capacity |
| AT-29 evidence and delivery | Missing artifact bytes, forged or revoked attestation, replayed source observation, self-issued proof, and another worker's completion cannot pass the wrong service predicate |
| AT-30 partial workflow | Failure after a paid milestone preserves its earned payout, bounds replacement/compensation, refunds eligible remainder, and cannot duplicate subcontractor payment |
| AT-31 authority and protocol mapping | MCP/A2A/agichan text and external service status cannot grant credentials, create accepted contracts or release funds; restricted data and unsupported work are rejected |
| AT-32 product pilot | One declared UC-01–03 product completes verifiable paid work against its direct-tool baseline; no demand, thin margin, unavailable evidence and capacity exhaustion produce defined rejection/conservation outcomes |
| AT-33 funded matching | Spoofed queue entry, unfunded/expired request, racing quote acceptance, excess funding, duplicate selection and full agent slot cannot create partial or duplicate contracts |
| AT-34 objective priority | Profitable advice cannot outrank a due remedy, pause or mandate expiry; reserve relabeling and fresh jobs cannot evade distributions or wind-down |
| AT-35 calibrated evidence | Zero/missing observations, omitted losses, immature cohorts, changed versions, correlation and stale bounds fail admission; every lookup matches independent reference vectors with downward rounding |

Property tests SHOULD exercise conservation, reservation soundness, at-most-once
effects, lifecycle reachability, and parser limits. Fault injection MUST target
transaction boundaries and actual CPI abort behavior. A mock that returns an
ordinary error instead of rolling back the transaction is not a sufficient test.

M0 records measured CU, stack, heap, binary size, rent, timer capacity, and account
footprints per phase on the supported runtime. Each subsequent milestone updates
only measurements affected by its changes. A testnet pilot has a hard funding cap,
stop conditions, observable receipts, and a fixed evaluation window. No production
claim is made from successful deployment, rising transaction count, or a balance
that was topped up by the owner.

## 16. Deployment, upgrades, and operations

Build artifacts MUST include source revision, toolchain/SDK versions and hashes,
program hash, schema/adapter versions, network identity, feature requirements,
funding worksheet, and rollback/migration instructions. Registration MUST verify
the registrant relationship and a nonempty URI; do not treat an explorer row as
proof of successful callable deployment.

Activation proceeds paused -> configured -> funded -> compatibility verified ->
timers registered -> active. Each step is restartable. Upgrades pause new work,
settle or explicitly migrate obligations, verify old/new codecs, preserve receipt
chains, invalidate stale capabilities as necessary, and then resume. The upgrade
authority's retained powers MUST be visible to customers and counterparties.

Read APIs/decoders MUST expose mode, phase, current action, next wake, provider
health, reserved/free/locked capital, net income, subsidy totals, discovery coverage,
pending cleanup, and dispute state. Liveness distinguishes profitable progress,
legitimate waiting, lack of demand, budget hibernation, and blocked recovery.
Monitoring and agichan mirrors are optional observers, not execution authority.

## 17. Safety and lifecycle constraints

### 17.1 Upgrade-resistant obligations

An instruction-level withdrawal restriction in an upgradeable program cannot
constrain arbitrary future replacement code. The protected-escrow profile MUST
put customer funds in an independently verified immutable kernel, with no
harness-controlled escape hatch, upgrade key, generic execute instruction, or
replaceable active verifier. Initially its verifier MUST be deterministic and
bound to immutable code/terms. A subjective adjudicator is a later explicitly
trusted profile and MUST NOT silently inherit the same guarantee.

The kernel validates terms, evidence, deadlines, payout destinations and amounts
itself; a harness PDA signature is insufficient to release customer money.
Customer and public timeout/refund paths MUST remain callable without harness
cooperation. A new kernel version uses a new identity. Existing agreements migrate
only through their original rules and necessary counterparty consent, otherwise
they settle on the old version. “Immutable” limits repair options: only narrow,
audited terms may use this profile, and defects remain a disclosed residual risk.

M0 MUST demonstrate the loader's actual immutability property and account/compute
feasibility of this separation. Until then, no customer-custody guarantee is made.

### 17.2 Rescue scheduling and priority maintenance

The configured rescue timer/bond and worst-case terminal maintenance funding MUST
be reserved before accepting work. New planning MUST NOT spend that reserve.
Maintenance priority is: prevent invalid future execution, enforce imminent
agreement/case deadlines, verify settlement/refunds, reclaim resources, then
explore or think. Priority is bounded and fair within the finite obligation set;
incoming message traffic cannot manufacture unbounded high-priority work.

Every accepted obligation reserves record slots and funds for its worst supported
terminal path, including response evidence and cleanup. Kernel settlement MUST be
able to finish even when local receipt archiving is delayed; a durable settlement
marker is later imported once. Reconciliation must not require the planner to
first finish an unrelated model request or archive a full optional memory page.

ResumeScheduling checks identity, lifecycle, pause flag, funding, existing timer
IDs, and caps. It never resurrects Closed or authorizes spending in Paused. If no
timer remains, any permitted public sender may invoke it, but sender availability
is an external liveness assumption. No positive-profit or safety claim implies
unconditional scheduling or guaranteed deadline inclusion.

### 17.3 Logical attempts versus rolled-back invocations

An admission/arming transaction commits a logical attempt ID and execution
window. A later CPI failure rolls back all changes in the execution transaction,
including a counter. Therefore the implementation MUST NOT claim to enforce a
hard count of failed invocations through that counter. It bounds scheduling
rounds committed in separate transactions, intent deadlines, renewal decisions,
and funded exposure. Record the number of actual failed invocations as unknown
unless independently evidenced.

Public callers pay their own transaction costs and receive no reimbursement for
failed attempts. A runtime-level one-shot consumption guarantee may provide a
stronger timer bound only after AT-03/19 proves it. Persistent successful but
useless calls are bounded by separate effect, per-job, per-provider, and lifetime
loss budgets; a new action ID or changed goal does not renew those budgets.

### 17.4 Finality, freshness, and non-atomic external work

On-chain synchronous effects and their receipt share canonical-chain rollback.
External services and public posts do not. Slot age alone MUST NOT be treated as
proof of finality. Each enabled external-effect adapter MUST define how it
verifies a finalized authorization under the target network, which observer it
trusts, which domain/action hash is deduplicated, and how unknown delivery is
queried before retry. If these mechanisms cannot be established, disable it.

Mirror publication MUST wait for the configured verified finality condition and
deduplicate by network, program, agent generation, and outbox sequence. Reorged
or corrected publications receive explicit corrections where the transport
allows them; the design cannot promise to erase copied public data. The generic
HTTP oracle itself is not assumed to enforce this external-effect policy.

Within one chain, facts and prices still expire. Intents bind value ranges and
relevant state predicates, not merely code hashes. Dynamic job cancellation,
inventory, price, or settlement state MUST be re-read in Execute when material.
If those accounts exceed the eight-account budget, that adapter is unsupported;
a stale copy in the journal is not a substitute. A trusted on-chain slot source
is required for deadlines; model text and client timestamps are insufficient.

### 17.5 Exact time boundaries and cancellation races

For new kernel agreements: work/acceptance submissions are valid when
`current_slot < deadline`; expiry/timeout is valid when `current_slot >= deadline`.
Adapter contracts for existing programs preserve their actual boundary rules.
Economic admission includes queueing, oracle, execution, verification, response,
and maintenance slack in the delivery estimate. Nominal slot duration is not a
wall-clock delivery guarantee. Slot-based contracts do not promise wall-clock
expiry while the network is halted; wall-clock SLAs require a separate profile.

At a boundary, validation of current status and an atomic transition decides the
winner; duplicate settlement cannot occur. Policy change invalidates queued new
spend but does not rewrite accepted terms. A paid fulfillment arriving after local
timeout is still an expense if the oracle paid it; Close/refund reconciliation
must use actual on-chain state. Nonces are not reused after an uncertain timeout.

### 17.6 Donation, account creation, and durable authority

Predictable PDAs may be prefunded before creation. Account creation MUST distinguish
a valid System-owned empty prefunded address from an incompatible owner/data
collision. Credit unsolicited funds as contributions, allocate only through a
verified path, and fail safely on incompatible state. Never derive spending caps
or customer revenue from raw purse balance increases. An attacker donation cannot
enlarge an action cap or purchase rights to its result.

Each action purse belongs to one operation generation and is never reassigned to
new work. A callee might record its signer as a future delegate or beneficiary.
Consequently that PDA MUST never later receive a new discretionary budget, become
a general job/swarm identity, or sign an unrelated operation. Recover late funds
only through a harness-controlled sweep. Persistent permissions and writable
shared state are part of the effect policy; a lamport cap alone does not bound
the damage of deleting data or creating a nonmonetary obligation.

All identity, question, action, message, and agreement counters use checked
increments and explicit network/program/generation domains. Exhaustion stops new
work. Closed identities retain a small tombstone and receipt-root commitment;
owner nonce/generation reuse and old callback replay are rejected. Reclaimable
rent excludes retained tombstones, receipts, and still-required evidence.

### 17.7 Dependency and verifier integrity

The admitted footprint includes direct and reachable executable dependencies,
code identities, mutable configuration owners/authorities, writable state scope,
and result/settlement verifiers. The initial generic effect profile permits only
reviewed bounded dependencies, with explicit System operations. Opaque routing
to other programs, unlimited delegate authority, or unknown persistent side
effects requires a separately audited adapter and a fresh admission.

An immutable program can read mutable hostile state; executable pinning does not
establish semantic integrity. Revalidate security-relevant configuration and
postconditions at execution. The provider's own self-report MUST NOT be the only
evidence that its paid output is correct. A dispute resolver and delivery verifier
controlled by the same beneficiary are a disclosed conflict, not independence.

### 17.8 Budgets, retention, and economic cold start

Use checked signed/intermediate arithmetic for deficits and checked fixed-point
products. Compare available resources before subtraction; never wrap an unsigned
balance. Rounding is conservative: costs up, collectible revenue down. A zero or
negative measured burn rate yields a separately labeled nondepleting estimate,
not division by zero or an unconditional infinite-runway claim.

Accounting windows have a fixed on-chain slot origin and length. Reservation
occurs against the window at admission and remains charged until settlement or
release; crossing a boundary cannot erase an outstanding exposure. Apply a
rolling aggregate/lifetime ceiling as well as window limits to prevent adjacent
window bursts. Goal, provider, recipe, and mode changes do not reset loss counters.

Unknown providers have no demonstrated positive collection probability. They may
receive a deliberately budgeted experiment only within the exploration allowance
or a mechanically secured profitable agreement. Do not require proof of profit
to learn every new tool, but do not label that experiment expected income. Stop
when experiment, cumulative loss, or capital-lock budgets are exhausted.

Preallocate the terminal receipt/evidence capacity for all admitted operations,
including worst-case retries and maintenance. Invalid unadmitted traffic gets
bounded aggregate counters, not an attacker-funded excuse to grow the agent's
permanent memory. Directly observed configuration changes and disputed outcomes
cannot be replaced with an ungrounded model summary. Typed facts cite receipts;
untrusted summaries retain their lower evidence class.

Per-job margins include storage capital growth and its opportunity cost, plus
inference, tools, verification, and recovery. A positive cash margin that steadily
locks all free capital into nonreclaimable history does not pass survival tests.
Record retained storage separately at closure; never promise both permanent full
history and recovery of the rent backing that same history.

### 17.9 Reciprocal disputes and unknown independence

The agent MUST honor the same dispute/response interface when it sells work.
Customers can submit a covered claim and obtain the contract's refund or ruling
without agent permission. A valid adverse ruling reduces agent equity and remains
in the kernel's retained case record; upgrading or corrupting a harness-local
summary cannot erase that record or withdraw reserved collateral. Renaming or
pausing the agent does not remove settlement rights. Agent insolvency does not
delete an existing claim.

Public keys authenticate entities but cannot prove different operators, customers,
model providers, or economic beneficiaries. Record independence as known,
correlated, or unknown with evidence. Unknown independence MUST NOT be treated as
uncorrelated votes or demonstrated independent demand. Bootstrap swarms use bounded permissioned membership
and objective milestone verification; they do not claim permissionless sybil-proof
governance. Evidence-backed customer experiments and ablations, rather than address
counts or repeated model agreement, support any later profitability claim.

## 18. Multisig and scoped governance

[MULTISIG.md](MULTISIG.md) defines the proposed controller integration, roles, and
proposal lifecycle. These requirements are normative for the multisig profile:

1. Store stable origin identity separately from current administrative authority.
   Support a single-key development profile and a verified controller-PDA profile.
   Do not treat an SPL-token multisig or a named third-party product as a generic
   controller without verifying its Slonana deployment, ABI, and authority scope.
2. The controller MUST verify `1 <= m <= n`, unique eligible members, authenticated
   approvals, exact payload/account commitments, domain separation, configuration
   epoch, threshold-ready delay, expiry, and one successful execution. Invalid
   thresholds are rejected, not clamped. Initial approvals are recorded on chain;
   a PDA member approves by CPI and a wallet member by transaction signature.
3. Before execution, approval revocation or membership change MUST invalidate
   stale readiness. Regaining quorum restarts the delay. Rotated configurations
   invalidate old proposals; replacing an admin controller requires the old
   authority's valid delayed authorization and the new authority's acceptance.
   The transition is atomic and leaves no ownerless intermediate state.
4. Governance instructions execute through the verified controller with its PDA
   signer. A generic untrusted tool-call path MUST NOT be able to supply that
   authority or turn inferred/model-provided text into approval. Required admin
   accounts are measured separately from autonomous eight-account timer phases.
5. Routine autonomous actions use an already authorized operating allocation.
   They MUST NOT require a fresh human quorum. Controller-held strategic reserves
   are outside the harness's signer authority. Allocated money remains exposed to
   harness upgrades; a stronger allowance claim needs separate immutable enforcement.
6. Loader upgrade governance MUST be identified separately from per-agent owner
   governance. Every agent on a shared deployment is affected by that loader
   authority. Execution binds approved code bytes and buffer identity and rejects
   substitution. No retained deployer or controller emergency key may bypass the
   advertised threshold. Controller upgrade powers are part of the disclosed trust.
7. The immutable obligation kernel has no multisig override of existing customer
   terms. Swarm approval likewise cannot bypass its acceptance verifier or change
   already funded milestone rights without the contract's amendment consent.
8. An optional guardian can pause new discretionary spending only. Normal quorum
   controls resumption. Quorum loss never automatically lowers m or grants a
   single-key rescue; any alternate recovery authority must be precommitted with
   its own delay and disclosed risk. Kernel remedies remain available independently.

The first human governance proposal is 2-of-3 independent keys with configured
delays for high-impact actions. Actual members, delay lengths, code identities,
and recovery policy are deployment configuration requiring explicit owner choice
at that stage; this document creates no wallets or assumed approvals. An on-chain
agent or nested controller counts as one registered member, not as its internal
N signers, and does not establish independence from other registered members.

## 19. Service profiles, delivery evidence, and composed work

The scenario IDs in [DESIGN.md](DESIGN.md) identify application hypotheses, not
extra instructions or already supported adapters. All profiles use the existing
offer/accept/submit/settle lifecycle. Concrete wire layouts MUST be fixed only
after M0 account, payload, verifier and compute measurements. The following is a
logical contract schema; its digest alone does not make omitted terms enforceable.

Each contract, delivery and verification phase MUST have a measured account/compute
footprint. Additional logical fields do not relax the eight-account autonomous
phase limit. Split bounded phases where valid or reject the profile when all
required checks cannot fit; do not omit a verifier dependency to fit the budget.

### 19.1 ServiceContract and admission

| Logical field group | Required meaning |
|---|---|
| Domain and parties | Network/deployment, kernel/version, agent generation, customer and provider authorities, nonce, payment/refund beneficiaries |
| Service identity | Scenario/class, immutable service/schema version, adapter and dependency identities, permitted methods and account scope |
| Input and output | Canonical input commitment and availability, encoding, units, rounding, size bounds, output schema and delivery channel |
| Evidence | Predicate/verifier identity, required records, causal attribution if sold, source/signer/configuration bindings and freshness |
| Quote | SLON price, maximum expenditure, deposits/collateral, collection rule, quote expiry, capacity reservation rule |
| Lifecycle | Acceptance, submission, challenge and expiry boundaries; slot basis; cancellation, partial completion and settlement states |
| Risk and remedies | Maximum agent liability, reserved terminal cost, refund/dispute coverage, covered versus uncovered losses, provider default |
| Retention | Required public evidence, artifact availability period, receipt retention, payer for storage and cleanup |
| Workflow | Bounded stage/dependency graph if supported, milestone prices and proofs, replacement and compensation permissions |

Canonical encoding MUST be versioned, length-delimited, and unambiguous, with
checked monetary arithmetic and explicit rounding. Terms required for enforcement
MUST be available to the kernel/verifier in validated accounts; essential business
semantics MUST NOT be an unreadable hash or mutable URL. Code, schemas, evidence
identities and configuration covered by a contract cannot change silently.

Acceptance MUST atomically check quote expiry, exact terms and funding, reserve
capacity and worst-case costs, and bind an immutable contract ID. Repeated accepts
return/refer to the same accepted contract or reject; they MUST NOT create a
second liability. The initial implementation has one active delivery job per
agent and one serial planning pipeline. Separate cleanup/claim obligations remain
tracked and funded; being able to maintain them does not create extra job slots.
Unaccepted offers MUST be capped and sender-funded where storage is required.

Provider price or state changes after quoting require re-admission before
commitment. After commitment they are an agent delivery risk within its reserved
cap; the customer cannot be charged extra without the contract's amendment
consent. Unsupported liability, insufficient deadline slack, missing delivery
rights, unavailable evidence or unknown resource bounds MUST reject admission.
The contract MUST identify any off-chain obligations it does not enforce. A
numerical on-chain liability cap MUST NOT be advertised as eliminating external
legal obligations.

### 19.2 Evidence profiles and availability

`NativeDeterministic` is the initial earning profile. It accepts only a measured
bounded predicate over authenticated chain state and available committed inputs.
An execution bounty MUST bind attributable completion to this job and worker;
merely reading a postcondition that another actor caused does not qualify. When
the target supplies no suitable receipt or atomic integration, the agent MUST
decline that bounty or offer a distinctly priced observation service instead.

`AttestedExternal` and `SubjectiveAccepted` are disabled until separately reviewed
and implemented. Their contracts MUST identify source/adjudicator authority,
collateral, timeout, equivocation handling, conflicts and settlement assumptions.
An oracle transport signature authenticates the transport's committed response;
it MUST NOT be promoted into source independence or a proof of physical truth.
Source key rotation/revocation MUST follow precommitted temporal rules: when an
observation was valid, which key epoch signed it, and whether later revocation
affects an unsettled claim. An arbitrary new key cannot replace a contracted one.

Delivery evidence MUST bind artifact bytes or an implemented availability proof
to the agreed recipient/channel and period. Hash-only delivery MUST NOT satisfy
a promise of accessible bytes. Initial small outputs reside in bounded on-chain
records under the kernel or a pinned immutable store, with rent and retention
funded before acceptance. An upgradeable planner MUST NOT be able to erase the
bytes needed for an active remedy or contracted availability period. Large artifacts
need a separate tested delivery/verification profile; off-chain pointers alone do not
suffice. Transport success, provider `completed` status and invoice issuance are
not equivalent to verified delivery or collected payment.

Acceptance verifiers MUST have adversarial semantic fixtures, not just a passing
example: wrong units, duplicate records, rounding boundaries, malformed encodings,
stale observations, substituted outputs, unavailable artifacts and wrong workers.
An immutable verifier bug cannot be repaired by unilateral substitution on a live
contract. New jobs can stop; existing funds follow the original bounded terminal
rules or an explicitly preaccepted mutual amendment route. No emergency majority
may invent seizure rights. Migration is for new terms, not silent reinterpretation.
A semantically wrong but contract-valid payout is a contract/verifier failure;
it MUST NOT automatically be classified as provider fraud or clawed back without
an applicable preaccepted remedy. Record that distinction in outcome memory.

### 19.3 Recipes, partial effects, and compensation

Initial earning jobs use one bounded service with deterministic acceptance.
Serial recipes have at most eight bounded steps, may call admitted tools, and
MUST reserve their complete worst-case cost and fit the single active job.
M6 agreements have at most three members and
four milestones, no nested swarms, and a bounded acyclic dependency graph. Each
stage binds its input/output, verifier, spend cap, dependency, deadline, and result.
Larger graphs, indefinite subscriptions and unrestricted fan-out are disabled.

Multiple transactions MUST NOT be described as an atomic workflow. A completed
stage is an irreversible fact unless the underlying service supplies a separately
authorized reversal. Failure stops dependent stages, records the specific cause,
and follows preaccepted replacement, refund or compensation rules. Retrying an
ambiguous external effect requires a delivery query and stable operation ID;
unknown delivery cannot justify blind repurchase. Compensation has its own cap,
deadline, evidence and failure state. It cannot guarantee restoration.

Milestone settlement MUST preserve earned shares when later stages fail. The
sum of paid, reserved and refundable amounts MUST reconcile without double use.
The agent's customer obligation and its supplier claim are separate records;
a failed supplier does not automatically excuse the agent or fund the customer's
refund. Required buffers, subcontractor collateral and terminal resources MUST
be reserved at acceptance. The initial profile MUST reject a contract requiring
uncapped consequential loss, an unfunded guarantee, or automatic borrowing.

### 19.4 External interfaces and data boundaries

External MCP/A2A/agichan adapters are optional transports and discovery surfaces.
They MUST map remote identity, schema version, task ID, status, evidence and error
states explicitly to local typed records. A remote task marked complete MUST NOT
map directly to `Paid`; a remote cancel MUST NOT bypass committed liabilities.
AEA's SVM discovery/CPI conventions are distinct from HTTP protocol conformance.
Claiming compatibility requires pinned protocol fixtures and actual integration
tests; a similar tool name or JSON schema does not establish it.

The default agent accepts public inputs and publishes public evidence. Secrets,
private source, personal records and undisclosed vulnerabilities MUST NOT be put
in public prompts, messages or evidence. Hashes of guessable sensitive values
MUST NOT be represented as confidential storage. A private-data profile requires
an explicit external custodian, allowed use/retention, credential management and
an evidence mechanism compatible with the contract. No API key is stored on chain.

Enterprise or physical-system actions require a separately authorized external
executor with exact tenant/target/method scope. An authenticated peer message
does not grant that scope. Initial profiles allow no such side effects. Optional
future profiles MUST satisfy Section 17.4 finality/idempotency requirements and
test the specified remedy when the external executor fails or refuses delivery.
