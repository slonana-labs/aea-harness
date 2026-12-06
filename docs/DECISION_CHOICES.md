# Delegated model choices

`admit_decision` lets any relayer turn a retained model `call` into the next
readonly action, within an exact menu authorized by the controller before
inference. The model chooses a capability and typed arguments. It cannot choose
new account authority, a spending cap, an output verifier or an execution deadline.

This is a bounded selection mechanism. It supports choosing among deterministic
checks, readonly service calls and precommitted recipes whose exact return bytes
are already known. It does not yet support discovering an unknown answer and
judging its semantics, paying a provider, accepting a job, or starting a swarm.
A successful readonly call earns no revenue and does not make the agent solvent.

The [choice validator](../source/aea/decision_choice.d) returns an authenticated
borrowed menu view through `Result!ChoiceView`. The
[account interpreter](../source/aea/read_action_input.d) authenticates persistent
accounts, resolves that selection, and passes the resulting snapshot through the
ordinary Slonad action handler. No model field becomes an effect directly.

## Delegation and lifecycle

The wallet or multisig controller prepares an inference request with
`decision_permission = 1` (`exactReadChoice`) and the hash of a canonical menu.
Permission `0` retains advice without delegating execution. Unknown permissions
are rejected. The permission is committed in the question identity and action
snapshot and copied into the immutable decision record during consumption.

```mermaid
sequenceDiagram
    participant C as Wallet or multisig controller
    participant H as Harness
    participant O as Native oracle
    participant R as Permissionless relayer
    participant T as Admitted readonly tool
    C->>H: prepare_infer(menu hash, permission 1, exact request and caps)
    R->>H: issue_infer
    H->>O: Committed Request
    O-->>H: Authenticated model response
    R->>H: consume_infer
    H->>H: Retain decision, Close, settle costs
    R->>H: archive for inference
    R->>H: admit_decision(menu preimage, selected entry)
    H->>H: Recheck delegation, sequence, policy, code and exact selection
    H->>H: Persist next readonly action
    R->>H: execute_read in a later slot
    H->>T: Minimum readonly accounts; no signers
    T-->>H: Typed return bytes
    H->>H: Verify exact result and protected state
    R->>H: archive for selected action
```

The diagram's oracle reply is externally fulfilled; programs do not wake themselves
or run inference locally. Relayers submit transactions and pay network fees.
No relayer reward or autonomous scheduling mechanism is implemented by this path.

The Core must be active and idle, with the inference sequence equal to
`archivedSequence` and `nextSequence - 1`. The retained decision must be a valid
`call` from that sequence, with the current agent, journal, policy hash and epoch.
Clock must not precede the decision's retention slot. The selected deadline must
leave a later execution slot and fit the existing mandate and capability expiry.

Admission advances the Core sequence. Replays fail during the selected action
and after it is archived. If another action gets admitted first, the old decision
becomes ineligible. There is no mutable “consumed” bit or resettable allowance.
Policy changes revoke outstanding choices through epoch/hash matching; pausing
prevents both new admission and readonly execution. Historical receipts remain.

```mermaid
stateDiagram-v2
    [*] --> Retained: authenticated consumption
    Retained --> Eligible: inference archived and current policy matches
    Eligible --> Prepared: admit one committed call
    Eligible --> Ineligible: policy changes or another action advances sequence
    Prepared --> Terminal: exact readonly result or deadline expiry
    Terminal --> Archived: receipt appended
    Archived --> Ineligible: old decision cannot authorize another action
```

## Public instruction

Wallet opcode `0a`, or the eight-byte FNV selector of `admit_decision`, takes eight
accounts. All are nonsigners. Positions 0 and 1 are writable; the rest are readonly.

| Position | Role | Authentication |
|---:|---|---|
| 0 | Core | Harness owner, canonical record and exact self-key |
| 1 | Action | Harness owner, Core journal key, authenticated snapshot and state pair |
| 2 | Receipts | Harness owner, Core receipt key and reconciled complete history |
| 3 | Treasury | Core treasury key, empty System account; observed solvency |
| 4 | Capability | Harness owner, immutable canonical inventory PDA, schema and content hashes |
| 5 | Target | Exact capability target; executable and current code commitment |
| 6 | ProgramData | Upgradeable loader binding; legacy loaders use a duplicate of role 5 |
| 7 | Decision | Harness owner, canonical decision PDA, immutable schema and revision |

Decision PDA seeds are `aea-h2-decision`, Core key and the inference sequence as
LE64 under the harness program. Account identities cannot be substituted even if
an attacker copies otherwise valid data into another account.

| Wallet offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Opcode `0a` |
| 1 | 1 | Version `1` |
| 2 | 2 | Payload length: `27 + choices_length` |
| 4 | 8 | Core revision |
| 12 | 8 | Action journal revision |
| 20 | 8 | Decision revision, exactly `1` |
| 28 | 1 | Selected entry index |
| 29 | 2 | Canonical menu byte length |
| 31 | Variable | Exact menu preimage |

The capability and decision are both immutable revision-one records. The handler
checks the capability revision and the decision codec independently. Admission
has no CPI and allocates no new account. All fallible checks precede staged Core
and Action publication. The instruction is advertised through onchain MCP;
variable menu bytes require a specialized encoder, not the generic fixed-width
readonly adapter.
The 2,560-byte menu bound is a program input limit, not a promise that a maximum
menu fits a top-level transaction. Deployment must measure transaction and
controller-CPI delivery limits and constrain menus accordingly; no multipart
menu-upload protocol is implemented here.

## Canonical choice menu

Integers are little-endian. The menu has a 128-byte header followed by one to four
608-byte entries: at most 2,560 bytes. Every entry is validated, including entries
the model did not select. Unused capacity and reserved bytes must be zero.

| Header offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | `AEACHO01` |
| 8 | 1 | Version `1` |
| 9 | 1 | Entry count, 1–4 |
| 10 | 6 | Reserved zero |
| 16 | 32 | Core key |
| 48 | 32 | Policy hash |
| 80 | 32 | Nonzero goal commitment |
| 112 | 8 | Inference sequence / request nonce |
| 120 | 8 | Policy epoch |

| Entry offset | Bytes | Field |
|---:|---:|---|
| 0 | 32 | Nonzero capability ID, unique within the menu |
| 32 | 32 | Nonzero expected-return commitment |
| 64 | 8 | Absolute action deadline |
| 72 | 1 | Readonly account count, 0–4 |
| 73 | 1 | Typed argument count, 0–16 |
| 74 | 2 | Encoded argument length, 0–255 |
| 76 | 4 | Reserved zero |
| 80 | 16 | Argument types using the canonical decision enum |
| 96 | 256 | Argument bytes, with unused tail zero |
| 352 | 256 | Four ordered key/owner pairs; unused pairs zero |

The 255-byte limit leaves one byte for the capability's wallet opcode in the
256-byte call buffer. This profile requires a known wallet opcode for the target;
an agent-name-only descriptor needs a separate selector compilation path.
Widths must sum exactly to the encoded length; booleans
must be 0 or 1. Account keys cannot repeat or alias any admission role or a
protected Core role. Literal account bindings must also match the capability.

The commitment is SHA-256 over `AEA-H2-CHOICES1` padded with zeroes to 16 bytes,
the 32-byte harness program key, and the complete menu. This hash is the inference
candidate-set commitment. The selected capability ID and every typed argument
must match both the retained model advice and the current capability claim.
The caller-supplied index cannot change what the model selected.

The goal hash records the controller's approved purpose. It is not proof that a
call achieves that purpose. There is no mutable goal registry in this profile;
changing an active goal must revoke the old menu through policy/epoch changes.
The controller must include enough of the menu and selection contract in the
committed prompt for useful model output. Onchain hashing cannot prove that a
prompt is clear or that an inference provider will follow it.

A hash does not make its preimage available. This endpoint receives the menu in
the admission instruction and does not create a durable menu account. The
controller must make the exact bytes available to relayers; losing them can leave
an otherwise valid decision unusable. Including a recoverable representation in
the retained request is possible within its byte limit, but this profile does not
enforce or decode that convention. A durable onchain menu/recipe store and its
funding/retention policy remain necessary for independent recovery of this input.

## Execution and evidence

The ordinary readonly action snapshot carries a distinct verifier marker,
`AEA-H2-CHOICE-READ1`, padded to 32 bytes. Its `job` field is the goal commitment,
`quote` is the menu commitment, and `dependencies` binds the retained decision:
SHA-256 of `AEA-H2-DECISION1` padded to 16 bytes, program key, decision account key,
and the exact 1,024-byte decision record. The expected result uses the existing
`AEA-H2-RESULT1` domain and exact return bytes.
The snapshot's quote expiry equals the committed action deadline; the readonly
choice profile rejects any different relationship.

```mermaid
flowchart LR
    Menu["Controller menu"] --> Candidates["Program-scoped candidate hash"]
    Candidates --> Question["Committed question"]
    Question --> Decision["Canonical retained choice"]
    Decision --> Snapshot["Readonly action snapshot"]
    Menu --> Snapshot
    Capability["Current capability and exact executable"] --> Snapshot
    Snapshot --> Execution["Later-slot readonly CPI"]
    Execution --> Result["Exact typed return hash"]
    Result --> Receipt["Archived full action and completion hash"]
    Snapshot --> Receipt
```

Execution rechecks the current policy, capability, code, account identities and
owners, readonly privileges and exact result. No fee-bearing, signer-bearing or
write-capable claim can enter this profile. A changed return or upgraded program
fails; it does not trigger a retry with looser verification. A mismatched result
is not automatically evidence of a scam: changing world state, deadlines and
incorrect expectations are possible explanations. Paid disputes require their
own authenticated contract and evidence adapter.

The [pure tests](../tests/decision_choice_test.d) cover canonicality, input
preservation, menu commitments, current-policy revocation and typed selection.
The [public compiled tests](../tools/host/decision_choice_checks.d) carry saved
account bytes through preparation, issue, consumption, archive, admission,
execution and another archive. They use independently assembled capability
inventory, modeled native fulfillment and ABI-checking syscall hooks. They do
not establish real-bank authorization, rollback, profitability, deployment or
AEA registration.

The [execution receipt](research/decision-choice-execution.json) records 618
admission/execution checks, including 562 rejected cases, across 28 complete
inference-to-call lifecycles. The upstream preparation, issue, consumption and two
archive stages add 140 compiled invocations. All three supported loaders, both
public selector forms and stack fills, four-entry menus, four readonly accounts
and sixteen typed arguments are exercised. Every account byte is compared with
an independent expected postimage. The admission/execution maximum is 305,485 VM
instructions under a 750,000 test ceiling; upstream oracle stages retain their
separate ceilings. These are interpreter measurements, not chain CU or fee quotes.

| Choice status | Meaning |
|---:|---|
| 1180 | Noncanonical instruction or menu shape |
| 1181 | Agent, policy, nonce, account or commitment binding mismatch |
| 1182 | Delegation or current Core phase/mode does not authorize admission |
| 1183 | Retained policy hash or epoch differs from current policy |
| 1184 | Decision sequence is stale or admission predates retention |
| 1185 | Invalid selection, wrong proposal kind or ambiguous capability IDs |
| 1186 | Typed arguments do not match the menu and capability |
| 1187 | Menu or decision commitment hash failed |
| 1188 | Decision account is not its canonical PDA |

Existing account, receipt, capability, snapshot and readonly-call errors remain
distinct. No failure publishes a prepared action or invokes the selected tool.

This profile still consumes inference fees and permanent question/decision rent.
Receipt capacity is finite. An operator needs affordable provider admission,
scheduling, receipt rotation, useful semantic verifiers, paid obligations and
verified settlement before this can become a self-sustaining economic loop.
