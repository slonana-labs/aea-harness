# Durable readonly actions

The harness exposes `prepare_read` (`05`) and `execute_read` (`06`) through its
[on-chain MCP interface](MCP.md). A controller authorizes a concrete readonly call
and expected result; anyone can execute that committed call in a later slot.
Preparation and completion persist through the same Slonad handler and action
record used by maintenance. Successful actions can be archived into chained
receipts before the journal is reused.

[`admit_decision`](DECISION_CHOICES.md) offers a second preparation path: the
controller delegates an exact readonly menu before inference, and the retained
model choice selects one entry. It shares the same execution and archival path,
with goal, menu and decision commitments retained in the action snapshot.

This is a zero-debit, exact-result profile. It does not choose its own goals,
price work, buy inference, settle paid jobs or prove arbitrary semantic truth.
Those require additional admission, verifier and custody adapters. A successful
result means the pinned target returned the authorized byte commitment with the
advertised layout. An explicitly empty result verifies successful return only.

```mermaid
sequenceDiagram
    participant Controller as Wallet or multisig controller
    participant H as D harness
    participant State as Core, action and capability
    participant Keeper as Permissionless caller
    participant Tool as Pinned AEA executable
    Controller->>H: prepare_read: call, bindings, expected hash, revisions
    H->>State: Authenticate records, capability PDA and controller
    H->>H: Pin code, build snapshot, match typed call, prepare plan
    H->>State: Persist Core and complete prepared action
    Note over State: Durable boundary; caller may disappear
    Keeper->>H: execute_read: exact revisions and readonly roles
    H->>State: Reload and authenticate committed snapshot
    H->>Tool: CPI with only callee accounts and target; no signer seeds
    Tool-->>H: Fresh result with exact producer and layout
    H->>H: Recheck code and protected state; match result hash
    H->>State: Persist verified terminal action
    Keeper->>H: archive
    H->>State: Append full action receipt, then clear journal
```

## Preparation ABI

All offsets below refer to wallet instruction bytes. Agent dispatch replaces the
one-byte opcode with the eight-byte little-endian FNV-1a selector of `prepare_read`;
all following bytes are unchanged. Payload length excludes the four-byte logical
header, so it remains the same for both selectors.

| Offset | Width | Meaning |
|---:|---:|---|
| 0 | 1 | `05` |
| 1 | 1 | Version `1` |
| 2 | 2 | Payload length: `68 + instruction_length + account_count * 64` |
| 4 | 8 | Expected Core revision |
| 12 | 8 | Expected action/journal revision |
| 20 | 8 | Expected capability revision |
| 28 | 8 | Deadline slot |
| 36 | 32 | Expected output digest |
| 68 | 2 | Target instruction length, at most 256 |
| 70 | 1 | Callee account count, at most four |
| 71 | 1 | Reserved, must be zero |
| 72 | Variable | Exact target instruction, followed by ordered `(key32, owner32)` bindings |

The largest wallet instruction is 584 bytes. The on-chain compiler constructs
the full 1,088-byte snapshot; callers do not put that snapshot in the transaction.
The target instruction contains its own exact wallet opcode or agent selector,
followed by the fixed-width data fields of its retained capability claim.

Preparation requires exactly eight roles:

| Index | Role | Privileges and checks |
|---:|---|---|
| 0 | Core | Writable, nonsigner, harness-owned, exact agent key |
| 1 | Action | Writable, nonsigner, harness-owned, exact Core journal key |
| 2 | Receipts | Readonly, harness-owned, exact Core receipts key; validated history reconciles capacity and totals |
| 3 | Treasury | Readonly, System-owned, empty; actual balance covers reserve floor |
| 4 | Capability | Readonly, harness-owned, canonical capability PDA; schema and identity hashes verified |
| 5 | Target | Readonly executable matching inventory identity |
| 6 | ProgramData | Canonical readonly upgradeable ProgramData; for legacy loaders, duplicate target role 5 |
| 7 | Admin | Readonly signer matching Core admin; nonexecutable; owner unrestricted |

The admin can be a wallet or a controller PDA signed by an actual CPI. A boolean
approval or collection of human signatures cannot substitute for the configured
admin key. The harness does not implement the multisig controller's quorum rules.
It checks the signature the runtime exposes; actual controller/bank integration
remains a release test.

The snapshot binds current policy, inventory identity, executable digest,
sequence, exact accounts and instruction. Its preparation slot comes from Clock,
and earliest execution is that slot plus one. Admission checks active mode, idle
journal, current revisions, available receipt space, reserve floor, policy window,
mandate and capability expiry. Any failure leaves state unchanged. No payer or
purse is present and the action's debit and locked amount are zero.

## Execution ABI and authority

Wallet bytes are `06 01 18 00`, followed by Core, journal and capability revisions
as three LE u64 values. The exact length is 28 bytes. Agent dispatch uses the
selector for `execute_read` and the same remaining 27 bytes.

| Index | Role | Privileges and checks |
|---:|---|---|
| 0–1 | Core, action | Writable, nonsigner, authenticated as above |
| 2 | Capability | Readonly, canonical PDA with verified immutable identity |
| 3 | Target | Readonly executable, exact committed identity |
| 4 | ProgramData | Canonical readonly account; legacy loaders duplicate role 3 |
| 5–8 | Input 0–3 | Used slots match ordered snapshot keys/owners; unused slots duplicate role 3 |

Duplicate placeholders use canonical loader aliases. Independently serialized
repeated keys are rejected. Used callee roles must be distinct readonly nonsigners;
ambient writable or signer privileges reject. They cannot expose harness-owned
state, the controller, treasury, receipts, Core, action, target or ProgramData.

The target receives only actual callee AccountInfos plus its executable account.
The four placeholder roles do not become target metas. No authority seeds reach
the target. Code identity, callee owners/balances/data and protected Core/action/
inventory records are checked before and after CPI. A changed source, result
mismatch or failed syscall aborts the instruction. Local tests observe the outer
error and exact VM postimage; transaction rollback requires the actual bank.

```mermaid
flowchart LR
    Proposal["Controller proposal"] --> Admission["Typed binding + policy + Clock"]
    Admission --> Intent["Prepared snapshot and intent hash"]
    Intent --> Transport["Pinned readonly CPI"]
    Transport --> Exact["Exact declared result and expected digest"]
    Exact --> Terminal["Terminal completion commitment"]
    Terminal --> Receipt["Chained full action receipt"]
    Transport -->|Failure| Pending["Prior prepared intent remains on chain after rollback"]
    Pending -->|Retry within deadline| Transport
    Pending -->|Deadline passed| Expired["Unresolved expiry; no fraud claim"]
    Expired --> Receipt
```

## Result commitments and recovery

`expected_output = SHA256(pad16("AEA-H2-RESULT1") || raw_return_bytes)`.
The snapshot verifier key is the ASCII `AEA-H2-EXACT-RETURN1` padded to 32 bytes.
This is a profile identifier, not an executable verifier address. Job, quote and
dependency keys and minimum output are zero for this profile.

On success, completion is:

`SHA256(pad16("AEA-H2-DONE1") || intent_hash32 || completed_slot_LE64 || expected_output32)`.

The journal records `successVerified`, the completion slot and commitment, with
zero spent and received. The full snapshot and expected digest remain in the
action and archived receipt. Raw returned bytes are not retained separately.
A digest cannot reconstruct missing result bytes; applications needing retrieval,
fuzzy evaluation or asynchronous proof must use a different verifier/storage
profile. Neither success nor expiry establishes fraud, revenue or economic value.

Failures do not consume the prepared action. A keeper can retry within its window;
after the deadline, existing `expire` produces an unresolved terminal record and
`archive` retains it. Zero exposure means there is no purse to recover. Repeated
successful execution fails the revision/phase guards. Receipt capacity remains
six actions per current page; automatic page rotation is not implemented.

## MCP encoding and evidence

The preparation descriptor publishes its tail as `instruction_and_bindings:bytes`.
The [AEA gateway contract](https://slonana.com/docs/aea) maps this to a string field
and leaves instruction encoding to the caller. The wire table above defines that
encoding; the descriptor does not imply base64 decoding or gateway transaction
construction. Execution publishes all nine fixed roles, including placeholders.

The generic descriptor normalizer rejects preparation's variable bytes (`781`)
and execution's ninth account (`782`). A specialized controller client can use
the published ABI. Generic readonly eligibility is not a requirement for an
administrative harness tool, and must never be fabricated by dropping fields.

[Independent fixtures](../tools/host/read_action_fixtures.d) construct expected
wire bytes, snapshots, hashes, state transitions and archived receipts without
importing production encoders. [Compiled checks](../tools/host/read_action_checks.d)
execute the public harness, reload actual postimages between transactions, and
assert minimum CPI authority and full account postimages under both zero and
nonzero stack fills. [Execution evidence](research/read-action-execution.json)
binds the tested artifact and sources. VM instruction counts exclude native
syscall costs and are not Slonana compute-unit measurements.

The suite passes 326 executions, including 48 restarted prepare/execute/archive
lifecycles, across both stack fills. Its largest observed case uses 292,778 VM
instructions under a 500,000 test ceiling. These measurements do not close the
actual bank, controller or deployment gates.
