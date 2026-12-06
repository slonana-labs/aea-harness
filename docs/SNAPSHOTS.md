# Executable intent snapshots and restart

The [snapshot codec](../source/aea/snapshot.d) freezes the bytes and permissions of
a proposed tool call. The [durable action record](../source/aea/action_record.d)
keeps that snapshot alongside its lifecycle metadata, and the
[hash boundary](../source/aea/snapshot_hash.d) checks the commitment again on reload.
These components compile to SBF and execute in native and D-VM tests.

The [public readonly action profile](READ_ACTIONS.md) connects these components
to controller-authorized preparation and permissionless execution.
The harness creates full action accounts and six-slot [receipt pages](PERSISTENCE.md),
authenticates the exact intent on load, retains it on expiry and archives it before
clearing the journal. [Capability inventory](CAPABILITIES.md) and the
[readonly call adapter](TOOL_CALLS.md) authenticate and bind the intended call;
exact-result verification precedes durable completion. Autonomous economic admission,
purse funding and other semantic verifier profiles remain incomplete. A successfully
parsed snapshot does not authorize spending.

## From a candidate to an executable record

```mermaid
flowchart TB
    Candidate["Candidate tool, arguments, accounts and quote"] --> Admission["Authenticate registry, code, policy, quote and verifier"]
    Admission --> Freeze["Canonical bounded snapshot bytes"]
    Freeze --> Hash["Domain-separated commitment and action ID"]
    Hash --> Bind["Bind agent, policy epoch, sequence and preparation slot"]
    Bind --> Handler["Pure Slonad prepare handler reserves exposure and receipt capacity"]
    Handler --> Record["Stage lifecycle metadata and complete snapshot"]
    Record --> Storage["Commit full action record to its bound account"]
    Storage --> Reload["Reload in a later invocation"]
    Reload --> Verify["Recompute commitment; compare metadata and current Core"]
    Verify --> External["Recheck target code, quote and runtime account bindings"]
    External --> Execute["Bounded CPI and verified result"]
    Execute --> Retain["Retain snapshot with terminal evidence before journal reuse"]
```

Canonical parsing, commitment, Core/metadata binding, pure admission and full-record
encoding/reload are implemented, including account creation, maintenance writes
and full-record archival. Authentication of the candidate, external execution and
provider outcome evidence remain integration work.
The probe's scratch-buffer write demonstrates serialization, not bank persistence.

## Snapshot wire format

The version-1 snapshot is exactly **1,088 bytes**. Integers use little endian;
keys and hashes are raw 32-byte values. Compiler struct layout is never serialized.
Unknown versions, profiles, flag bits, excessive lengths and nonzero unused bytes
reject. The `SnapshotView` borrows immutable bytes instead of copying the whole
snapshot onto each handler's stack. Public binding operations revalidate those
bytes. Internal maintenance helpers reuse a successfully authenticated view only
while its backing account stays unchanged and no external CPI intervenes. Callers
must refresh and reauthenticate observations after external IO.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | ASCII `AEASNAP1` |
| 8 | 2 | Schema version 1 |
| 10 | 1 | Permission profile: 0 readonly, 1 bounded purse, 2 native oracle, 3 fixed-price worker |
| 11 | 1 | Ordered callee account count, 0–4 |
| 12 | 2 | Instruction-data length, 0–256 |
| 14 | 2 | Expected return length, 0–1,024 |
| 16 | 32 | Invoking harness program |
| 48 | 32 | Agent/Core key |
| 80 | 32 | Journal key |
| 112 | 32 | One-operation purse key; zero for readonly |
| 144 | 32 | Target program |
| 176 | 32 | Required target owner/loader; zero only for the pinned native-oracle profile |
| 208 | 32 | Executable identity commitment; native ABI marker for profile 2 |
| 240 | 32 | Capability commitment |
| 272 | 32 | Policy commitment |
| 304 | 32 | Job/agreement identity, or zero |
| 336 | 32 | Quote commitment, or zero |
| 368 | 32 | Deterministic verifier identity |
| 400 | 32 | Expected output commitment |
| 432 | 32 | Dependency-receipt commitment, or zero |
| 464 | 8 | Action sequence, nonzero |
| 472 | 8 | Policy epoch, nonzero |
| 480 | 8 | Preparation slot |
| 488 | 8 | Earliest execution slot |
| 496 | 8 | Inclusive execution deadline |
| 504 | 8 | Maximum irreversible debit |
| 512 | 8 | Maximum locked capital |
| 520 | 8 | Minimum output value, interpreted by the admitted verifier |
| 528 | 8 | Quote expiry; zero exactly when quote is absent |
| 536 | 4 × 72 | Ordered account bindings |
| 824 | 256 | Exact CPI instruction bytes, or profile-specific retained-request binding; zero beyond declared length |
| 1080 | 8 | Reserved zero bytes |

An account binding contains key (32), required owner (32), flags (1), and seven
zero bytes. Flag bit 0 is writable; bit 1 is signer. Unused account slots are zero.
Accounts cannot repeat. The four-account ceiling fits the proposed bounded CPI
profile; it does not imply that every registered tool fits this profile.

The first-page receipt ordinal follows the monotone action sequence. There is no
automatic retry: execution requires prepared state and a later successful
transition consumes that state. Dependency and job commitments bind references;
their presence is not proof that those references are valid, settled or accessible.
Future workflow adapters must verify them before admission. Unsupported adapters,
argument encodings and receipt-page schemes require an explicit profile change.

## Permissions and admission boundaries

| Profile | Required behavior |
|---|---|
| Readonly | Zero purse and debit/locked-capital caps; no signer or writable callee accounts |
| Bounded purse | Exactly one matching purse binding, System owner and signer+writable flags; no other callee signer |
| Native oracle | Fixed native HTTP-oracle target; exactly purse signer+writable, fixed registry writable, derived response writable; no other accounts or signers |
| Fixed-price worker | Kernel-owned writable job, readonly worker PDA signer for acceptance, writable nonsigner treasury for payment. The adapter supplies only the roles each kernel instruction needs. |

All profiles exclude the harness program, Core, Journal and target from the
callee account list, and reject harness-owned callee data. Core binding also
excludes receipt storage and the admin from both the target role and callee
accounts. Profile 3 permits the bound treasury only as account 2 in the snapshot,
where it receives the agreed price. All other profiles exclude the treasury
from callee accounts. The [worker adapter](OBLIGATIONS.md#working-for-a-funded-job)
commits the immutable kernel, job, terms, complete output, cost bounds and slot
window. The generic readonly executor rejects worker snapshots.

The [native-oracle snapshot adapter](ORACLE_INTENTS.md#native-oracle-action-profile)
commits a request hash, response address and storage cost instead of copying up to
4,740 request bytes into the 256-byte argument area. Its actual Request wire is
retained separately and authenticated against that commitment. The native target
uses no executable account; its ABI marker does not claim a code-content hash.
Readonly tool compilation rejects this profile. Public oracle provisioning and
execution remain integration work.

The purse's canonical PDA, empty-data state, balance and signing seeds must be
proved by the execution boundary. A stored key and signer bit do not establish
those facts. Likewise, matching executable, capability, quote and verifier hashes
only establishes what was committed. The runtime must independently establish
what code and agreement those hashes identify. The public
[Slonana program interface](https://slonana.com/docs/programs) exposes the CPI and
hashing primitives; it does not supply these application-level admission proofs.

Preparation requires current agent/journal identity, policy hash and epoch,
next sequence, active/idle mode and the actual preparation slot. The existing
Slonad handler separately checks spend caps, reserve floor, cash, mandate,
receipt capacity and monotone counters. A snapshot cannot extend those limits.

Execution readiness requires a valid prepared Core/Journal pair, matching
snapshot metadata, matching commitment and a slot within the admitted interval.
Owner pause blocks it. An already admitted action can still be checked in
conserve, hibernate or wind-down mode; those modes cannot bypass the separate
admission rules for new work. Terminal records remain readable but cannot execute
again. These checks are necessary conditions, not a public execution endpoint.

## Commitments

The exact intent preimage is:

```text
"AEA-H2-INTENT1" padded with two zero bytes to 16 bytes
| invoking harness program (32)
| canonical snapshot (1,088)
```

The exact action-ID preimage is:

```text
"AEA-H2-ACTION1" padded with two zero bytes to 16 bytes
| invoking harness program (32)
| agent key (32)
| action sequence (LE64)
| intent commitment (32)
```

Both use SHA-256 through explicit C slice descriptors. The invoking program must
match the program embedded in the snapshot. The first digest covers every account
owner, flag, argument and zero padding byte. The second domain binds the stable
operation identity to its complete intent. A failed syscall clears both public
outputs, including when the first hash succeeds and the second fails.

## Durable action record

The record is **1,440 bytes**: common header kind 4, the exact 288-byte lifecycle
metadata, then the 1,088-byte snapshot. The outer header uses `AEAHARN2`, schema 1,
header length 64 and payload length 1,376. Its agent and revision must exactly
match the embedded metadata. Existing metadata codecs remain useful for pure
state transitions; only the full record contains enough bytes to reconstruct CPI.

```mermaid
flowchart LR
    Header["64-byte identity and revision header"] --> Metadata["288-byte lifecycle metadata"]
    Metadata --> Snapshot["1,088-byte executable snapshot"]
    Snapshot --> Digest["Recomputed intent commitment"]
    Digest --> Match["Must equal metadata intentHash"]
    Metadata --> Match
    Match --> Ready["Current Core, phase, policy and deadline checks"]
```

An idle record has an entirely zero snapshot area. A prepared or terminal record
must contain a canonical snapshot matching its agent, capability, policy, sequence,
preparation/earliest/deadline slots and debit/locked caps. Loading recomputes the
intent commitment before releasing metadata or a view. The full load also derives
the action ID; maintenance omits that unused second hash. Terminal records retain
the original snapshot and commitment, from which the action ID remains derivable.
Receipt archival copies this entire record before journal reuse.

Encoding stages metadata, header and two bounded snapshot halves before writing.
The output may overlap the input snapshot. Any validation error leaves the output
unchanged. The split avoids unsupported large-memory helper calls in the pinned
SBF backend; slice outputs and grouped load results also respect its register
calling convention. This is allocation-free code within 4,096-byte frames.

## Verification and integration queue

The [independent fixtures](../tools/host/snapshot_fixtures.d) generate canonical
wire bytes, commitments, action IDs and complete postimages without importing the
production codecs. The [native tests](../tests/snapshot_test.d) exercise all short
snapshot/record lengths, output capacities, overlap, malformed fields, hash failures,
mode/deadline boundaries and terminal retention. Every byte of the durable record
is individually corrupted and must reject on reload.

The [compiled probe](../probes/snapshot_entry.d) runs canonical admission through
the pure handler, writes a full record to test scratch storage, reloads serialized
records and checks readiness. The D VM repeats corruption, profile, boundary,
program-replay and hash-failure cases under zero and `0xa5` stack fill. Full input
postimages and returned bytes are checked. [Build](research/snapshot-build.json)
and [execution](research/snapshot-execution.json) receipts bind results to the
artifact and source hashes. These tests do not prove actual bank persistence,
cryptographic code identity or CPI authorization. The separate maintenance suite
checks full account postimages, including exact snapshot retention on expiry and
archival through all six receipt slots; actual bank execution remains unverified.

The current suite passes 5,905 native checks and 3,872 compiled executions. The
largest probe execution uses 82,670 D-VM instructions, below its 300,000-instruction
test ceiling. SHA syscall cost is not modeled, so this is not a chain CU quote.

The next integration is authenticated capability and candidate admission feeding
public preparation, then readonly execution with semantic verification and durable
completion, followed by purse-isolated paid execution and recovery. Funded
receipt-page rotation must extend the six-action lifetime without erasing history
or loosening journal identity checks. Complete provider evidence and dispute
attachments need their own bounded, funded storage.
