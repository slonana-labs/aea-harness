# Account-backed Slonad interpretation

[programs/harness.d](../programs/harness.d) builds to `build/sbf/harness.so` and
executes maintenance and administrative instructions against initialized account
bytes. It authenticates account roles, invokes the pure handler, validates the
effect sequence and stages every fallible operation before writing records.

This is an implemented part of the full harness. A separate [creation path](CREATION.md)
funds and initializes canonical PDAs before this interpreter can load them.
Executable action admission, paid work and scheduling remain unsupported. The
maintenance corpus starts with independently constructed initialized accounts;
the creation corpus additionally checks fresh serialization and administrative
resume after creation. The program has not run through Slonana's actual bank.

## Authority and execution

```mermaid
flowchart TB
    Envelope["Runtime account envelope"] --> Roles["Exact keys, owners, flags, lengths and distinct roles"]
    Roles --> Records["Decode Core and Journal; verify receipt history"]
    Records --> Totals["Reconcile sequences, capacity, spending and revenue"]
    Totals --> Command["Decode supported command and expected revisions"]
    Command --> Clock["Read runtime Clock; observe treasury lamports"]
    Clock --> Handler["Pure Slonad handler"]
    Handler --> Result{"Result.match"}
    Result -- Error --> Return["Return without writes"]
    Result -- Plan --> Audit["Audit effect order, identities and revisions"]
    Audit --> Stage["Encode next records; hash new receipt"]
    Stage -- Error --> Return
    Stage --> Commit["Write receipt, journal and core"]
```

The [interpreter](../source/aea/persistence.d) accepts four accounts, plus an
optional fifth administrative signer. All roles must be distinct, nonexecutable
accounts; duplicate records and duplicate keys reject. Extra accounts reject.

| Position | Role | Binding and permission |
|---:|---|---|
| 0 | Core | Owned by the invoking program; key equals Core.agent; writable |
| 1 | Journal metadata | Same program owner; key equals Core.journal; writable when changed |
| 2 | Receipt page | Same program owner; key equals Core.receipts; writable when appending |
| 3 | Treasury | System-owned, empty data; key equals Core.treasury; balance observed only |
| 4 | Optional admin | Exact Core.admin key and runtime signer flag for administrative operations |

Signer bits are supplied by the runtime after transaction/CPI authorization. The
program does not treat an instruction field, an approval list or an individual
multisig member as authority. A bound multisig controller PDA can authorize the
call by signing through CPI. Verification of a selected controller implementation,
authority rotation and upgrade trust remains a separate gate in
[MULTISIG.md](MULTISIG.md). This interpreter never signs for the treasury or moves
lamports. The creation path establishes the treasury's canonical PDA binding.

The slot comes from `sol_get_clock_sysvar`'s 40-byte output. Cash comes from the
bound treasury account. Clients cannot supply a trusted slot, balance, settlement
verification or cleanup assertion. The [runtime interface](https://slonana.com/docs/programs)
provides sysvars and hashing; the matching local runtime implementations were
checked for the Clock and SHA-256 C layouts used here.

## Instruction profile

The unreleased version-1 maintenance profile follows SPEC's opcode allocation.
Each instruction is `opcode:u8 | version:u8 | payload_length:LE16`, followed by
`expected_core_revision:LE64 | expected_journal_revision:LE64 | arguments`.
Payload length includes both revisions. Exact lengths and versions are required;
stale revisions return an error before planning. Retrying a successful transaction
with its old revisions cannot append a second receipt.

| Opcode | Implemented action | Arguments |
|---|---|---|
| `01` | Configure the bounded hot policy while owner-paused and idle | Policy hash (32), then six LE64 fields: reserve floor, action cap, window cap, window slots, last admission, mandate end |
| `02` | Coordinate economic mode and elapsed expense window | Empty; this is the maintenance portion of Tick, without scheduling |
| `07` | Record clock-qualified expiry of a prepared action | Empty; reservation remains intact |
| `0b` | Pause/resume using the bound administrative signer | One byte, exactly 0 or 1 |
| `0f` | Archive a terminal journal whose reservation is already zero | Empty |

All other maintenance opcodes return `606` on valid initialized accounts. The
entrypoint dispatches `00` to creation, which rejects already initialized records.
Input/account errors
can be returned earlier. In particular, callers cannot invoke the pure core's
completion or recovery transition through a public proof boolean. Future execution
adapters must derive those observations from bound settlement/resource accounts.
The metadata journal alone cannot authorize external tool execution.

Errors retain existing codec/lifecycle statuses and add `600` malformed command,
`601` authority, `602` account binding/permission, `603` Clock failure, `604`
invalid effect plan, `605` stale command revision and `606` unsupported operation.
Receipt errors are `620` shape, `621` identity, `622` sequence, `623` hash/syscall
failure and `624` capacity. No error path reports success or returns a partial plan.

## Receipt storage

[receipts.d](../source/aea/receipts.d) implements one fixed page, numbered zero in
the creation scheme. The page is **5,744 bytes**: a 112-byte header plus
sixteen 352-byte entries. It uses common-header kind 3 and schema 1. This metadata
profile preserves terminal state and commitments; it does not replace the future
complete executable snapshot, provider evidence or dispute attachments.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 64 | Common header; revision must equal count + 1; agent identity bound to Core |
| 64 | 8 | Occupied count, LE64, at most sixteen |
| 72 | 8 | Last archived sequence, LE64; equals count in this first-page profile |
| 80 | 32 | Chain root; all zero for an empty page |
| 112 | 16 × 352 | Fixed receipt slots; all unused bytes must remain zero |

Each occupied slot contains the exact 288-byte terminal journal, the previous
32-byte digest, and its own 32-byte digest. Journals must be valid terminal records,
have the correct agent and occupy sequence `index + 1`. Every occupied slot is
decoded, hashed and linked on load; checking only the newest root is insufficient.

The SHA-256 preimage is exactly:

```text
"AEA-H2-RECEIPT1" padded with one zero byte to 16 bytes
| invoking_program_key (32)
| receipt_page_key (32)
| zero_based_slot_index (LE64)
| terminal_journal (288)
| previous_digest (32)
```

The first previous digest is zero. The stored digest is excluded from its own
preimage. Program, page and index binding prevents a valid receipt chain from
being transplanted to a different context. Hashing uses three explicit C slice
descriptors; a failed syscall cannot expose a partially filled digest.

```mermaid
flowchart LR
    Zero["Zero predecessor"] --> R1["Journal 1 + previous + hash 1"]
    R1 --> R2["Journal 2 + previous + hash 2"]
    R2 --> RN["Up to Journal 16"]
    RN --> Root["Page root and archived count"]
    R1 --> Sum["Checked sum of spent and earned"]
    R2 --> Sum
    RN --> Sum
    Pending["Unarchived journal amounts"] --> Sum
    Sum --> Core["Must equal Core lifetime totals"]
```

Page count must equal Core.archivedSequence. Remaining receipt capacity must equal
sixteen minus archived count minus one for an active journal. Checked receipt sums
plus the unarchived journal's amounts must equal Core.totalSpent/totalEarned.
These checks establish ledger consistency; proving eligible revenue still requires
the future settlement adapter. Full capacity blocks new admissions in the core;
maintenance and pause remain possible without erasing history.

## Commit behavior and limits

The interpreter accepts a single lifecycle transition. It requires one final core
write, an appropriate journal revision for a journal write, and receipt append
before clearing a terminal journal. Duplicate, missing, reordered or unknown
effects reject. Core identity, admin, treasury, journal and receipt bindings cannot
change through this profile. Generic Slonad composition remains available, but
plans containing intermediate persistence steps cannot silently collapse into
one final account state.

Core and journal encodings plus one receipt/header are staged in bounded buffers.
The receipt page is never copied onto the SBF stack. The verified page observation
is reused for append, so history is scanned once, with at most sixteen SHA calls.
No external CPI or untrusted callback occurs between loading and committing.
Adding one requires refreshed account bindings and postconditions before writes.

All protocol rejection and syscall failures precede account mutation. Native and
D-VM tests compare the full account envelope and require no changed bytes on those
failures. The final write section contains no fallible external operation. A VM
abort during that section still relies on the bank's transaction rollback; these
tests do **not** establish bank writeback, rent enforcement or rollback behavior.
An upgrade authority can replace this code and rewrite harness-owned history; hash
links do not make upgradeable storage independently immutable.

## Verification and remaining work

The [independent fixtures](../tools/host/persistence_fixtures.d) construct account
bytes, commands, expected postimages and hashes without importing production code.
The [native suite](../tests/persistence_test.d) runs 321 cases; the
[compiled checks](../tools/host/persistence_checks.d) run all of them with zero and
`0xa5` stack fill, for 642 executions. They include administrative authority,
wrong keys/owners, readonly destinations, all unsupported opcode bytes, stale
replays, deadline edges, all sixteen receipt positions, old-history corruption,
page substitution, ledger mismatches and early/late SHA failures after output
mutation. Failed calls preserve the entire input envelope.

The largest observed run uses 168,247 D-VM instructions and at most sixteen SHA
calls, under the 200,000 test-instruction limit. SHA/Clock hooks do not charge real
syscall CU, so this is **not** a chain cost or timer-budget measurement.
[Build](research/harness-build.json) and [execution](research/harness-execution.json)
receipts bind this evidence to exact source and artifact hashes.

Next requirements are actual-bank creation/funding proof, complete executable
snapshots, verified completion/recovery, full receipt/evidence retention,
actual bank fault injection, timer/oracle integration, dynamic tool admission and
the first paid service. This program does not yet satisfy the autonomous-agent goal.
