# Persistent state and bounded transitions

The D [state module](../source/aea/state.d) implements explicit core/action-metadata
codecs and pure lifecycle, reservation, completion, expiry and archive transitions.
The public [Slonad handler](../source/aea/handler.d) accepts const state and returns
an error or a bounded plan containing owned next state and ordered effect data.
It has no heap, clock syscall, signature verification, transfers or CPI. Its caller
must authenticate inputs and atomically interpret the resulting effects.

This is part of the eventual harness core. The [executable probe](../probes/state_entry.d)
uses a test ABI and returns new serialized records; it does not create or modify
on-chain agent accounts. The [funded creation path](CREATION.md) initializes bound
Core, Journal, receipt-page and treasury PDAs. [Full action snapshots](SNAPSHOTS.md)
have codecs, commitments and tested restart validation; creation and maintenance
use their complete records. The separate
[account interpreter](PERSISTENCE.md) persists supported maintenance/admin
transitions and chained terminal action records on initialized account buffers.
The metadata commitment alone is deliberately insufficient to execute a tool.

## The transaction boundary

```mermaid
flowchart TB
    Accounts["Authenticated initialized accounts and runtime clock"] --> Decode["Decode core and journal metadata"]
    Decode --> Check["Validate pair, phase, sequence and policy"]
    Check --> Transition["Pure Slonad handler"]
    Transition --> Match{"Result.match"}
    Match -- Error --> Reject["No state or effect writes"]
    Match -- Plan --> Encode["Owned next state and ordered effects"]
    Encode --> Commit["Staged receipt, journal and core writes<br/>External execution and bank proof pending"]
    Commit --> Reload["Later invocation reloads persisted bytes"]
    Reload --> Decode
```

The module validates internal consistency; it cannot infer whether a supplied
balance, slot, policy hash, settlement or administrative request is authentic.
The account interpreter binds supported maintenance/admin observations to exact
accounts, program identities, runtime time and the controller signer. Future
settlement and resource-recovery adapters must supply their own authenticated
evidence. Pure transitions must never become public mutation endpoints that trust
client-supplied proof flags.

The handler preserves both input records on success and failure. Its package-private
transition helpers mutate only a local next-state copy. Phase, outcome and command
handling uses exhaustive matching after rejecting unknown tags; shared invariants
are named checks. [Development rules](DEVELOPMENT.md) describe the composition and
effect boundary. Codec errors clear
the decoded output to its type's initial value. Encoders require an exact output
length, validate before writing and stage the result so a failed encoding cannot
partially overwrite caller storage. Wire fields are little endian, with explicit
padding; D struct layout is never serialized.

## Wire layouts

Both records use the [64-byte common header](SPEC.md#common-header-for-new-harness-owned-records):
`AEAHARN2`, schema 1, account kind, zero flags, header length 64, payload length,
nonzero revision, agent ID and zero reserved bytes. Unknown versions, kinds,
reserved bits, inconsistent payload lengths and trailing bytes are rejected.
These schema-1 layouts are an implementation profile under development, not a
released deployment ABI.

**Core: kind 1, 352 bytes total, 288-byte payload.**

| Offset | Bytes | Field |
|---:|---:|---|
| 64 | 32 | Administrative authority |
| 96 | 32 | Treasury identity |
| 128 | 32 | Journal identity |
| 160 | 32 | Receipt-storage identity |
| 192 | 8 | Policy epoch |
| 200 | 8 | Next action sequence |
| 208 | 1 | Mode: paused, active, conserve, hibernate, wind-down, closed |
| 209 | 1 | Economic mode retained during owner pause |
| 210 | 1 | Phase: idle, prepared, terminal |
| 211 | 1 | Remaining reserved-receipt capacity, initially 16 |
| 212 | 4 | Zero |
| 216 | 8 | Protected reserve floor |
| 224 | 8 | Per-action exposure cap |
| 232 | 8 | Per-window expense cap |
| 240 | 8 | Irreversible spending recorded in current window |
| 248 | 8 | Current window's start slot |
| 256 | 8 | Window length in slots |
| 264 | 8 | Last admission slot, inclusive |
| 272 | 8 | Mandate end slot, inclusive |
| 280 | 8 | Current action's reserved exposure |
| 288 | 8 | Active sequence; zero while idle |
| 296 | 8 | Last archived sequence |
| 304 | 32 | Policy commitment |
| 336 | 8 | Cumulative verified spending |
| 344 | 8 | Cumulative eligible earned revenue |

**Journal metadata: kind 2, 288 bytes total, 224-byte payload.**

| Offset | Bytes | Field |
|---:|---:|---|
| 64 | 1 | Phase |
| 65 | 7 | Zero |
| 72 | 8 | Action sequence |
| 80 | 8 | Policy epoch |
| 88 | 8 | Preparation slot |
| 96 | 8 | Earliest execution slot |
| 104 | 8 | Execution deadline, inclusive |
| 112 | 8 | Maximum irreversible debit |
| 120 | 8 | Additional capital locked during execution |
| 128 | 8 | Verified irreversible spending |
| 136 | 8 | Verified eligible earned revenue |
| 144 | 32 | Intent commitment |
| 176 | 32 | Policy commitment |
| 208 | 32 | Capability identity commitment |
| 240 | 32 | Verified completion commitment |
| 272 | 1 | Outcome: none `0`, success verified `1`, deadline exceeded `2`, deadline reconciled `3` |
| 273 | 7 | Zero |
| 280 | 8 | Completion or expiry-observation slot |

The complete ActionJournal specified in SPEC additionally needs ordered account
bindings, argument bytes, executable identity, postconditions and their bounded
execution snapshot. Those fields are not represented by this metadata layout.
The [kind-4 full action record](SNAPSHOTS.md#durable-action-record) embeds this
metadata together with exact bounded execution bytes. Creation and persistence
use kind 4; kind 2 remains the embedded lifecycle codec, not an accepted journal
account. [Public readonly actions](READ_ACTIONS.md) authenticate that full record,
bind controller-authorized admission and verify exact results before completion.
No ExecuteAction instruction may use this metadata alone. Any layout extension
must retain exact-length/version checks and rerun native and compiled fixtures
before an account ABI is released.

## Capital and completion

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Prepared: Reserve debit plus locked capital and receipt slot
    Prepared --> Verified: Valid effect and postconditions in same transaction
    Prepared --> Expired: Clock strictly beyond deadline
    Expired --> Recovered: Verify zero-expense resource recovery
    Expired --> Reconciled: Verify cleanup and actual irreversible costs
    Verified --> Archived: Persist exact terminal receipt atomically
    Recovered --> Archived: Persist exact terminal receipt atomically
    Reconciled --> Archived: Preserve deadline failure and expense evidence
    Archived --> Idle: Clear journal while preserving counters
```

Preparation requires active mode, an idle journal, the exact next sequence and
policy epoch, a nonempty intent/capability commitment, a valid execution interval,
an available receipt slot, sufficient cash above the reserve floor, and both
exposure and expense budgets. Checked addition computes:

```text
exposure = maximum irreversible debit + additional locked capital
free cash = max(0, observed unrestricted cash - reserve floor - reserved exposure)
```

Both terms count toward the per-action exposure cap. Locked capital is not
recorded as an expense merely because it is reserved. Existing customer escrow,
protected distributions and other obligations must be excluded from the cash
observation or included in independently enforced reserves by the enclosing
accounting layer. This module does not replace that complete ledger.

A successful completion must occur within its execution interval, bind a nonzero
completion commitment, respect the maximum debit, and verify that all reserved
resources have been released. Spending and eligible revenue accumulate separately.
Contributions, refunds of principal and internal transfers are not earned revenue.
The caller must classify them correctly from actual settlement evidence.

Completion and the verified effect must commit in the **same transaction**.
Conserve, hibernate and wind-down modes allow completion of an already reserved
action; they do not permit new admissions. An owner pause blocks this discretionary
completion path. Expiry, cleanup and archival remain available during pause;
independent obligation-kernel remedies must remain available as specified elsewhere.

The internal `settleExpense` operation handles verified cost-only cleanup before
the action deadline. It shares ordinary completion's time, budget, evidence and
resource-release checks but requires **both** settlement and recovery proofs,
rejects any earned revenue and permits paused mode. Generic public maintenance
cannot supply those proofs. Its `successVerified` outcome denotes verified cost
settlement; the operation-specific terminal commitment retains the actual service
failure. It does not imply successful inference or goal completion.

An execution abort leaves the earlier prepared intent intact through transaction
rollback. The metadata transition cannot emulate or prove bank rollback. Once the
clock is strictly beyond the deadline, `expire` records `DeadlineExceeded`, keeps
the whole reservation, and records no invented spending, output, error or fraud.
`recoverExpired` may clear the reservation only after the enclosing program proves
actual resource recovery. It must not trust a relayer's boolean assertion.

`reconcileExpired` handles an expired action that incurred actual costs before
cleanup, such as an oracle fee or retained shared-registry rent. Its internal
instruction requires **both** settlement and recovery verification. It accepts
only a terminal `deadlineExceeded` journal with a nonzero retained reservation,
released resources, a nonzero evidence commitment and costs within the original
debit cap. The reconciliation slot cannot precede the recorded expiry observation.
It remains available during pause, conservation, hibernation and wind-down,
including after the mandate ends; it authorizes no new external spending.

The transition charges costs to the window containing the reconciliation slot
and to cumulative spending, clears the reservation, and records
`deadlineReconciled`. The completion slot then means the cleanup accounting slot.
The deadline failure remains explicit; this is not a successful service outcome.
The durable operation record must retain any earlier expiry observation needed
for its own audit history. Reconciliation requires `received == 0` and leaves
earned revenue unchanged: returned rent, unused escrow, donations and purse
principal cannot be credited as earnings. A separately authorized revenue path
is required for actual service income.

This transition cannot run twice, follow the existing zero-expense release, or
erase an expense on archival. Its pure handler emits journal persistence followed
by core persistence. The public maintenance dispatcher exposes no reconciliation
instruction or caller-supplied verification flags. An account-bound cleanup
interpreter still has to establish the evidence before using this internal path.

## Archival, capacity and bounded lifetime

The archive transition clears the terminal metadata only after all reservations
are released. Its plan orders `appendReceipt` before `persistJournal` and
`persistCore`. The interpreter must atomically append the exact prestate terminal
record and persist the new records. Constructing this plan is not itself archival
evidence. The [account interpreter](PERSISTENCE.md) stages and applies those writes;
actual bank writeback and rollback remain unverified.

Each preparation consumes a receipt slot. Neither expiry nor successful archival
replenishes it. The pure state model supports at most sixteen slots; the funded
account profile initializes six because each receipt retains a complete executable
record. Work stops after those six admissions until a separate, authenticated
page-allocation mechanism exists. This prevents successful
cleanup from silently granting unlimited unrecorded work. Additional page allocation,
capacity funding and complete evidence retention are still pending. The implemented first
page stores six hash-linked terminal action records and reconciles their
amounts with the core's lifetime counters.

Sequence, policy epoch, revisions, cumulative spending and cumulative revenue use
checked monotone counters. Exhaustion rejects the operation without writes.
Archive never resets these counters. Prepared and terminal records must match the
core's exact agent, sequence, phase, policy epoch and policy commitment.

The accounting window advances by integer slot arithmetic, including near the
maximum `u64`, without overflowing a `start + duration` expression. Configuration
cannot change window geometry, erase recorded spending, extend the mandate or
move the last-admission slot later. It requires owner pause and an idle journal;
controller authentication is a separate integration requirement.

Public coordination can change economic mode and roll a naturally elapsed window.
It cannot lift owner pause. After the last-admission slot, the economic mode enters
wind-down and cannot be revived by a deposit. No function here registers a timer;
loss of scheduling and `ExternalWakeRequired` still need their dedicated state.

## Evidence and remaining integration

The [native tests](../tests/state_test.d) cover 32,491 cases: independently assembled
wire vectors, truncations and reserved bytes, rejection without writes, restart
between phases, replay, deadline boundaries, owner pause, resource recovery,
receipt exhaustion, counter overflow, all byte-valued mode/phase/outcome tags and
a grid of cash/locked-capital boundaries. Late-cost reconciliation covers all mode
bytes, zero/exact/excess costs, inclusive cleanup-slot boundaries, window rollover,
past-mandate recovery, replay, arithmetic overflow and exclusion of returned capital
from earnings. The [Slonad tests](../tests/slonad_test.d)
add 71,089 checks for composition, lazy pipelines, typed patches, default errors, unknown commands, authority
requirements, ordered effects and input preservation.

The [compiled expected-state checks](../tools/host/state_checks.d) independently
construct expected serialized poststates without importing the production module.
They execute 2,626 SBF cases across zero and `0xa5` stack fill, including every
unknown mode/phase/outcome byte, and reload returned bytes between lifecycle
steps. The late-cost branch verifies paused cleanup, serialized reload and
archival without losing the expense or changing earnings. They check exact status, full output and
unchanged input. [Build](research/state-build.json) and
[execution](research/state-execution.json) receipts identify the artifact and sources.
The observed maximum is 35,987 instructions in the D test interpreter, not chain CU.

The pinned SBF backend rejects aggregate returns and arguments beyond its five
register calling convention. The state implementation uses output parameters and
bounded signatures; native compilation alone did not establish this compatibility.

Before release, the program must prove funded creation through the actual bank
and a verified multisig controller, and integrate authenticated action admission,
verified settlement and cleanup, timer recovery and actual-runtime fault
injection. The account interpreter supplies initialized-account binding, runtime
clock observation and staged full-record receipt writes; test-model execution cannot
establish real bank authorization, custody or rollback.
