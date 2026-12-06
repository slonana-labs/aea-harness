# Retained oracle questions

An oracle response is usable only in the context of the exact request the agent
authorized. Caller-supplied request fields cannot establish that authority. The
retained question stores commitments before Request, then records funding and
terminal evidence across separate invocations.

The D implementation provides canonical storage, action-snapshot binding,
authenticated reload, pure Slonad lifecycle plans and expense classification. The
public `prepare_infer` instruction authenticates the controller and account roles,
reserves Core budget, derives canonical question/purse/treasury addresses and
funds the retained question from the treasury. Public `issue_infer` quotes current
native rent, funds the canonical purse shortfall and submits the committed
Request, publishing Pending only after exact CPI postconditions pass.
Permissionless `abandon_infer`
settles a never-issued question after its deadline and makes its action eligible
for archival. Permissionless `cleanup_infer` closes failed, native-expired or
stale requests, drains their purse to the fixed treasury and settles costs.
[`consume_infer`](DECISIONS.md#public-consumption-and-custody) retains ready advice
or rejection evidence before Close. [Delegated choice admission](DECISION_CHOICES.md)
supports a controller-committed readonly menu. Autonomous provider-policy admission
remains unimplemented.
Preparation, submission and both recovery paths resume from saved account
bytes; live-bank execution remains unverified.

## Lifecycle and authority

```mermaid
stateDiagram-v2
    [*] --> Prepared: authorized action and committed question
    Prepared --> Pending: exact Request receipt
    Prepared --> Abandoned: deadline passed without Request
    Pending --> Pending: polling or external Expire required
    Pending --> Closed: authenticated terminal evidence and Close refund
    Closed --> Reconciled: verify purse drain and apply Core settlement
    Abandoned --> Reconciled: verify remaining resources and storage cost
    Reconciled --> Archived: retain receipt before journal reuse
```

Prepared, Pending, Closed and Abandoned are encoded question phases. Reconciled
and Archived belong to the enclosing Core/receipt lifecycle. Prepared uses
revision 1; Pending and Abandoned use 2; Closed uses 3. Terminal questions cannot
issue or close again. A committed Request must persist Pending in the same
transaction, or the runtime must roll back both operations.

| Boundary | What it establishes | What remains required |
|---|---|---|
| Canonical decoder | Exact shape, legal phase, timing and funding relationships | Owner, address and hashes |
| Authenticated reload | Wire hash, immutable question identity, native payer/nonce response address | Program-owned canonical question PDA and authorized snapshot |
| Core/Journal binding | Agent, journal, policy, profile, sequence, epoch, deadlines and cost ceilings | Canonical account authentication |
| Committed question authentication | Snapshot digest matches Journal; exact request, profile, candidates, storage cost, response and question account match | Controller/policy approval, canonical account ownership and address |
| Pure issue/close handlers | Valid transition from trusted observations | Actual Clock, native CPI and account authentication |
| Terminal expense candidate | Deterministic cost classification and terminal commitment | Purse drain, treasury accounting and settlement authority |

Hash equality is not authorization. A caller can compute hashes for a different
request. The interpreter must authenticate the question's owner/PDA and admitted
action account before using committed-question authentication. It must also
reauthenticate protected state after CPI.

```mermaid
flowchart LR
    Account["Canonical question account"] --> Load["Decode and verify commitments"]
    Snapshot["Authorized native-oracle snapshot"] --> Bind["Bind exact request and policy"]
    Load --> Bind
    Core["Core reservation and journal"] --> Bind
    Bind --> Handler["Pure Result of Plan"]
    Handler --> IO["Bounded account interpreter"]
    IO --> Native["Native Request or Close"]
    Native --> Check["Verify post-state and money movement"]
    Check --> Persist["Persist atomically"]
```

## Canonical record and commitments

The record is exactly 6,144 bytes. Integers are unsigned little-endian; keys and
hashes are 32 bytes; reserved and unused bytes must be zero. The retained native
Request wire has no callback and is at most 4,740 bytes. Its fresh response
allocation must fit the native 10,240-byte growth bound.

| Offset | Bytes | Content |
|---:|---:|---|
| 0 | 64 | `AEAHARN2`, schema 3, kind 9, header size 64, payload size 6,080, revision at 20, agent at 28 |
| 64 | 288 | Journal, purse, response, policy, profile, candidates, request hash, action intent hash, question ID |
| 352 | 64 | Body hash and fulfiller |
| 416 | 40 | Sequence, policy epoch, prepared slot, earliest slot, deadline slot |
| 456 | 88 | Request/close/fulfillment slots, storage debit, response rent, registry top-up, Request debit, Close refund, opening/closing purse balances, purse funding |
| 544 | 3 | Phase, response disposition, transport outcome |
| 547 | 1 | Committed decision format: object 0, quoted object 1 |
| 548 | 4 | HTTP status and request length, each u16 |
| 552 | 8 | Received and total body lengths, each u32 |
| 560 | 8 | Maximum decision-storage debit, u64 |
| 568 | 1 | Decision permission: none 0, exact readonly choice 1 |
| 569 | 7 | Reserved zero |
| 576 | Variable | Exact Request wire, followed by zero padding to 6,144 |

The full encoder requires nonoverlapping source and output. Existing accounts
use a header-only rewrite: validate the old header, immutable fields, request and
zero tail, then write the new 576-byte header. This avoids staging the entire
record on the 4 KiB SBF stack. Failed validation writes nothing. Borrowed slices
are not snapshots: after CPI, the interpreter must verify their hashes again.

Three SHA-256 commitments use zero-padded 16-byte ASCII domains:

| Commitment | Domain | Ordered input after domain |
|---|---|---|
| Request hash | `AEA-H2-ORACLE1` | Exact Request wire |
| Question ID | `AEA-H2-QUESTION3` | Program; agent, journal, purse, response, policy, profile, candidates, request hash, intent hash; sequence, epoch, prepared/earliest/deadline slots, storage debit; format u8, maximum decision debit u64, permission u8; Request wire |
| Terminal hash | `AEA-H2-ORCDONE1` | Program, canonical 576-byte terminal header, Request wire |

The ID excludes itself and mutable progress, remaining stable through Request
and Close. The terminal hash binds refund and result metadata. Zero padding is
validated but omitted from hash input. The body digest preserves content identity
after Close; it does not preserve a body or parsed decision. An accepted decision
must be copied into its own owned record before response storage is released.

| Status | Meaning |
|---:|---|
| 1020 | Noncanonical shape or unsupported tag |
| 1021 | Identity, account or Core/Journal binding mismatch |
| 1022 | Illegal lifecycle operation or unavailable settlement |
| 1023 | Invalid slot ordering or expiry |
| 1024 | Funding, refund, exposure or expense bound violated |
| 1025 | Commitment or immutable-field mismatch |
| 1026 | SHA syscall failed |
| 1027 | Full encoder source overlaps its output |

Decoding clears its output before validation. Hash helpers clear their output on
failure. A failed pure handler returns an error variant with no usable plan;
account writes and any native rollback belong to the enclosing interpreter.

## Native oracle action profile

The [snapshot adapter](../source/aea/oracle_action.d) implements permission profile
2 in the existing 1,088-byte action snapshot. It fixes the native HTTP-oracle
program and exactly three ordered roles: System-owned purse signer+writable,
shared oracle registry writable, and initially System-owned response writable.
The registry binding describes its initialized oracle owner; the Request adapter
also permits the native program's empty System-owned bootstrap state. No loader
or arbitrary executable can substitute for the native target.

| Snapshot field | Native-oracle meaning |
|---|---|
| Target owner | Zero: dispatch to a pinned native program without an executable account |
| Executable commitment | Zero-padded `AEA-H2-HTTP-ABI1` marker; runtime ABI version, not deployed code hash |
| Capability commitment | Approved provider/profile commitment |
| Job identity | Exact retained-question account key |
| Quote | Absent; no quoted output or quote expiry |
| Verifier | Zero-padded `AEA-H2-ORACLE-RESULT1` marker |
| Output commitment | Domain-separated hash of exact native Request wire |
| Dependencies | Candidate-set commitment |
| Arguments | Exactly 50 bytes: storage debit LE64, expected response key, decision format u8, decision-storage cap LE64 and permission u8 |
| Return length/minimum output | Zero; Request acceptance is verified from native account postconditions |

The question account cannot alias any protected or callee role. The pure compiler
accepts an independently calculated request hash and checks
nonce, callback, allocation, expiry fit and fee/storage budget. It produces
scratch bytes; hashing and Core admission remain separate effects. Admission
uses the existing Slonad handler to reserve debit plus locked capital.

`prepareCommittedOracleQuestion` checks the snapshot digest against Journal,
derives prepared metadata from those committed bytes, verifies the supplied wire
hash and native response address, computes question identity and returns the
pure preparation plan. `authenticateOracleQuestion` verifies both retained
commitments on restart. Replacing request bytes or the candidate set and
recomputing question hashes cannot bypass the original journal commitment.
The provider/profile hash binds an approved reference; this adapter does not
validate provider entitlement, endpoint semantics or the underlying candidate
records. Those checks belong to policy admission.

```mermaid
flowchart LR
    Wire["Exact Request bytes"] --> RequestHash["Request commitment"]
    Candidates["Candidate-set commitment"] --> Snapshot["Native-oracle snapshot"]
    Profile["Approved profile reference"] --> Snapshot
    RequestHash --> Snapshot
    Snapshot --> Digest["Journal intent commitment"]
    Digest --> Question["Prepared question and stable ID"]
    Wire --> Question
    Question --> Reload["Authenticate question plus admitted snapshot"]
    Digest --> Reload
```

## Public preparation

`prepare_infer` uses wallet opcode `08` or the agent-name selector described in
[MCP](MCP.md). It accepts exactly eight distinct, nonexecutable accounts. Only
the controller signs; the interpreter supplies scoped PDA signatures to System.
The [account interpreter](../source/aea/oracle_prepare_input.d) authenticates
inputs and matches pure plans; the [funding interpreter](../source/aea/oracle_funding.d)
performs the three bounded System operations and verifies their postconditions.

| Index | Role | Outer permissions | Required owner and state |
|---:|---|---|---|
| 0 | Core | Writable | Harness-owned, valid active/idle Core |
| 1 | Action | Writable | Harness-owned, authenticated idle action matching Core |
| 2 | Question | Writable | System-owned, empty, canonical fresh question PDA; prefunding allowed |
| 3 | Treasury | Writable | System-owned, empty canonical vault named by Core |
| 4 | Oracle purse | Readonly | System-owned, empty canonical purse; unsolicited balance allowed |
| 5 | Receipts | Readonly | Harness-owned, authenticated and reconciled with Core; capacity available |
| 6 | Controller | Signer, readonly | Exact Core admin; wallet or program-signing multisig PDA |
| 7 | Native response | Readonly | System-owned, empty, zero balance; address derived from purse and nonce |

The wallet wire has a 128-byte header followed by the exact native Request:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Opcode `08` |
| 1 | 1 | Version `3` |
| 2 | 2 | Payload length: `124 + request_length` |
| 4 | 8 | Expected Core revision |
| 12 | 8 | Expected Journal revision |
| 20 | 8 | Action deadline slot |
| 28 | 8 | Maximum irreversible debit |
| 36 | 8 | Maximum locked capital |
| 44 | 8 | Separate maximum question-storage debit |
| 52 | 32 | Controller-approved provider/profile commitment |
| 84 | 32 | Candidate-set commitment |
| 116 | 1 | Decision response format: object 0, quoted object 1 |
| 117 | 8 | Maximum decision-storage debit |
| 125 | 1 | Decision permission: none 0, exact readonly choice 1 |
| 126 | 2 | Request wire length, at most 4,740 |
| 128 | Variable | Exact native Request wire; no callback |

Integers are little-endian. The agent selector replaces the first byte with eight
bytes; remaining fields keep their order. Revisions are compare-and-swap guards.
Earlier question schemas and preparation wire versions are rejected. These are
predeployment format changes, not a migration of live accounts. The native-oracle
snapshot has 50 argument bytes: storage debit u64, response key32, format u8,
decision-storage cap u64 and permission u8. Both commitments bind all three; public
consumption cannot override them. The maximum irreversible debit reserves room
for question storage, oracle fee, registry top-up and the decision-storage cap.
The wire bound is a program input limit, not proof that the largest request fits
one wallet transaction. Actual transaction and controller-CPI delivery limits
must be measured before enabling a request size in a deployed profile.
The native nonce must equal Core's next sequence. The actual Clock supplies the
preparation slot; earliest execution is the next slot. Native expiry must fit the
action deadline. A controller signature approves the exact bytes and commitments;
it does not prove a referenced provider or candidate has passed an independent
policy check. Such autonomous admission is a separate boundary.

PDA derivation uses the harness program and these exact, unpadded seed slices:

| Role | Ordered seeds before canonical bump |
|---|---|
| Question | ASCII `aea-h2-question`, Core key, sequence LE64 |
| Treasury | ASCII `aea-h2-vault`, Core key |
| Oracle purse | ASCII `aea-h2-oracle`, Core key |

The response address follows the native oracle's purse/nonce hash, not a harness
PDA derivation. [Offline CLI vectors](research/oracle-pdas.json) independently
bind the question and purse addresses used in execution tests.

```mermaid
sequenceDiagram
    participant Controller as Wallet or multisig
    participant Harness as D harness
    participant Handler as Pure Slonad handlers
    participant System as System program
    Controller->>Harness: prepare_infer: exact request, revisions and caps
    Harness->>Harness: Authenticate accounts, receipts, Clock, rent and PDAs
    Harness->>Handler: Admit native snapshot and reserve debit plus lock
    Handler-->>Harness: Core/Journal plan and prepared question plan
    Harness->>Harness: Hash protected accounts and instruction
    opt Question rent deficit is nonzero
        Harness->>System: Transfer exact deficit, treasury PDA signs
    end
    Harness->>System: Allocate 6144 bytes, question PDA signs
    Harness->>System: Assign to harness, question PDA signs
    Harness->>Harness: Verify balances, owners, lengths and protected hashes
    Harness->>Harness: Persist question, snapshot, Core and Journal
    Harness-->>Controller: Success; no native Request submitted
```

The supported rent profile has threshold 2.0. Storage debit is the exact deficit
between rent exemption for 6,144 bytes and existing question balance. A fully
prefunded question skips Transfer but still requires Allocate and Assign. The
separate storage cap and total action limits both apply. Existing question or
response state cannot be reset, and a committed preparation cannot be replayed.

Before funding, all admission checks and both pure plans must pass. Each CPI
checks the expected treasury/question balances, owners, lengths, zero data and
rent epochs. Protected Core, action, purse, receipts, controller and response
bytes are hashed with metadata and rent epochs; the instruction is hashed too.
These commitments are rechecked before publication. The interpreter stages the
Core/action encodings, writes the new question and then copies both staged
records, with no remaining fallible operation after the first record write.

A failure after preparation's System CPI requires transaction rollback from the runtime.
Local VM tests expose intermediate CPI effects on error; they do not simulate or
prove a bank rollback. No success record is published for a failed funding or
postcondition check. A real-bank proof remains a release gate.

## Native Request submission

`issue_infer` uses wallet opcode `3d` or its agent-name selector. The caller
supplies only expected Core, Journal and question revisions. The request, nonce,
profile, candidates, purse, response address, deadline and spending limits come
from the authenticated retained question and action snapshot.

| Index | Role | Outer permissions | Required state |
|---:|---|---|---|
| 0 | Core | Readonly | Active mode, prepared action, matching revision |
| 1 | Action | Readonly | Authenticated native-oracle snapshot matching Core |
| 2 | Question | Writable | Canonical harness-owned PDA, revision 1, Prepared |
| 3 | Treasury | Writable | Empty System-owned canonical vault named by Core |
| 4 | Oracle purse | Writable | Empty System-owned canonical purse committed by the question |
| 5 | Receipts | Readonly | Authenticated and reconciled with Core |
| 6 | Native oracle registry | Writable | Pinned address and valid native-owned index, or fresh System account |
| 7 | Native response | Writable | Committed native-derived address, empty System account with zero balance |

All eight accounts are distinct, nonexecutable and nonsigners. The harness signs
only its own treasury and purse PDAs for the appropriate CPI. The 28-byte wallet
instruction is opcode `3d`, version `1`, LE16 payload length `24`, then Core,
Journal and question revisions as LE64 values at offsets 4, 12 and 20. Agent
dispatch replaces the opcode byte with the eight-byte name selector.

The observed Clock must be at or after earliest execution. Native expiry must
still fit inside the retained action deadline. Pause, conserve, hibernate and
wind-down stop submission. A public caller cannot substitute a cheaper or more
expensive request, change the destination or replay an issued question.

```mermaid
sequenceDiagram
    participant Caller
    participant Harness
    participant System
    participant Oracle as Native oracle
    Caller->>Harness: issue_infer(revisions), eight accounts
    Harness->>Harness: Authenticate action, question, receipts and canonical PDAs
    Harness->>Harness: Quote rent and registry top-up using actual Clock/rent
    Harness->>Harness: Pure issue plan checks debit, lock, funding and deadline caps
    opt Purse has a shortfall
        Harness->>System: Transfer exact shortfall from treasury; vault PDA signs
        Harness->>Harness: Verify exact funding and protected accounts
    end
    Harness->>Oracle: Exact retained Request; purse PDA signs
    Oracle-->>Harness: Pending response and appended registry entry
    Harness->>Harness: Verify response, registry, balances and immutable state
    Harness->>Harness: Publish question revision 2, Pending
```

The purse target is Request debit plus rent exemption for an empty System
account. Existing purse funds reduce the treasury transfer; excess funds remain
in the purse. Current native response rent and registry top-up are quoted before
either CPI. The pure issue plan checks storage plus fee plus registry expense
against maximum debit, response rent against maximum lock, and purse funding
against the remaining reserved exposure. The treasury must retain the Core
reserve floor. Unsupported rent thresholds and arithmetic overflow reject the
instruction before spending.

Core and the action remain byte-for-byte unchanged. Their reservation is still
held. Question revision 2 records the observed request slot, response rent,
registry top-up, Request debit, post-funding opening purse balance and treasury
funding. Its original request and identity commitments remain unchanged. The
native response must be Pending with the exact request and no received body;
registry append, account owners and all balance changes must match the quote.

The interpreter protects the retained question, Core, action, receipts,
instruction and rent epochs across CPI. A quote is not settlement, and neither
funding nor a successful Request produces earned revenue. A failure after CPI
returns an error without publishing Pending; the runtime must roll back external
effects. Local syscall hooks check those intermediate effects explicitly and do
not constitute a live-bank rollback proof. Issued requests cannot use
`abandon_infer`; they require native terminal observation, Close and purse
reconciliation.

## Never-issued question recovery

`abandon_infer` uses wallet opcode `0e` or its agent-name selector. It requires
no signer and accepts exactly five distinct nonexecutable accounts:

| Index | Role | Outer permissions | Required state |
|---:|---|---|---|
| 0 | Core | Writable | Harness-owned; prepared or deadline-expired action |
| 1 | Action | Writable | Harness-owned, authenticated native-oracle snapshot matching Core |
| 2 | Question | Writable | Harness-owned canonical question PDA; revision 1, Prepared |
| 3 | Receipts | Readonly | Harness-owned, authenticated and reconciled with Core |
| 4 | Treasury | Readonly | Empty System-owned canonical vault named by Core |

The 28-byte wallet instruction is opcode `0e`, version `1`, payload length
`24` as LE16, then expected Core, Journal and question revisions as three LE64
values at offsets 4, 12 and 20. Agent dispatch replaces the opcode byte with the
eight-byte name selector. Clock must be strictly after the retained deadline.
Equality is too early. Pause, conserve, hibernate and wind-down do not block this
cleanup; the mode remains unchanged.

The [recovery interpreter](../source/aea/oracle_abandon_input.d) authenticates the
complete action and question commitments, derives the question, treasury and
purse addresses, and rejects Pending, Closed or already-Abandoned questions.
The response and purse accounts are deliberately unnecessary: a canonical
Prepared record proves no Request or purse funding committed. An occupied native
response address therefore cannot obstruct this cleanup. Funds arriving at a
purse independently are not expenses or earned revenue of this action.

```mermaid
flowchart TB
    Load["Authenticate Core, action, question and receipts"] --> Phase{"Question is Prepared?"}
    Phase -- "No" --> Reject["Reject without writes"]
    Phase -- "Yes" --> Clock{"Clock after deadline?"}
    Clock -- "No" --> Reject
    Clock -- "Yes" --> Expire["Pure expiry plan if Core is still prepared"]
    Expire --> Abandon["Pure question abandonment plan"]
    Abandon --> Hash["Commit terminal question metadata and exact request"]
    Hash --> Ledger["Pure reconciliation: storage expense, zero earnings, reservation released"]
    Ledger --> Write["Stage encodings; publish question and Core/action together"]
    Write --> Archive["Public archive appends the complete action receipt"]
```

If Core is still prepared, expiry and reconciliation each advance Core and
Journal revisions once; only their final state is published. If public `expire`
already recorded the missed deadline, recovery advances each revision once.
Question revision becomes 2 and phase becomes Abandoned. Journal records
`deadlineReconciled`, the exact committed storage debit, zero revenue and the
terminal question hash. Window accounting follows actual Clock. The active
sequence remains attached until archive; next sequence never moves backwards.

No funds move and no CPI occurs. This releases the reservation, not the retained
question's rent. Its account and exact request remain available as evidence.
Prefunding can make the original storage debit zero; later donations cannot
change that debit or become earnings. A Pending question needs actual oracle
expiry/Close and purse accounting and is never eligible for this shortcut.

All hashes, PDA checks, pure plans and Core/action encodings must pass before
rewriting the question header. The header rewrite validates the old record and
preserves its request and immutable fields; copying the staged Core/action
records has no remaining fallible branch. Revision overflow in either pure
transition and a late hash failure leave every account unchanged. Recovery does
not need a compensating transfer or a rollback of an external effect.

Archive remains a separate public transaction. It authenticates the reconciled
action, stores its complete snapshot and terminal commitment in the receipt
chain, then makes the journal reusable. Replaying abandonment with fresh revision
arguments still fails because the question and action have already transitioned.

## Issued-request cleanup

`cleanup_infer` uses opcode `3e` or its agent-name selector. Its wallet wire is
28 bytes: opcode, version `1`, LE16 payload length `24`, and expected Core,
Journal and question revisions as LE64 values. It accepts exactly seven distinct,
nonexecutable, nonsigner accounts in this order:

| Index | Role | Permission | Required state |
|---:|---|---|---|
| 0 | Core | Writable | Harness-owned, matching action and revision |
| 1 | Action | Writable | Authenticated native-oracle snapshot |
| 2 | Question | Writable | Canonical harness-owned Pending question, revision 2 |
| 3 | Treasury | Writable | Empty System-owned canonical vault named by Core |
| 4 | Purse | Writable | Empty System-owned canonical purse committed by the question |
| 5 | Receipts | Readonly | Authenticated chain reconciled with Core totals |
| 6 | Response | Writable | Committed native address, native-owned authenticated record |

The caller cannot choose the destination, refund amount, expense, earned revenue
or outcome. Actual Clock, retained request bytes and native terminal evidence
determine them. A usable fulfilled response returns `1148` without CPI: its advice
must be retained before the storage can be released. Pending responses return
`1147`; after native expiry they still require a separate top-level native Expire
transaction. Failed transport/HTTP responses, native-expired records and complete
responses stale after the action deadline are eligible for cleanup.

```mermaid
flowchart TD
    Start["cleanup_infer: revisions and seven accounts"] --> Bind["Authenticate receipts, action, question, native response and PDAs"]
    Bind --> Kind{"Observed disposition"}
    Kind -->|Pending or needs expiry| Wait["Reject without CPI; external native Expire if due"]
    Kind -->|Usable advice| Keep["Reject without CPI; retain advice first"]
    Kind -->|Failed, expired or stale| Plan["Pure close plan and checked refund arithmetic"]
    Plan --> Close["Native Close; purse PDA signs"]
    Close --> Verify["Verify zero response balance/length, exact purse credit and protected bytes"]
    Verify --> Drain["System transfer: entire purse to fixed treasury"]
    Drain --> Proof["Verify purse zero, treasury credit and protected bytes again"]
    Proof --> Settle["Pure expense settlement; zero earned revenue"]
    Settle --> Save["Publish Closed question and terminal Core/action"]
    Save --> Archive["Separate public archive preserves full action and terminal hash"]
```

Close returns an owned receipt with no body slice. Cleanup remains correct when
native Close erases the old body or leaves inaccessible bytes behind. The response
must retain its native owner while its balance and data length become zero. The
entire purse balance, including unrelated donations, goes to the fixed treasury;
the purse may become a reclaimable zero-balance System account. Treasury credit
and purse funding are not revenue.

Both CPIs use exactly two writable metas and only the canonical purse PDA signer.
Core, action, question, receipt page, instruction bytes and every rent epoch are
protected across external effects. Each CPI checks refreshed lengths, owners,
identities, permissions and balances. Only verified release of resources enables
the internal settlement and recovery proof flags. Final Core/action encodings are
staged before the question header changes; no fallible operation follows the
first publication write.

Active, conserve, hibernate, wind-down and paused modes permit cleanup. Before the
deadline, cost settlement advances Core/action once; after it, an unexpired Core
first applies a pure expiry plan and then reconciliation, advancing twice. An
already expired action advances only once. The mode is preserved. A successful
pre-deadline Journal outcome means verified **expense settlement**, not successful
inference or achievement of a goal; exact HTTP/transport failure remains in the
question and its terminal commitment.

A failure after either CPI requires bank transaction rollback. The local test
machine deliberately exposes those intermediate external effects on failure and
checks that no terminal question/Core/action is published. It does not claim to
prove bank rollback. Ready decisions use
[`consume_infer`](DECISIONS.md#public-consumption-and-custody); this cleanup
instruction cannot silently discard usable advice before its deadline.

| Status | Meaning |
|---:|---|
| 1140–1144 | Invalid shape, account binding, privilege, revision or canonical address |
| 1145 | Invalid observed Clock or time regression |
| 1146 | Refund or treasury-credit arithmetic overflow |
| 1147 | Native request is unfinished; expiry may require an external transaction |
| 1148 | Usable advice must be retained before Close |
| 1149 | Protected-state or terminal commitment hashing failed |
| 1150 | CPI postcondition or state-publication plan mismatch |

Authentication, native adapters and pure handlers can also return their own
documented statuses. Replaying cleanup with fresh revision arguments still fails
because a Closed question cannot be closed again.

## Timing and money

Prepared slot is strictly before earliest execution. Native request expiry must
fit inside the action deadline at preparation and at the actual Request slot.
Pending questions rehydrate expectations from retained wire using observed Clock.

```mermaid
flowchart TB
    Reserved["Core reserves debit plus lock"] --> Storage["Retained question storage"]
    Reserved --> Fund["Capped canonical purse funding"]
    Fund --> Request["Fee + response rent + registry top-up"]
    Request --> Fulfilled["Fulfilled: oracle keeps fee"]
    Request --> Expired["Expired: native Expire refunds fee"]
    Fulfilled --> Close["Close returns response rent and donations"]
    Expired --> Close
    Close --> Drain["Verify purse drain to fixed treasury"]
    Drain --> Ledger["Record expense; release reservation"]
```

Prepared admission checks storage plus fee against the debit cap. Issued state
also checks registry top-up, response rent against maximum locked capital and
purse funding against total reserved exposure. Arithmetic is checked.

| Terminal path | Expense candidate | Earned revenue |
|---|---|---:|
| Fulfilled, including HTTP failure or stale reply | Storage debit + registry top-up + fee | 0 |
| Native-expired request | Storage debit + registry top-up | 0 |
| Never-issued question abandoned after deadline | Storage debit | 0 |

Rent and fee refunds are returned capital. Donations cannot reduce expense or
become revenue. Close must return at least the original response rent; the purse
must contain the unspent opening balance, Close refund and, for an expired
request, its refunded fee. Extra donations remain for treasury reconciliation.

Before the deadline, a closed question proposes `Op.settleExpense`. After Core records
deadline expiry, terminal cleanup proposes `Op.reconcileExpired`. All proof flags
remain false: the pure candidate cannot release reserved capital. The agent
handler rejects it until the interpreter establishes resource release and the
appropriate proofs. Expense settlement requires both settlement and recovery
proofs, permits no revenue, and allows paused mode without enabling ordinary
completion while paused. Pause and wind-down permit cleanup; new Request requires
active mode. Pending native expiry requires an external top-level Expire
transaction because the current oracle does not expose Expire through CPI.

## Evidence and production integration

[Native tests](../tests/oracle_intent_test.d) cover canonical round trips, every
truncation, commitment/phase corruption, in-place transitions, immutable fields,
budget boundaries, restart reload and unauthorized settlement. The
[compiled adapter](../probes/oracle_intent_entry.d) uses independent byte fixtures,
full postimages, both stack fills and staged hash failures. Restart chains feed
bytes actually written by one invocation into the next. The
[build receipt](research/oracle_intent-build.json) and
[execution receipt](research/oracle_intent-execution.json) pin their scope.
Unexpected CPI or address-derivation syscalls fail. This is local VM evidence,
not actual-bank execution or public account authorization.

The native suite records 49,610 checks. Compiled coverage records 288 executions,
including 32 restart steps under both stack fills, with a maximum of 218,706 VM
instructions against a 500,000 ceiling. These are interpreter instruction counts,
not measured chain CU or fee quotes.

The separate [public preparation receipt](research/oracle-prepare-execution.json)
covers the compiled harness entrypoint with independent System/PDA/Clock/rent/SHA
hooks. Its 676 executions include 64 reload/replay checks, both selector forms,
wallet and multisig controllers, maximum requests, prefunding, all observed hash
failure positions, admission failures and corrupted CPI postimages. The maximum
is 475,480 VM instructions and 21 hash calls under a 500,000-instruction ceiling.
Successful runs compare every serialized account byte with independent expected
records; failures compare with the exact prepublication CPI effects. These hooks
do not establish actual bank rollback or native Request execution.

The [recovery receipt](research/oracle-abandon-execution.json) records 792
compiled-harness executions and 16 actual preparation runs supplying saved input
accounts. There are 32 complete preparation/recovery/archive lifecycles, half
with a separate public expiry invocation, plus 160 archival checks and 160
rejected fresh-revision replays across modes and both stack fills. Coverage
includes maximum requests, prefunded storage, later donations, cleanup after the
mandate ends, revision exhaustion, all seven observed hash-failure positions,
PDA substitution, recomputed hostile question hashes and a canonical Pending
question. Every failure preserves the complete input; every success matches an
independently constructed postimage. The maximum is 318,097 VM instructions
under a 500,000 ceiling, with no recovery CPI. Actual bank execution remains
unverified.

The [public submission receipt](research/oracle-issue-execution.json) records
1,936 compiled executions, starting from eight real preparation outputs under
both selector forms and stack fills. It includes 72 fresh-revision replay
rejections, maximum-size requests, empty and 1,023-entry registries, zero and
prefunded purses, the exact address-comparison boundary, deadline equality,
paused modes, all 44 observed hash-failure positions and hostile CPI mutations.
Failures compare the entire input with the exact intermediate external effects;
success compares the complete input with an independent Pending postimage.
The maximum is 475,166 VM instructions under the unchanged 500,000 ceiling.
System and native-oracle behavior are syscall hooks, not actual-bank execution.

The [issued-request cleanup receipt](research/oracle-cleanup-execution.json)
records 3,792 compiled executions, with eight actual preparation outputs feeding
eight actual public submissions. It checks 408 archives, 400 fresh-revision replay
rejections, all five nonclosed modes, both selectors and stack fills, maximum-size
requests, donated balances, erased response storage, separate public expiry and
every observed hash-failure position. Eight cases use independently constructed
five-receipt history with a sequence-six question and verify archival into the
last slot; these are not six consecutive public prepare/issue cycles. Terminal
native fulfillment and expiry are fixture states, not executed native handlers.
The test machine checks exact Close/System ABI, corrupts account state after
either CPI, and verifies complete intermediate effects on failure, including
revision exhaustion after resource release. The maximum is 627,813 VM instructions
and 48 hash calls under a separate 750,000 cleanup ceiling. Preparation and
submission retain their 500,000 ceilings. Actual syscall CU, bank rollback,
transaction delivery limits and external native Expire remain live release gates.

The remaining production boundaries must:

1. Extend controller-authorized preparation with policy admission that validates
   referenced provider profiles and candidate records. Authenticate committed
   action/question accounts and canonical PDAs on every resumed operation.
2. Verify both implemented recovery paths against actual-bank native settlement,
   including external Expire and exact purse reconciliation before release.
3. Verify the implemented purse funding and Request transaction against the
   actual bank, including rollback when post-CPI checks fail.
4. Integrate the [owned decision and rejection codecs](DECISIONS.md) with an
   authenticated committed response profile and funded canonical record before
   Close. Advice must independently pass capability, policy, solvency and semantic admission.
5. Extend Close orchestration to retain usable advice before releasing response
   storage; preserve verified treasury settlement and archival before journal reuse.
6. Expose implemented operations through the harness MCP descriptors and verify
   actual-bank execution before publishing AEA registry membership.
