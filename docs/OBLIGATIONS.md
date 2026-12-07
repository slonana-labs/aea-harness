# Fixed-price obligation kernel

The BoundedAggregateV1 kernel binds a customer's public input, one worker, one
beneficiary, a prepaid price and two deadlines. Complete deterministic verification
earns the price; neither a planner decision nor a customer acknowledgement can
replace that predicate. Refunds and earned collection must remain callable without
the harness planner, controller, timer, oracle or indexer.

The D kernel handles funded offers, verifies deliveries and publishes payments or
refunds. The independent transition probe exercises the pure planner with test
observations. Register the kernel executable for the service. Deployment evidence,
registry readback and harness admission are separate requirements.

The separate [kernel entrypoint](../programs/kernel.d) publishes its MCP catalog
through accountless `tools/list` and `tools/detail`. Each read accepts one
readonly job account and zero instruction arguments. Wallet clients use a
one-byte opcode and agent clients use the LE64 FNV selector of the tool name.

| Tool | Opcode | Return data |
|---|---|---|
| `job_status` | 8 | Phase and reason as bytes, followed by revision, price, delivery deadline, completion slot and settlement slot as LE64, then the 32-byte terms hash |
| `job_result` | 9 | Complete BoundedAggregateV1 output in Earned or Paid, 67 to 347 bytes. The caller needs a bounded bytes adapter. |

Both reads check the executing program, account owner and key, the PDA derived
from customer and nonce, complete record validity, and content and terms hashes
before publishing. A client can compare the status terms hash to its original
offer even after settlement.

| Operation | Opcode | Required accounts in order |
|---|---|---|
| `job_offer` | 0 | Writable job PDA, customer signer, writable funding signer, kernel executable, linked ProgramData, System program by its all-zero key |
| `job_accept` | 1 | Writable job, worker signer |
| `job_submit` | 2 | Writable job |
| `job_pay` | 3 | Writable job, writable beneficiary |
| `job_expire` | 4 | Writable job, writable refund destination |
| `job_cancel` | 5 | Writable job, writable refund destination, customer signer |
| `job_fail` | 6 | Writable job, writable refund destination, worker signer |
| `job_sweep` | 7 | Writable job, writable refund destination |

Mutation selectors precede a version byte (1), a LE16 payload length and the
exact payload. An offer carries six LE64 fields in order (nonce, price, acceptBy,
deliverBy, maximum rent, maximum debit), the worker, beneficiary and refund keys,
and a LE16 input length followed by the complete input. Later commands carry the
expected LE64 revision and original 32-byte terms hash. Submit appends a LE16
result length and the result. The job PDA uses a 16-byte zero-padded ASCII
`aea-k1-job` seed, the customer key and a LE64 nonce under the kernel identity.

The payer must be a data-empty System account. A payment or refund receiver can
be a program-owned multisig treasury with account data. Settlement credits its
balance and preserves its owner and data. Wallets and controllers should check
the fixed destination keys before signing. Executable accounts and accounts
over the 1 MiB receiver bound cannot collect. A receiver also needs a top-up
when the credit would leave it below the current rent floor for its data length.

This fixed-worker offer is the contract layer under the
[request and quote protocol](FIRST_SERVICE.md#3-how-paid-work-reaches-the-agent).
It does not implement request indexing, competing quotes, capacity reservations,
economic selection or proof of outside demand.

## Rights and lifecycle

```mermaid
stateDiagram-v2
    [*] --> Offered: Customer signs fixed funded terms
    Offered --> Accepted: Worker signs before acceptBy
    Offered --> Refunded: Customer cancels or anyone expires at acceptBy
    Accepted --> Earned: Anyone submits exact complete output before deliverBy
    Accepted --> Refunded: Worker declares failure or anyone expires at deliverBy
    Earned --> Paid: Anyone collects fixed price for beneficiary
    Paid --> Paid: Return donated surplus to fixed refund destination
    Refunded --> Refunded: Return donated surplus to fixed refund destination
```

| Operation | Required state and authority | Effect |
|---|---|---|
| Accept | Offered; exact worker signer; `createdSlot <= slot < acceptBy` | Accepted; no payment |
| Submit | Accepted; public; `acceptedSlot <= slot < deliverBy` | Verify complete output, retain it and irrevocably earn the price |
| Pay | Earned; public; `slot >= completedSlot` | Transfer exactly price to the original beneficiary; Paid |
| Expire offer | Offered; public; `slot >= acceptBy` | Return exactly price to the original refund destination; Refunded |
| Expire delivery | Accepted; public; `slot >= deliverBy` | Same refund; Refunded |
| Cancel | Offered; exact customer signer | Same refund; Refunded |
| Declare failure | Accepted; exact worker signer | Same refund; Refunded |
| Sweep | Paid or Refunded; public | Return only surplus above the storage floor to the original refund destination |

Every mutating command binds the original terms hash and expected revision.
Unknown variants, stale revisions and slot regression reject. A failed submission
does not advance state or earn payment; a valid retry before the deadline remains
possible. Deadline equality permits expiration and rejects acceptance/submission.
Earned collection has no delivery deadline: a collector's delay cannot confiscate
an already earned entitlement. Paid and Refunded cannot reopen or settle twice.

Sweep leaves the terminal contract record unchanged. Repeating it without new
surplus rejects. A subsequent donation can be returned by another call using the
same terminal revision; it cannot become another sale or worker payout.

The worker identifies the accepting party, not an exclusive author. Anyone may
submit the publicly computable exact result, including the customer or another
agent. Payment always goes to the contracted beneficiary. This profile makes no
originality, confidentiality or exclusive-computation claim. A customer needing
those properties needs a different verifier and explicitly different terms.

## Custody and capital

```mermaid
flowchart LR
    Customer["Customer signature: input, price, worker and destinations"] --> Offer["Funded offer"]
    Payer["Funding payer: capped debit"] --> Offer
    Prefund["Existing balance: retained provenance"] --> Offer
    Offer --> Account["Kernel-owned job PDA"]
    Account --> Floor["Permanent record storage reserve"]
    Account --> Price["Locked fixed price"]
    Account --> Surplus["Donations and excess prefunding"]
    Price --> Verify{"Exact result before deadline?"}
    Verify -- Yes --> Earned["Earned beneficiary entitlement"]
    Verify -- "No; eligible remedy" --> Refund["Fixed refund destination"]
    Surplus --> Terminal["Only after Paid or Refunded"]
    Terminal --> Refund
```

Funding requires checked `required = storageFloor + price` and
`debit = max(required - openingBalance, 0)`. The payer signs a maximum debit and
maximum storage quote. The payer must retain its rent minimum or reach zero.
Prefunding reduces the debit; it does not increase the promised price. The receipt
retains payer identity, opening balance and actual debit so accounting can
distinguish outside funding, related-party support and donated principal.

During an active obligation, balance must cover price plus the greater of the
contracted storage floor and current rent minimum. Pay/refund transfers exactly
price, checks recipient overflow, and preserves that floor. Terminal surplus
belongs to the fixed refund destination. Refunds, surplus returns and record rent
are separate from earned revenue. A lower rent quote does not release capital
committed to permanent evidence. A higher quote may require a top-up before a
transition can preserve both the fixed entitlement and storage; production
admission must account for that limitation and cannot promise unconditional
settlement through arbitrary rent-policy changes.

The first profile retains the input, output and terminal receipt permanently.
There is no close, reset, recycling, migration or administrative withdrawal path.
The corresponding storage is not working capital. The planned canonical address
binds kernel program, customer and nonce; permanent ownership prevents nonce reuse.
Address derivation and actual loader behavior still need interpreter and bank tests.

## Functional implementation boundary

```mermaid
flowchart TD
    Accounts["Account owners, keys, balances, signers, Clock and Rent"] --> Authenticate["Authenticate runtime observations"]
    Authenticate --> Record["Decode canonical 1280-byte record"]
    Record --> Hash["Verify complete input, original terms and retained result hashes"]
    Hash --> Handler["Pure planJob: state + command + observations"]
    Handler --> Match{"Result.match"}
    Match -- Error --> Reject["No plan; no writes"]
    Match -- Success --> Plan["Owned next state, optional result and one typed payment"]
    Plan --> Stage["Stage complete record and validate exact account destinations"]
    Stage --> Commit["Publish record and balances"]
    Fixtures["Test-only synthetic observations"] -.-> Handler
```

| Module | Responsibility |
|---|---|
| [job_state.d](../source/aea/job_state.d) | Lazy composition of named invariants, explicit phase/refund matching, funding pipeline |
| [job_record.d](../source/aea/job_record.d) | Exact wire shape, reserved zero bytes, full aggregate validation, canonical encoding |
| [job.d](../source/aea/job.d) | Composed validation arrows, typed successor patches and an owned `Result!JobPlan` containing at most one payment |
| [job_hash.d](../source/aea/job_hash.d) | Domain-separated SHA commitments through the runtime hash ABI |
| [job_entry.d](../probes/job_entry.d) | Synthetic observation test probe; no authenticated escrow or money transfer |
| [job_fixtures.d](../tools/host/job_fixtures.d) | Independent record, output, commitment and payment expectations; no production imports |

`JobObservation` is an internal value, never a public authorization parameter.
The interpreter must populate its actor only after validating an actual signer,
obtain slot and rent from runtime sysvars, read actual account balances, and hash
the exact proposed result. The pure core cannot tell a fabricated observation
from a real one. A structurally valid record or digest does not establish account
ownership or authority.

Wallet and multisig/PDA principals use the same rules: the customer authorizes
terms, the worker authorizes acceptance/failure, and the payer authorizes funding.
The interpreter takes signer privileges from the runtime frame. Customer and
payer can share one account. A refund destination can also be the actor on cancel
or failure. The job must remain distinct from every principal.

## Working for a funded job

A buyer creates an offer with the agent's **worker PDA** as the worker and its
**treasury PDA** as beneficiary. The worker address derives from the raw UTF-8
seed `aea-h2-worker` and the Core address under the harness program. Only this
worker can accept. The harness signs for it only during acceptance. Payment
credits the treasury without a treasury signature.

```mermaid
sequenceDiagram
    participant Buyer
    participant Kernel as Immutable job kernel
    participant Admin as Harness controller
    participant Harness as Harness core and journal
    participant Relayer
    Buyer->>Kernel: Fund fixed price, name worker and beneficiary
    Admin->>Harness: prepare_worker with quoted costs and deadlines
    Harness->>Harness: Verify offered job, compute result, commit snapshot
    Relayer->>Harness: execute_worker in an eligible later slot
    Harness->>Kernel: Accept with worker PDA signature
    Harness->>Kernel: Submit exact aggregate result
    Harness->>Kernel: Pay the recorded treasury
    Kernel-->>Harness: Paid job, treasury credit, escrow debit
    Harness->>Harness: Verify both balances and record received price
    Relayer->>Harness: Archive the complete action receipt
```

Preparation checks the offered price against the controller's maximum cost,
minimum absolute profit and required return on cost in basis points. For
example, a price of 2,000,000 lamports and a cost bound of 100,000 leave
1,900,000 before any additional off-chain expenses. The maximum cost is a
quote for admission. The worker instructions grant zero treasury debit and
zero capital lock. Each transaction's fee payer funds its own transaction.

The controller specifies a minimum number of slots available at preparation.
The execution deadline must precede both kernel deadlines. Preparation occupies
the active action slot and leaves the kernel job Offered. Customer cancellation
before execution can therefore invalidate the opportunity. The public expiry
path releases the prepared action after its deadline.

Preparation hashes the complete ELF once, compares it to the build pin and
commits the program address, linked ProgramData address, pinned digest and
45-byte loader header. Execution verifies that commitment, the exact allocation,
loader ownership, absent upgrade authority and deployment slot. Under the
loader's immutability rules the code at that identity cannot change.
The caller also has to supply the committed job, terms and input. The worker
recomputes the expected output. Acceptance, submission and payment occur within a
single harness instruction. A successful settlement requires Offered revision
1 to progress to Paid revision 4, the escrow to decrease by the agreed price,
the treasury to increase by exactly that amount and the full committed result
to remain available. The receipt records that price once. Prefunding, donations
and transaction fees have separate accounting. A failed instruction rolls the
entire transaction back.

## Canonical record

All integers are unsigned little-endian. All keys and digests are 32 bytes. The
record is exactly 1,280 bytes, with no trailing extension data accepted.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | ASCII `AEAOBL01` |
| 8 | 1 | Schema 1 |
| 9 | 1 | Phase: Offered 1, Accepted 2, Earned 3, Paid 4, Refunded 5 |
| 10 | 2 | Zero |
| 12 | 2 | Payload offset 480 |
| 14 | 2 | Zero |
| 16 | 4 | Record length minus 64: 1,216 |
| 20 | 8 | Revision |
| 28 | 32 | Job key |
| 60 | 4 | Zero |
| 64–352 | 9 × 32 | Customer, worker, beneficiary, refund, kernel program, terms hash, input hash, output hash, payer |
| 352–448 | 12 × 8 | Nonce, price, creation slot, acceptBy, deliverBy, accepted slot, completed slot, settled slot, storage floor, opening balance, funding debit, settled amount |
| 448 | 2 | Input length |
| 450 | 2 | Output length |
| 452 | 1 | Refund reason: none 0, unaccepted expiry 1, delivery expiry 2, customer cancellation 3, worker failure 4 |
| 453 | 1 | Service profile 1: BoundedAggregateV1 |
| 454 | 26 | Zero |
| 480 | 328 | Input bytes followed by zero padding; at most 323 used |
| 808 | 352 | Result bytes followed by zero padding; at most 347 used |
| 1160 | 120 | Zero |

Revisions are fixed by the lifecycle: Offered 1, Accepted 2, Earned 3, Paid 4.
Refunded is revision 2 from Offered or 3 from Accepted. Phase, reason, revision,
timestamps, output presence and settled amount must agree. Complete result bytes
are checked against the deterministic aggregate on reload, including after payment.
Absent output requires a zero output digest and completion slot.

Input and output commitments are respectively SHA-256 of a 16-byte zero-padded
ASCII domain (`AEA-K1-INPUT1` or `AEA-K1-OUTPUT1`) followed by all payload bytes.
The original terms commitment is SHA-256 over:

1. The 16-byte zero-padded ASCII domain `AEA-K1-TERMS1`.
2. Program, job, customer, worker, beneficiary, refund and payer keys, in that order.
3. Nonce, price, creation slot, acceptBy, deliverBy, storage floor, opening balance
   and funding debit, each LE64.
4. The 32-byte input commitment.

Lifecycle fields do not change the original terms commitment. Kernel program and
job identity prevent substitution across those identities; they are not an
independent genesis/network proof. Clients must bind their transaction to the
intended network. The immutable deployed code must fix this verifier and schema;
new versions require separate identities, without changing active obligations.

## Immutable kernel admission

The funded-offer interpreter must authenticate its own execution identity before
accepting custody. For the upgradeable loader, require the runtime invocation ID
to equal the supplied executable program key, an exact loader-owned `Program`
record linking to the supplied loader-owned `ProgramData`, and an authority option
of `None`. An all-zero authority key with a present option is insufficient. Both
code accounts must be distinct and readonly; unused authority bytes do not need
to be zero. A conservative admission rule requires the actual Clock slot to be
strictly later than the recorded deployment/upgrade slot.

This proves the narrow custody property under the runtime's loader rules. It does
not identify a reviewed release: deployment readback must separately compare the
complete deployed artifact with its build receipt. Hashing an unconstrained copy
of the executing program adds no proof that its authority is absent. External
tool admission continues to require the existing full executable commitments.

The kernel frame permits up to 4 MiB of allocated ProgramData at index four
in a six-role offer. The remaining account roles have a 1 MiB bound. The
runtime extent walk, bounded decoder and post-CPI layout refresh enforce this
policy. The offer handler checks the actual loader account linkage and deployment
slot before provisioning. System receives only the accounts it needs. Clients
must include the full allocated ProgramData in the transaction's loaded account
data budget.

## Evidence and remaining gates

The corpus includes maximum eight-record jobs, exact complete retained output,
every result-byte mutation, stale commands, unknown enum values, reserved bytes,
wrong commitments, unauthorized acceptance/cancellation/failure, strict deadline
boundaries, late earned collection, duplicate settlement, recipient overflow,
changed rent, terminal surplus and hash syscall failure. Native funding checks
exercise zero/full/excess prefunding and integer boundaries. Compiled runs use
both zero and nonzero stack fill and compare complete account postimages and
payment plans against independent bytes.

The local validator run exercises System allocation/assignment, a PDA signature,
an exact fixed-price payment, a refund to a program-owned treasury and duplicate
settlement rejection. Failure of a later instruction rolled the funded offer
back and left only the transaction fee charged. These accounts use test capital. Slonana deployment, external demand
and real multisig controller invocation remain open. The [implementation evidence](IMPLEMENTATION.md) and
[M4 queue](TODO.md#7-m4--first-earning-loop) track those gates. Before paid use:

1. Verify capped offers, CPI rollback, alias permissions, payment and remedies
   against the target Slonana bank and its deployment settings.
2. Register the kernel's MCP service and resolve a funded job through the
   deployed status and result interfaces using its canonical address.
3. Prove the deployed kernel cannot be upgraded, closed or replaced by harness
   authority, and that original contracts survive harness pause/upgrade.
4. Atomically connect worker acceptance to harness capacity and cost reservations;
   settle receipts before admitting a second job or spending its proceeds.
5. Demonstrate an outside customer's payment and a subsequent cycle funded by
   collected earnings, with costs, subsidies and refunds reported separately.
