# Fixed-price obligation kernel

The BoundedAggregateV1 kernel binds a customer's public input, one worker, one
beneficiary, a prepaid price and two deadlines. Complete deterministic verification
earns the price; neither a planner decision nor a customer acknowledgement can
replace that predicate. Refunds and earned collection must remain callable without
the harness planner, controller, timer, oracle or indexer.

The D state machine, canonical records, funding arithmetic, commitments and owned
payment plans are implemented. Native tests and a compiled SBF **test probe**
exercise them. The public custody interpreter, funded offer instruction,
deployment immutability proof and harness job admission
remain required. The probe accepts synthetic observations and transfers no money.
It is not a custody program and must not be registered as a payable service.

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
offer even after settlement. This release has no funded offer entrypoint.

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
    Accounts["Actual account owners, keys, balances, signers, Clock and Rent"] --> Authenticate["Pending public interpreter: authenticate and observe"]
    Authenticate --> Record["Decode canonical 1280-byte record"]
    Record --> Hash["Verify complete input, original terms and retained result hashes"]
    Hash --> Handler["Pure planJob: state + command + observations"]
    Handler --> Match{"Result.match"}
    Match -- Error --> Reject["No plan; no writes"]
    Match -- Success --> Plan["Owned next state, optional result and one typed payment"]
    Plan --> Stage["Stage complete record and validate exact account destinations"]
    Stage --> Commit["Pending interpreter: atomically publish record and balances"]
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
The future interpreter must forward real verified privileges through CPI. Neither
a proposal identifier, listed public key nor claim that a DAO voted counts as a
signature. Beneficiary and refund may deliberately coincide with another principal;
neither may alias the job account. Exact account-role and alias tests belong to
the pending interpreter. A worker signer alone does not prove that the harness
reserved capacity or delivery costs; that requires atomic harness/kernel admission.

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

The current frame decoder and CPI layout refresh reject account data above
1 MiB. ProgramData includes allocated capacity, which may exceed the ELF length;
the compact obligation probe already exceeds that limit under double allocation.
A production kernel must fit within a deliberately chosen allocation or implement
a separate trusted bounds policy for its own ProgramData role. That policy must
bound the entire serialized span and total envelope, preserve ordinary-account
limits, authenticate the exceptional role before effects, and survive
`captureLayout`/`refreshFrame` consistently. It must not truncate data or accept a
caller-selected size exemption. Reading only authenticated loader metadata avoids
scanning the code, but does not remove account-loading costs. This larger profile
and its runtime immutability proof are not implemented.

## Evidence and remaining gates

The corpus includes maximum eight-record jobs, exact complete retained output,
every result-byte mutation, stale commands, unknown enum values, reserved bytes,
wrong commitments, unauthorized acceptance/cancellation/failure, strict deadline
boundaries, late earned collection, duplicate settlement, recipient overflow,
changed rent, terminal surplus and hash syscall failure. Native funding checks
exercise zero/full/excess prefunding and integer boundaries. Compiled runs use
both zero and nonzero stack fill and compare complete account postimages and
payment plans against independent bytes.

These tests do not prove System allocation/assignment, PDA signer forwarding,
transaction rollback, real lamport conservation, immutable loader enforcement or
public paid operations. The [implementation evidence](IMPLEMENTATION.md) and
[M4 queue](TODO.md#7-m4--first-earning-loop) track those gates. Before paid use:

1. Implement the kernel account interpreter, capped funded offers, strict account
   roles and public remedies, and exercise failure at every external effect.
2. Expose and register the real service through onchain AEA MCP; return a durable
   job handle for offers and complete typed status/result reads.
3. Prove the deployed kernel cannot be upgraded, closed or replaced by harness
   authority, and that original contracts survive harness pause/upgrade.
4. Atomically connect worker acceptance to harness capacity and cost reservations;
   settle receipts before admitting a second job or spending its proceeds.
5. Demonstrate an outside customer's payment and a subsequent cycle funded by
   collected earnings, with costs, subsidies and refunds reported separately.
