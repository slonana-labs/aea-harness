# One paid service, from request to settlement

`BoundedAggregateV1` is the reference transaction for the harness: a buyer supplies
up to eight public records, and an agent delivers a canonical aggregate under a
fixed price and deadline. Its acceptance rule is small enough to inspect directly.
The transaction exercises discovery, quoting, reservations, execution, delivery,
refunds and accounting without making model judgment the payment authority.

The proposed buyer is an AEA integrator assembling a small inventory or quote
summary from committed inputs. No outside customer or market price has been
verified. Commercial acceptance requires evidence that the buyer values the whole
service more than its direct deterministic alternative. This fixture can prove
settlement mechanics even if that business hypothesis fails.

The [D predicate and SBF probe](IMPLEMENTATION.md) implement this bounded
transformation. Request matching, escrow and paid settlement remain specified
work; a successful predicate test is not a completed customer contract.

## 1. What the buyer purchases

| Term | Reference contract |
|---|---|
| Service | Canonical sorting and aggregate of a bounded public input |
| Input | Version, unit code, count and at most eight unique 32-byte identifiers with unsigned 64-bit values |
| Output | The same records sorted by identifier, plus checked sum, minimum and maximum |
| Promise | Correct transformation of the exact committed input; no claim that supplied values describe current market truth |
| Acceptance | Immutable deterministic verifier recomputes the bounded predicate |
| Payment | Fixed pre-funded SLON amount, released once to the accepted beneficiary |
| Deadline | Submission slot strictly less than the immutable deadline; expiry eligible at or after it |
| Failure | Customer can obtain the agreed refund without planner cooperation |
| Delivery | Complete bounded output stored under the kernel or a pinned immutable store for the contracted retention period |
| Capital | Agent pays its own admitted delivery costs; customer escrow is unavailable for speculative spending |

The input encoding is `version:u8=1, unit:u8, count:u8, records[count]`, with each
record `id:bytes32, value:u64-le`. Unit `0` means integer counts; unit `1` means
lamports. Unknown versions/units, zero count, more than eight records, duplicate
identifiers, trailing bytes and sum overflow are rejected before acceptance.

The output uses the same three-byte prefix and sorted records, followed by
`sum:u64-le, min:u64-le, max:u64-le`. Identifiers sort lexicographically as raw
32-byte values, never by display encoding. Maximum input is 323 bytes and maximum
output is 347 bytes. These are logical service payload sizes; instruction envelopes,
account metadata, evidence and rent have separate measured budgets.

For three distinct identifiers `A < B < C`, input `(C,21), (A,7), (B,13)` produces
`(A,7), (B,13), (C,21)`, sum `41`, minimum `7`, maximum `21`. No rounding occurs.
The contract binds the input bytes, unit, service version, verifier identity,
beneficiary, price, deadline and retention terms. A correct answer to a different
input does not qualify.

This is a purchased delivery, not a claim of original invention or exclusive
computation. Public inputs allow others to compute the same result. The fixed
beneficiary and contract ID prevent a copied result from redirecting payment.

## 2. What makes it a business

The buyer must be able to obtain a quote, fund it, receive a usable record and
invoke a remedy without running the supplier's infrastructure. Potential value
lies in that workflow and reliable integration, not in making eight additions
look like scarce intelligence.

Before a commercial pilot, record an actual buyer or explicit unresolved field
for each item below. Controlled-wallet transactions prove mechanics only.

| Evidence | Decision it supports |
|---|---|
| Buyer identity and disclosed relationship to the operator | Distinguishes external demand from self-funded activity |
| Current workflow and direct-tool cost | Establishes the cheapest adequate alternative |
| Frequency, input size, required availability and deadline | Determines whether a bounded recurring service is useful |
| Accepted quote and maximum willingness to pay | Tests whether the complete cost can be collected |
| Native build, account footprint and measured worst-case execution | Establishes feasibility rather than a simulated business margin |
| Complete rent, inference, verification, failure and cleanup costs | Prevents supplier margin from hiding an unprofitable service |
| Refund and unavailable-provider behavior accepted by the buyer | Confirms the actual product being sold |

If the direct deterministic service already meets the need more cheaply, use it.
Inference is optional advice for unfamiliar selection/planning; a known aggregate
recipe should not buy another model call. Swarm participation is a separate
comparison under the same total budget. Do not require either to make the demo
look more agentic.

UC-01 upkeep and UC-02 compatibility checking remain alternative commercial
candidates in [DESIGN.md](DESIGN.md). Changing the commercial product requires
its own exact acceptance predicate; it cannot inherit this fixture's proof of
transformation correctness.

## 3. How paid work reaches the agent

The AEA registry advertises capabilities. A request record supplies demand:
what a customer will fund, under which conditions. The first design uses a
bounded job queue rather than an unrestricted auction or an assumed global search.
[AEA discovery](https://slonana.com/docs/aea).

```mermaid
sequenceDiagram
    participant B as Buyer
    participant K as Job kernel
    participant A as Agent
    participant R as AEA registry
    B->>K: Fund request: input,<br/>price ceiling and expiry
    A->>K: Read next bounded request page
    A->>R: Check tools and versions
    A->>K: Quote exact request<br/>with expiry and capacity rules
    B->>K: Select exact quote
    K->>A: Check authority and capacity
    A-->>K: Accept terms<br/>reserve maximum costs
    Note over K,A: Atomic acceptance:<br/>any failed check rolls back
    K->>K: Bind worker and exact terms
    A->>A: Execute admitted work
    A->>K: Submit bound output
    K->>K: Verify and settle once
    K-->>B: Delivery and settlement receipt
```

The queue indexes bounded, owner-verified request accounts. Each request has a
network/domain, customer signer, nonce, service version, input commitment, maximum
price, eligibility conditions, creation slot, acceptance expiry and refund rule.
The customer funds request storage and refundable principal. An index is a
navigation aid: the agent still validates the actual request account and funding.
A duplicate index entry cannot create a second job.

At most eight candidate requests and four eligible quotes per request are the
reference scan/quote bounds, subject to measured resource limits. A quote binds
the request, agent generation, terms hash, price, expiry and relevant policy/code
versions. It neither occupies the sole delivery slot nor starts paid work.
Acceptance atomically verifies availability, moves the agreed principal into the
job escrow, reserves the agent's costs and records one accepted worker. A stale
quote, exhausted job slot or changed material state rejects the whole acceptance.
Any amount above the accepted price has an explicit customer refund destination.

The simple allocation rule is customer selection among eligible quotes; no claim
of globally optimal price or fair auction ordering is made. An agent customer may
use a fixed ranking policy: valid predicate first, full admitted cost second,
compatible availability third, then a deterministic identity tie-break. Quote
providers cannot alter that policy through descriptive text.

Spam limits include sender-funded storage, bounded payloads/pages, quote caps,
expiry and no inference on unadmitted requests. Timers process a bounded cursor;
an off-chain indexer can improve navigation but cannot manufacture funding or
acceptance. No deployed order-book ABI is assumed. The logical records belong
to the proposed job program; wire layouts and cross-program acceptance must pass
M0 account, signer and atomicity tests before dependent work.

## 4. Delivery, rejection and terminal states

For this profile, the kernel verifies the complete output and commits the earned
payout entitlement in the submission transaction before the deadline. A separate
transfer may collect that entitlement later; expiry cannot confiscate it. Invalid
output rejects the submission without earning payment or automatically ending the
job. The worker may retry within existing bounds or authenticate an early failure
declaration that makes the customer refund eligible. Otherwise, expiry without
a valid earned entitlement permits a refund. After acceptance, the customer has
no unilateral cancellation outside these fixed rules. Anyone may trigger an
eligible settlement, but its beneficiary is fixed by the contract.

```mermaid
stateDiagram-v2
    [*] --> FundedRequest
    FundedRequest --> Quoted: Eligible expiring quote
    FundedRequest --> Refunded: Request expires or permitted withdrawal
    Quoted --> Accepted: Exact terms and capacity committed atomically
    Quoted --> Refunded: No acceptance before request expiry
    Accepted --> Prepared: Intent, costs and terminal capacity reserved
    Prepared --> Executing: Admitted tool or deterministic recipe
    Executing --> Submitted: Complete output before deadline
    Executing --> RefundEligible: Deadline or worker declares failure
    Submitted --> Paid: Atomic predicate check earns payout
    RefundEligible --> Refunded: Independent contract remedy
    Paid --> Archived: Evidence retention funded
    Refunded --> Archived: Costs and qualified outcome recorded
```

A failed external CPI leaves the previously committed intent; it does not persist
its own failure counter in the aborted transaction. Reconciliation determines
what can be proved. Supplier misconduct needs evidence and actual dispute coverage.
Customer refund and supplier recovery are separate obligations: the former never
waits for the agent to win the latter.

The kernel does not reward an output hash whose bytes are unavailable. A model
assertion, provider status or chat message cannot release escrow. At the deadline,
transaction ordering and the agreed strict/inclusive slot comparisons determine
eligibility. A late result cannot reopen a terminal refunded job.

## 5. Every unit has a destination

The figures below use **illustrative accounting units**. They are not SLON prices,
measured costs or an executable funding recommendation. The initial agent owns
120: 100 liquid units and 20 already committed to retained account rent. The
customer contributes a separate 120 to job escrow. Total tracked value is 240.
No tokens are issued, no investor claims exist, and no other subsidy is assumed.
The [chart inputs](assets/illustrative-data.json) make the arithmetic inspectable.
This ledger demonstrates conservation, not admission under production limits:
actual purses must also satisfy the configured per-operation and exploration caps.

The modeled full cycle spends 60 on delivery, 20 on optional inference and 10 on
verification/terminal work. These expenses are distinct and total 90. A known
recipe can omit the optional inference and must be compared separately. The rent
stays locked in every branch; it cannot pay the next tool call.

![Final ownership and costs across job outcomes](assets/job-outcomes.svg)

| Outcome | Agent liquid cash | Customer balance after settlement | Net paid service/cleanup costs | Retained rent | Total |
|---|---:|---:|---:|---:|---:|
| Request refunded before work | 100 | 120 | 0 | 20 | 240 |
| Verified delivery; 90 spent | 130 | 0 | 90 | 20 | 240 |
| Early failure; 40 spent | 60 | 120 | 40 | 20 | 240 |
| Deadline failure; 90 spent | 10 | 120 | 90 | 20 | 240 |
| Deadline failure; extra case cost 5 and actual supplier recovery 30 | 35 | 120 | 65 | 20 | 240 |

The final row is conditional on a working covered dispute route and observed
collection. It is not a promise of M4 dispute support. Gross costs are 95; the
30 recovered reduces net loss to 65. The customer's 120 remains refunded. A
filed claim without collection leaves the agent with 5 liquid units, 95 paid
costs, 20 retained rent and the customer's 120: still 240.

On success, earned service revenue is 120, irreversible costs are 90 and operating
profit is 30. The 20 rent reserve remains capital locked in state, not a second
expense or liquid revenue. If a subsequent identical job needs 90 of costs, 20
of additional rent and a 10-unit liquid recovery floor, its 120-unit requirement
fits inside the 130 liquid balance. If measured costs or required reserves are
higher, that conclusion changes. Refunds and returned principal are never sales.

A partial-failure ledger must retain paid suppliers, any eligible customer remedy,
case costs, receivables, returned principal and usable cash as separate entries.
Writing a loss into memory does not replenish a purse.

## 6. What the agent optimizes

The objective is ordered, not a blend of freely tradeable scores:

1. Reject unauthorized transitions and preserve contractual custody boundaries.
2. Perform funded, due customer/claim obligations and preserve their evidence.
3. Obey pause, mandate expiry, risk limits and wind-down requirements.
4. Choose admissible work with the best conservative net contribution within
   the available capital and measured execution capacity.
5. Use only the separate exploration allowance to resolve useful uncertainty.

A high predicted profit cannot compensate for violating an earlier condition.
Survival means retaining the resources needed for lawful progress; it does not
permit withholding an earned payout or extending a fixed-term mandate forever.
When no admissible work remains, conserve. When the mandate ends or its stop
condition triggers, accept no new discretionary liabilities and wind down.

```mermaid
flowchart TD
    Wake["Wake from committed state"] --> Due{"Due obligation or safety transition?"}
    Due -- "Yes" --> Maintain["Perform bounded funded maintenance"]
    Due -- "No" --> End{"Paused, expired mandate or stop rule?"}
    End -- "Yes" --> Settle["Preserve remedies; conserve or wind down"]
    End -- "No" --> Known{"Admissible funded work with supported economics?"}
    Known -- "Yes" --> Work["Reserve and perform work"]
    Known -- "No" --> Probe{"Useful capped experiment authorized?"}
    Probe -- "Yes" --> Trial["Trial budget, explicit uncertainty"]
    Probe -- "No" --> Wait["Wait without buying unnecessary inference"]
```

## 7. How evidence affects risk

Provider memory is keyed by service class, executable/schema/configuration identity,
verifier and payment profile. It records deadlines, complete costs, collection,
proven breach, uncertainty and known shared dependencies. A renamed provider or
changed goal cannot reset aggregate loss allowances.

The reference decision rule has three paths:

| Evidence state | Permitted action | What it does not establish |
|---|---|---|
| New, changed or insufficiently evidenced | No normal income-seeking admission based on an invented success probability; use an authorized capped trial or decline | Registration and model confidence are not reliability evidence |
| Comparable mature outcomes with an approved calibration model | Use the model's conservative estimate, execution-time predicates and all exposure caps | A favorable estimate does not guarantee the next result |
| Proven breach, invalid authority or incompatible dependency | Quarantine that profile; preserve evidence and follow covered remedies | An unexplained timeout alone does not prove fraud |

For a fixed, predeclared calibration cohort of at most 32 comparable jobs, the
reference estimator uses the exact one-sided 95% binomial lower bound for observed
collection success. The cohort includes every admitted job assigned to it, not
just completed winners. It is sealed for normal admission only when all member
outcomes have matured under their accepted deadlines and settlement rules.
Pending cohorts remain incomplete; unresolved outcomes at the contractual terminal
cutoff count as noncollection for economics, without becoming accusations of fraud.

A versioned, independently checked lookup table for `(successes, total)` supplies
basis-point values rounded down; runtime money arithmetic uses checked integers.
Zero observations give no positive lower estimate. No floating-point statistical
library or model-supplied confidence is part of the D spending boundary. Table
size, binary cost and lookups still require target measurements.

This is a model with assumptions, not proof that jobs are independent or stationary.
Known common-provider incidents, material version drift, adaptive cohort selection
or unknown comparability invalidate its use as a confidence claim. Such profiles
return to explicit uncertainty; their small trials remain bounded by policy.
Changing cohorts to find a favorable bound is forbidden. Continued monitoring and
repeated admission do not create a perpetual 95% guarantee.
[NIST binomial confidence intervals](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

![What a perfect short record can and cannot establish](assets/risk-evidence.svg)

*Illustrative fixed-cohort calculation: with every trial successful, the lower
bound is `0.05^(1/n)`. The dotted threshold is the separate financing example's
80/88 break-even rate. Neither line is a measured provider score or a funding rule.*

The admission predicate still requires positive conservative contribution after
all costs, adequate maximum-loss reserves and compatible current state. Trials
are labeled and reported separately from evidence of profitable outside demand.
One correlated outage can invalidate several provider profiles at once.

## 8. Interfaces people and agents can use

```mermaid
flowchart LR
    Person["Person: inspect plain-language terms"] --> View["Same canonical request or rights record"]
    Peer["Agent: read typed fields and evidence"] --> View
    View --> Decide["See price, authority, deadline and maximum loss"]
    Decide --> Sign["Authorize exact bytes and beneficiaries"]
    Sign --> Receipt["Track accepted state and receipts"]
    Receipt --> Remedy["Claim eligible refund or distribution"]
```

| Interface | Before authorization | During work | Terminal action |
|---|---|---|---|
| Buyer | Input preview, promised output, exact price, worker/verifier, deadline, refund and data-publicity terms | Status, paid/locked amounts, remaining deadline, evidence availability | Retrieve result, verify payment, claim permitted refund |
| Agent operator | Goal, ordered objective, allocation, protected reserves, maximum loss, authority paths | Current intent, costs, calibration state, due obligations, blocked recovery | Pause new work, execute allowed maintenance, wind down |
| Investor in a later financing profile | Exact rights, covered revenue, expenses, supply/dilution, control, term and exit constraints | External collection, liabilities, locked cash, related parties, report freshness | Claim declared distributions or residual under original terms |
| Machine participant | Versioned typed fields, source accounts, identity, exact terms hash and limits | Bounded cursor/status reads and attributable receipts | Idempotent authorized transition; remote text cannot release funds |

No screen should label a case as recovered before payment, a funded request as
accepted before commitment, or a predicted margin as earned income. A human
confirmation renders the same canonical bytes a machine signs. A stale quote or
changed beneficiary demands a new authorization; it cannot be hidden by an old
friendly title. No UI or indexer availability is required for the kernel's public
remedy path, though someone must submit the valid transaction.

These are interface contracts, not a delivered dashboard or deployed RPC schema.
The [specification](SPEC.md) controls authority and the [work queue](TODO.md)
tracks implementation and acceptance.

## 9. What must be demonstrated

Use the same input distribution, accepted outputs, deadlines and total budget
for the direct deterministic service, a single agent with optional inference,
and the bounded swarm. Compare useful delivery, collected revenue, all costs,
capital lock, human intervention and failure recovery. Do not compare a heavily
funded swarm with an artificially restricted solo worker.

| Gate | Passing evidence | If it fails |
|---|---|---|
| Target feasibility | D/SBF build; actual account/CU limits; verified CPI, timer and oracle behavior | Disable the unsupported path before paid work |
| Contract mechanics | Every reference ledger branch conserves value and enforces original rights | No customer custody or self-funding claim |
| Product value | Identified outside buyer accepts a price covering full costs and prefers the delivered workflow to its baseline | Keep the fixture for tests; change or stop the commercial product |
| Risk calibration | Complete cohort, version binding, checked estimator and known assumptions | Trial-only or decline; no invented confidence |
| Recovery | Hung planning cannot block funded refunds, evidence or terminal claims | No unattended service claim |
| Cooperation | Equal-budget swarm improves the chosen buyer outcome after overhead | Deliver with the simpler workflow |
| Financing | Defined rights, measured business economics and enforceable terminal claims | No share issuance or pooled investment launch |

The first successful delivery establishes a mechanism. Repeated external demand,
collection, usable working capital and lawful closure establish whether it is a
business worth continuing.
