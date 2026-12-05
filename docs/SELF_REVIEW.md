# Adversarial self-review: what the first design missed

**Revision:** 0.3 · **Date:** 2026-12-05 · **Reviewed baseline:** `357b27a`, with multisig follow-up to `d505eeb`.
**Scope:** design review and document refinement only. No implementation greenlight,
deployment, funded experiment, or independent security audit is implied.

The first draft described the happy path more convincingly than it proved the
boundaries. In particular, I wrote several desirable properties as invariants
before naming the mechanism that could enforce them. Calling something a reserve,
an immutable receipt, or a bounded retry does not make it one. The corrections
below replace those promises with enforceable conditions or explicit limits.

## 1. Findings ranked by consequence

`Critical` means a contradiction could defeat custody or an advertised core
guarantee. `High` means plausible loss, stranded obligations, or materially false
economics. `Medium` means a bounded but important degradation or misleading metric.
Every row is **addressed in the draft, not verified in code**. Remaining gates are
deliberate blockers for the affected release profile.

| ID | Severity | Self-question and counterexample | Refinement | Required proof |
|---|---|---|---|---|
| SR-01 | Critical | What stops an owner upgrading the harness to transfer its customer escrow? Nothing in the old program constrains new code. | Separate immutable obligation kernel; no harness-only release or verifier replacement | AT-15, M0/M4 |
| SR-02 | Critical | How does a retry counter advance when the entire execution transaction aborts? It does not. | Bound separately committed scheduling rounds and funding; disclose unknown raw failed-invocation count | AT-19, M0/M1 |
| SR-03 | High | If Hibernate cancels every timer, what notices a later deposit? No program invocation occurs. | Preserve rescue scheduling or expose `ExternalWakeRequired`; public restart preserves pause | AT-22, M1 |
| SR-04 | Critical | Can one hung model request or full journal block a customer's refund/dispute response? The serial pipeline allowed that possibility. | Separate bounded maintenance record, reserved terminal capacity, kernel settlement independent of planner | AT-16, M1/M4 |
| SR-05 | High | Can a reverted intent still cause an HTTP purchase or public post? External effects cannot be rolled back. | Read/inference-only initial oracle profile; finalized authorization and deduplication before enabling external effects | AT-17, M3/M6 |
| SR-06 | High | Is a pinned tool safe if its router or configuration changes? Direct code identity does not cover either. | Include transitive code, mutable configuration, writable scope, verifier, and settlement in the trust boundary | AT-18, M2 |
| SR-07 | High | Can a stranger prefund a future PDA or donate to a purse to break initialization or inflate exposure/revenue? | Explicit prefunded-account handling; ledger-bound caps; unsolicited transfers are contributions | AT-18, M1/M2 |
| SR-08 | High | Can a callee remember a purse signer as a future delegate and exploit that PDA when reused? | Single-generation purse identity; never refill for new work or use as general identity | AT-18, M2 |
| SR-09 | High | Is positive cash profit enough if permanent receipts lock more capital each cycle? No. | Include retained-storage capital, liquidity, and full terminal-path funding in acceptance | AT-20/23, M1/M4 |
| SR-10 | High | Does changing the goal/provider or crossing a window reset a loss allowance? A naïve implementation could spend it repeatedly. | Persistent cumulative ceilings, fixed window origin, carried reservations, adjacent-window burst cap | AT-19, M3 |
| SR-11 | High | Who wins when payment, submission, cancellation, or timeout lands at the deadline? | Explicit exclusive submission / inclusive expiry boundary for new contracts; actual adapter rules preserved | AT-22, M4/M5 |
| SR-12 | High | Can the agent lose a dispute as a seller, even while paused or insolvent? The first draft mainly protected it as a buyer. | Customer-initiated claims, reserved liability, independent refund, adverse-outcome memory | AT-21, M4/M5 |
| SR-13 | High | Do distinct wallets prove distinct customers, judges, or operators? No. | Explicit known/correlated/unknown independence; controlled demos separated from demand; objective bounded swarm settlement | AT-12/23, M4/M6 |
| SR-14 | Medium | Does a conservative profit gate prevent all learning about unknown providers? It can. | Separate capped experiments from income-seeking work; no invented positive prior to unlock spend | AT-23, M3 |
| SR-15 | High | Can a new fact/price change after planning but before Act? Code pinning does not freeze state. | Execution-time predicates and account reads; reject adapters whose full state checks do not fit | AT-18/22, M2/M4 |
| SR-16 | Medium | Can permanent memory be retained while all its rent is reclaimed at closure? No. | Retained receipt/evidence rent explicitly excluded; closed generation tombstone prevents replay | AT-20, M1/M7 |
| SR-17 | High | Do privacy or secret-vote assumptions survive fully public prompts and state? No. | Public-information threat model; no confidential execution promise; front-running-aware quote binding | AT-17/18, M3/M6 |
| SR-18 | Medium | Can unadmitted registry/message spam force an outcome record or storage purchase for every input? | Bounded counters before admission; reserve durable receipts only for admitted logical work | AT-16/20, M1/M6 |
| SR-19 | High | Can a tool return a plausible result and approve itself? Yes unless the verifier is independent of its claim. | Immutable acceptance predicate/verified evidence; beneficiary-controlled adjudication is explicit trust | AT-15/21, M4/M5 |
| SR-20 | Medium | Is the cheapest tool necessarily the best or does repeated experience create a self-confirming ranking? | Stratify by task/exposure, preserve uncertainty, cap exploratory trials, track selection bias | AT-10/23, M3/M7 |
| SR-21 | High | Will anyone pay more than the underlying tool's direct price? The design cannot assume a customer values the wrapper. | Product and unit-economics worksheet before planner implementation | M0 value gate, AT-09/23 |
| SR-22 | Medium | Does one safe agent imply scalable deployment? Shared timer capacity and writable account locks can serialize work. | Multi-agent capacity and contention measurement; no scale claim from one-agent pilot | M0/M7 load gate |
| SR-23 | High | Does an exact owner signer plus swarm quorum specify multisig custody? No: controller signing, rotation, delays, lost quorum, and global loader authority were missing. | Separate origin/admin authority, verified threshold controller, scoped operating capital, and distinct upgrade/swarm governance | AT-24–27, M0/M1/M6/M7 |

## 2. The biggest architectural correction: custody

**Question:** Can an upgradeable harness credibly promise that its operator cannot
take escrowed customer money?

**Answer:** Not when the same upgrade authority can replace the code controlling
that money. A pause flag, separate account, or different PDA under the same program
does not repair that authority boundary.

The revised initial earning system uses two D components: an upgradeable planner
and a minimal independently immutable obligation kernel. The kernel holds customer
funds and enforces the original terms, deterministic verifier, destinations, and
timeouts. The planner can submit work, but its signature alone cannot prove that
the work should be paid. A malicious or unavailable planner cannot prevent a
customer's permitted refund.

```mermaid
flowchart LR
    Operator["Harness upgrade authority"] --> Planner["Upgradeable D planner"]
    Planner --> Capital["Agent-owned capital subject to that authority"]
    Customer["Customer"] --> Kernel["Immutable D obligation kernel"]
    Planner -- "Submit bounded evidence" --> Kernel
    Verifier["Precommitted immutable verifier and terms"] --> Kernel
    Kernel --> Pay["Verified payout"]
    Kernel --> Refund["Independent timeout or refund"]
    Operator -. "No upgrade or unrestricted release authority" .-> Kernel
```

This narrows a promise; it does not make the whole agent sovereign. Harness
upgrades can still change how it spends its own capital or what it says. Kernel
bugs remain possible, and immutability makes repair harder. M0 must prove the
actual loader and CPI boundary; M4 must test a deliberately malicious harness
upgrade. Until those tests exist, the protected-custody profile is unverified.

There is a related memory limit: hash-chained records owned by the upgradeable
harness are not upgrade-proof. The kernel must retain covered contract evidence
and rulings itself. Ordinary agent memory remains subject to the disclosed upgrade
authority until the harness is frozen or its receipts use an immutable store.

## 3. Failure traces the implementation must survive

### Trace A: retry budget disappears with the failure

1. Journal says action 41 is prepared and attempts = 0.
2. Execute increments attempts and calls a malicious tool.
3. Tool aborts. The counter increment disappears too.
4. Another permitted transaction sees attempts = 0 again.

The old design's generic retry bound did not distinguish this from a successful
state transition. Revised semantics count logical scheduling rounds committed
before execution and cap their renewal and cost. Public failed resubmissions may
still occur at the caller's expense; their total count is unknown without external
evidence or a proven runtime primitive. No same-transaction counter solves this.

### Trace B: a quiet agent misses an obligation

1. The agent accepts a job and starts a model request.
2. The provider fails; the request remains pending and the journal is occupied.
3. A customer refund becomes due while optional memory pages are full.
4. A design that requires finishing/archiving the planner operation before any
   other transition misses the refund or cannot record it.

Mandatory maintenance gets independent reserved state and execution priority.
Kernel settlement records its terminal state even if the harness cannot yet
import that receipt. The reserve is sized at admission for the terminal path,
not borrowed later from the next customer's payment.

### Trace C: the target is unchanged, its meaning is not

1. The admitted program bytecode is unchanged.
2. Its writable configuration switches the destination, verifier, or downstream
   program; alternatively, a downstream program is upgraded.
3. The old executable fingerprint still matches.
4. The action obeys its binary ABI but performs a different economic operation.

Admission needs an effect policy, dependency/configuration binding, and execution
postconditions. A model's favorable description cannot establish those facts.
If necessary account reads exceed the timer footprint, the adapter is unsupported.

### Trace D: external success outlives the chain intent

1. A provider or mirror observes an unfinalized instruction.
2. It buys something, sends a message, or publishes a result.
3. The chain rolls back that observation; the action becomes eligible again.
4. Retrying creates another irreversible effect.

Only adapters with an explicit finalized-authorization, deduplication, and
delivery-query protocol may perform those effects. The initial generic oracle
profile is inference/reads. Native on-chain atomicity cannot be extended to HTTP
by naming the same action ID without provider cooperation.

## 4. Economic counterexamples and blind spots

These are design arithmetic examples, not measured agent performance:

- A 10,000-lamport action cap remains 10,000 even if someone donates 1,000,000
  lamports to its predictable purse address. Balance is not authorization.
- A 50,000-lamport exploration allowance is not renewed by twelve goal changes.
  Otherwise one allowance becomes 600,000 of spending.
- Using the earlier documentation's illustrative rent parameters, a full receipt
  page costs `(128 + 64 + 16 * 512) * 35 * 2 = 586,880` lamports of locked rent,
  or 36,680 per receipt at full occupancy. A job with only 10,000 margin before
  storage cannot fund even one such new receipt from that margin. Multiple receipts
  per job and partially filled pages worsen liquidity. Refresh rent before use.
- A stable balance can result from owner funding, principal refunds, validator
  subsidies, or related-party customers. None proves profitable external demand.
- A seven-day pilot without losses does not establish a low tail-loss probability,
  especially if every job came from the same customer and model provider.

The risk model must avoid double-charging the same expected loss as both a lower
collection probability and an unexplained risk penalty. Record what each penalty
covers. Sensitivity-test collection probability, provider failure, job size,
deadline slack, storage growth, and no-demand periods; do not optimize a single
estimated margin and call it robust.

Cold-start exploration is an explicit expense. Refusing every provider without
history prevents learning; trusting a model's invented probability permits
unbounded optimism. The compromise is a small precommitted experimental budget
with useful evaluation predicates, distinct from operating revenue claims.

## 5. Confounds to control in the eventual experiments

| Apparent improvement | Possible alternative explanation | Comparison needed |
|---|---|---|
| Better memory improves task success | New tasks were easier or the model changed | Matched task classes, pinned provider versions, retrieval ablation |
| A swarm outperforms one agent | More total tokens, compute, or retries | Same aggregate budget and task set; solo recipe and parallel independent baselines |
| More providers reduce failure | Providers share the same upstream endpoint/operator | Correlated outage injection; independence marked unknown unless evidenced |
| Reputation predicts reliability | Only easy/cheap calls were selected for highly rated tools | Stratify by task difficulty and value at risk; log rejected/unchosen candidates |
| Program upgrade improves quality | Demand, fees, or workload changed at the same time | Comparable windows and fixtures; version-specific outcomes |
| Net revenue rises | Internal capital or related-party purchases increased | Separate funding flows and beneficiary relationships; report uncertainty |
| Few disputes means honest providers | Claims are expensive, evidence vanished, or deadlines were missed | Inject covered breaches and verify claim/response/collection end to end |
| Fewer transactions means efficiency | The agent silently stopped making progress | Completion, deadline, and pending-liability metrics alongside cost |

## 6. Remaining unknowns: revised prose does not close these

1. **Substrate:** exact D/SBF/SDK compatibility, immutable loader behavior, CPI
   abort/reentrancy semantics, account allocation, and executable identity checks.
2. **Inference:** a sustainable payable provider route without public secrets,
   acceptable latency, and a failure tariff the agent can afford.
3. **Discovery:** practical registry coverage and safe discovery beyond the known
   initial pages without assuming a global on-chain account-enumeration syscall.
4. **Recovery:** actors willing to send top-level oracle cleanup; verified timer
   failure semantics; costs of maintaining a rescue path under network pressure.
5. **Disputes:** an actual AEA enforcement contract or a reviewed new one; objective
   evidence for the initial product; independence of any future human/model judges.
6. **Product:** a reason for an outside customer to pay the full cost of this
   service and continue doing so after competition or provider pricing changes.
7. **Scale:** measured shared-timer capacity, writable-account contention, code
   hashing cost, durable memory growth, and coordination overhead across agents.
8. **Privacy:** fully public state cannot protect strategies, prompts, results,
   or secrets. Confidential services need a separate explicit trust model.

The documents rechecked in this review still describe transaction-wide CPI
failure and timer/oracle constraints; they do not establish the new kernel,
hard failed-invocation bounds, or the proposed dispute integration.
[On-chain agent documentation](https://slonana.com/docs/onchain-agents),
[AEA interfaces](https://slonana.com/docs/aea),
[program deployment and upgrades](https://slonana.com/docs/programs),
[communication and escrow](https://slonana.com/docs/agent-comms).

The original live-observation artifact remains a timestamped historical snapshot;
this pass does not relabel it as a fresh RPC execution test.

The multisig follow-up found a missed source section: the D book's cooperation
appendix explicitly describes `coop_escrow.d` as permissioned m-of-n escrow. The
earlier review should have called this out. It does not establish an available
deployed controller ABI. [MULTISIG.md](MULTISIG.md) records that distinction and
the authority lifecycle now required by the specification.

## 7. What changed and the next real gate

[DESIGN.md](DESIGN.md) and [SPEC.md](SPEC.md) now state the revised architecture,
logical-attempt semantics, maintenance path, finality boundary, dependency checks,
counterparty protections, and economic accounting. [TODO.md](TODO.md) makes the
new AT-15–23 tests and the early product-value check part of milestone exit gates.

The next gate is still owner review of the revised design. After implementation
is authorized, M0 must prove the custody/runtime boundary and a viable first
product before investment in a sophisticated planner. A blocked assumption should
shrink or change the implementation scope; it should not be renamed a future
adapter and treated as solved.
