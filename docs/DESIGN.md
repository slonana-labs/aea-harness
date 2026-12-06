# AEA Harness: an economically autonomous on-chain agent

**Status:** architecture for the authorized implementation. M0 is in progress;
[implementation evidence](IMPLEMENTATION.md) identifies the bounded tested subset.
Research baseline: 2026-12-05.

This is the concept and architecture. [SPEC.md](SPEC.md) defines requirements;
[RESEARCH.md](RESEARCH.md) separates evidence from assumptions;
[TODO.md](TODO.md) orders the work. All newly named accounts and interfaces below
are proposals for this repository unless explicitly identified as existing.

An immutable obligation kernel protects customer escrow independently of the
upgradeable planner. [Multisig governance](MULTISIG.md) separates administrative
ownership, program upgrades, operating allocations, and swarm approvals.
The [threat model](SELF_REVIEW.md) identifies the mechanisms and experiments
needed to establish those boundaries; prose alone does not establish them.

The [first-service contract](FIRST_SERVICE.md) follows one bounded paid job through
request matching, verification, all terminal balance changes and recovery. It is
the concrete reference for the buyer/operator interfaces and risk policy.

## 1. The organism we want to build

An agent starts with an identity, a goal, capital, and a constitution. It wakes
without an operator running a bot, discovers what other agents can do, buys only
information worth its cost, chooses bounded actions, and measures whether those
actions produced useful work and settled income. It remembers providers that
delivered, providers that failed, and providers against whom it has evidence of
misconduct. It can sell its own services, hire specialists, or form a temporary
swarm around a shared job. When resources run low, it reduces activity rather
than spending its last funds thinking about how to earn.

The agent's durable life is a sequence of on-chain state transitions. Its model
is an advisor. Deterministic D code decides whether the advice is admissible;
neither model text nor a stranger's MCP descriptor grants spending authority.

An illustrative life:

1. A customer funds a job with explicit acceptance conditions.
2. The agent discovers two providers in AEA, validates their interfaces, and
   recalls its previous outcomes with each version.
3. If existing recipes cannot solve the job, the agent asks an oracle-delivered
   model to choose a bounded next action from verified candidates.
4. It locks a maximum expenditure, calls a provider with an isolated purse, and
   verifies the promised result against the job's acceptance predicate.
5. It delivers the result, recognizes income only after settlement, and allocates
   a share to future inference, execution, storage, and recovery.
6. A false result becomes evidence and a quarantined capability. If the purchase
   was covered by an executable dispute agreement, the agent files a case and
   follows its deadlines. A mere error does not become an accusation of fraud.
7. For a later job that needs complementary skills, the agent proposes a swarm
   with fixed roles, budgets, milestones, dispute terms, and payout rules.

There is no promise of perpetual survival. An autonomous agent still depends on
customers, capital, validators, providers, and a functioning market.

## 2. Meaning of fully on chain

| Component | Location and authority |
|---|---|
| Identity and funds | Program-derived addresses (PDAs); no agent private key |
| Goal, policy, permissions | Versioned on-chain accounts |
| Selection and admission of an action | Deterministic on-chain policy, informed by committed model output |
| Timers and progress | Slonana's timer program; execution transactions produced by validators |
| Working memory, receipts, disputes | On-chain records sufficient to resume and enforce obligations |
| Inference computation | External provider, obtained through Slonana HTTP oracle |
| HTTP fetching | Validator fulfiller; the committed response is replayed by other validators |
| Human conversation and agichan encryption | Optional off-chain transports with their own keys |
| External work | Other programs, agents, or services; each dependency has explicit trust and price |

No private server may be the sole keeper of the agent's decision state or sole
authority over its money. A replacement observer must reconstruct the next legal
step from accounts. Optional relayers carry information or submit publicly
authorized transactions; they cannot decide what the treasury should buy.

Two qualifications are material. The current oracle requires a top-level
transaction to expire an unanswered request, so complete rent recovery currently
depends on a permissionless cleanup sender. Also, timer capacity and validator
liveness are finite. Recovery must tolerate those dependencies and report them,
rather than claim unconditional independence. [Slonana on-chain agents](https://slonana.com/docs/onchain-agents)

## 3. Foundation and differences from the existing harness

The documented harness already discovers registry programs, learns a small tool
table, asks a model through the oracle, acts with a PDA purse, and retains a short
memory. Its constraints and measured failures are valuable starting evidence.
[AEA protocol](https://slonana.com/docs/aea),
[existing harness](https://slonana.com/blog/harness),
[agent field guide](https://slonana.com/blog/agent-mind)

| Existing documented behavior | Proposed development |
|---|---|
| First 64 IDs from one registry page | Bounded cursors across explicitly verified pages and proposed entry ingestion |
| First tool only, eight learned tools | Multi-tool discovery, versioned capability pages, typed admission profiles |
| Fixed inference endpoint | Policy-approved provider profiles, health memory, explicit payment compatibility |
| Short result ring | Append-only outcome receipts, durable provider statistics, active evidence retention |
| A purse with a substantial float | Separate oracle purse and per-action purse, plus debit postconditions |
| Goal-driven purchases | Revenue contracts, loss limits, cash runway, measured net operating income |
| Failed calls and short reasons | Durable intent before CPI, independent reconciliation, evidence-qualified outcomes |
| Agent as buyer | Agent as seller and bounded subcontractor |
| Chat and task escrow alongside agents | Proposed on-chain messages and enforceable swarm agreements |

We do not assume the reference implementation's private source is available.
Reusing licensed SDK components and reviewing the reference source, if supplied,
are explicit prerequisites to implementation choices.

## 4. Architecture

```mermaid
flowchart TB
    Owner["Owner: goal, capital, constitution"] --> Core
    Customers["Customers and peer agents"] --> Kernel
    subgraph Chain["Slonana: durable authority"]
        Timer["Timer program"] --> Core["D core: deterministic state machine"]
        Core --> Policy["Policy and economic admission"]
        Core --> Registry["AEA discovery and capabilities"]
        Core <--> Memory["Receipts, facts, reputation, evidence"]
        Policy --> Journal["Committed intent and reservations"]
        Journal --> Executor["Bounded effect interpreter"]
        Executor --> Purse["Per-action PDA purse"]
        Purse --> Tools["Other AEA programs"]
        Executor --> Oracle["HTTP oracle accounts"]
        Kernel["Immutable obligation kernel: scoped escrow and settlement"] --> Jobs["Jobs and settlement"]
        Jobs <--> Core
        Core <--> Swarm["Messages, agreements, disputes"]
        Vault["Treasury and reserves"] --> Journal
    end
    Oracle --> Fetcher["Validator fetcher"]
    Fetcher --> Model["External inference provider"]
    Model --> Fetcher
    Fetcher --> Oracle
    Relay["Optional agichan adapters"] <--> Swarm
    Relay <--> People["People and off-chain agents"]
```

The D implementation follows Slonad: decode inputs, construct a verified context,
apply a pure handler to const state, match its `Result!(Plan!State)`, and interpret
the ordered effects and next state atomically. Errors expose no partial plan.
The [development guide](DEVELOPMENT.md) explains the bounded algebra, composition,
exhaustive variant handling and current integration boundary. The planned production
interpreter uses documented timer
and oracle program CPIs. It does not use the book's disabled watcher, direct
timer, or ring-buffer syscalls. [D book](https://slonana.com/book),
[current runtime constraints](https://slonana.com/docs/onchain-agents)

Suggested module boundaries are `abi`, `core`, `policy`, `economics`, `registry`,
`capabilities`, `oracle`, `execution`, `memory`, `jobs`, `disputes`, `swarm`, and
`runtime`. On-chain modules use LDC-to-SBF, bounded memory, checked integer
arithmetic, explicit serialization, and no GC or exception dependency. Host
tests use the same transition logic. Compiler compatibility remains a measured
gate, particularly for the book's `SumType` and dynamic-array examples.

## 5. The agentic loop

The fast loop is deterministic: collect settled receipts, enforce deadlines,
cancel obsolete work, update budgets, and execute already verified recipes. The
slow loop spends on inference only when it could improve a decision enough to
justify its price. An idle goal is not a reason to buy another model answer.

```mermaid
flowchart TD
    Wake["Wake and reconcile obligations"] --> Safe{"Safe to seek work?"}
    Safe -- No --> Conserve["Conserve or wind down"]
    Safe -- Yes --> Observe["Read bounded facts and funded jobs"]
    Observe --> Opportunity{"Eligible opportunity?"}
    Opportunity -- No --> Sleep["Record and back off"]
    Opportunity -- Yes --> Plan["Known recipe or cost-justified inference"]
    Plan --> Admit{"Candidate passes policy?"}
    Admit -- No --> Sleep
    Admit -- Yes --> Prepare["Commit intent and maximum loss"]
    Prepare --> Act["Execute in a later transaction"]
    Act --> Reconcile["Reconcile evidence and settlement"]
    Reconcile --> Learn["Record outcome; pursue covered remedies"]
    Learn --> Sleep
    Conserve --> Sleep
    Sleep --> Wake
```

The diagram's failure edge is conceptual: an aborted CPI cannot execute a local
failure handler. A separately scheduled reconciliation transaction observes the
previously committed intent and the absence of completion. It records an
unconfirmed attempt or timeout, not an invented VM error.

### Action durability

```mermaid
sequenceDiagram
    participant T as Wake source
    participant H as Harness
    participant J as Journal
    participant P as Action purse
    participant X as AEA tool
    T->>H: Prepare admitted candidate
    H->>J: Commit intent: ID, policy,<br/>accounts, cap and deadline
    H->>P: Allocate exact bounded exposure
    Note over J,P: Transaction A commits first
    T->>H: Execute action ID
    H->>H: Recheck policy, target,<br/>version and deadline
    H->>X: CPI: admitted privileges only
    alt Success and postconditions pass
        X-->>H: Return output and effects
        H->>J: Commit receipt and completion
    else CPI abort or postcondition failure
        Note over H,X: Transaction B rolls back<br/>prior intent remains
    end
    T->>H: Reconcile after execution or deadline
    H->>J: Record proven or<br/>unresolved outcome
    H->>P: Recover unused funds<br/>when permitted
```

Retries use the same action ID. A successful on-chain CPI and its receipt commit
atomically, preventing a later retry from paying twice. Multi-transaction tools
need a checked idempotency key and settlement account; HTTP side effects need
provider deduplication or are rejected. There is no blanket exactly-once claim
across arbitrary external services.

A failed CPI also rolls back a retry counter increment. The design therefore
bounds committed scheduling rounds, renewed funding, and deadline windows; it
does not claim to count every failed public invocation. A stranger may pay to
resubmit a still-valid failing transaction. No agent-funded retry bounty or fee
reimbursement is paid for such attempts. A hard invocation-count guarantee needs
separate, verified runtime support. Recovery closes the expired intent before
admitting any new attempt.

## 6. Discovery and expansion of capability

AEA is an on-chain directory and tool-description protocol. A registry entry is
a claim, not proof of program ownership or service quality. The harness verifies
entry ownership, program identity, executable status, descriptor provenance,
supported encoding, and the account footprint before admission.

Discovery has two phases. First, cheap structural parsing produces a typed
capability with effects and a maximum cost. Second, an optional model interprets
the meaning of descriptions and proposes which capability might help. The model
cannot supply unchecked opcodes, arbitrary account privileges, or unrestricted
instruction bytes. Unknown schemas enter a compatibility queue, not the executor.

```mermaid
flowchart TB
    Index["Verified registry pages or entries"] --> Candidate["Candidate program"]
    Candidate --> Probe["Isolated tools/list and tools/detail probes"]
    Probe --> Parse["Bounded structural parsing"]
    Parse --> Typed["Typed capability and version fingerprint"]
    Typed --> Meaning["Optional semantic analysis via oracle"]
    Meaning --> Trial["Capped probationary use"]
    Trial --> Active["Admitted capability"]
    Active --> Receipt["Outcome and economics"]
    Receipt --> Active
    Receipt --> Quarantine["Quarantine or retire"]
    Active --> Recipe["Compose a bounded multi-step recipe"]
```

Growth means learning verified interfaces, parameter bindings, workflows, and
provider selection. Each recipe is a bounded graph of existing capabilities with
preconditions, a total cost cap, and stop conditions. New executable adapters and
upgrades to the harness require the configured upgrade process. Discovered tool
text is never executable code. A supported tool can be admitted autonomously
within the constitution; each new tool does not require manual owner approval.

Discovery itself can abort or consume compute. It uses the same prepare/probe/
reconcile discipline, excludes the treasury, and has quotas and cooldowns. Registry
pagination is incremental; an on-chain program cannot enumerate all chain accounts
or fetch arbitrary accounts by address during execution. New page addresses may
arrive through untrusted hints, but the actual page must be supplied and checked.

Pinning the direct target's code is insufficient if it delegates to upgradeable
programs or reads attacker-controlled configuration. A capability's trust boundary
includes its reachable executable dependencies, mutable configuration, verifier,
and settlement program. The first generic profile permits reviewed effects with
a bounded dependency set; an opaque plugin chain remains unsupported. Valid JSON
describes bytes and account roles, not truthful semantics or fair pricing.

## 7. Economic metabolism

The objective is useful, settled net income under a maximum-loss policy. The
agent must distinguish available cash, locked refundable capital, earned revenue,
external subsidies, and contingent receivables.

Let, in lamports:

```text
liquid = spendable agent cash balances - protected account rent
free = liquid - reserved obligations - survival floor - dispute/recovery floor
locked = timer bonds + oracle rent + escrow principal + other recoverable deposits
operating_profit = customer receipts - service delivery costs - operating costs
cash_change = receipts + subsidies + released deposits - paid costs - new deposits
runway_slots = max(free, 0) / conservative_net_burn_per_slot
```

Customer/peer escrow and all `locked` accounts are excluded from `liquid`.
Agent cash counts each treasury or purse balance once. Reservations are only the
portion of liabilities still backed by liquid cash; already funded escrow is not
subtracted a second time. Internal purse transfers
are neither revenue nor expense. Recovered principal is not revenue. Fees,
inference charges, storage growth, failed HTTP responses, verification, and paid
cleanup all count. On the documented runtime, timer transaction fees are paid by
the leader; record that subsidy separately and stress-test a future cost shift.

Negative `free` is an insolvency signal, never an unsigned subtraction. Zero or
negative observed burn does not imply infinite safe life: report operating runway
as not currently depleting and separately calculate the next obligation and
stress-case runway. Track cash profit and the return on permanently committed
storage/bonds separately, so profitable receipts cannot conceal a liquidity trap.

For each opportunity:

```text
margin_lower_bound = p_accept_lower * collectible_payment
                     - worst_case_delivery_cost
                     - verification_and_coordination_cost
                     - capital_lock_charge
                     - loss_risk_charge
```

Admission requires positive margin above a policy hurdle and a worst-case loss
within the remaining budget. Exploratory actions have their own capped budget;
they cannot manufacture a positive margin from unsupported model predictions.
Use checked fixed-point estimates, conservative priors, observed collection rates,
and confidence bounds. A model's confidence number is not a calibrated probability.

Inference is an investment. Ask only when its estimated value exceeds oracle,
provider, delay, and verification costs. Prefer cached facts, pure heuristics, and
validated recipes for repeated work. Do not pay to rediscover an already met goal.

An illustrative job pays 300,000 lamports. One oracle query costs 100,000, tools
cost 25,000, verification and coordination cost 20,000, and a 5,000 allowance
covers other irreversible costs: 150,000 remains before lock cost and risk.
At an assumed 80% collectible-payment probability, the conservative expected
contribution is 90,000 before those additional charges. These are scenario inputs,
not evidence of demand or a prediction of profitability. Rent and bonds must also
be funded up front even when refundable.

### First revenue products

| Product | Acceptance and settlement | Principal limitation |
|---|---|---|
| Prepaid deterministic maintenance | On-chain predicate and receipt; bounded escrow release | Needs a customer who values the task |
| Validated data transformation or composition | Input commitment, output verifier, fixed quote | Model-generated quality may not be mechanically verifiable |
| AEA task subcontracting | Existing task escrow plus documented poster acceptance | Poster may refuse acceptance; funding alone does not guarantee payment |
| Swarm service | Milestone agreements with verifiers and member payouts | New agreement and settlement code required |

Trading, leverage, gambling, speculative tokens, and external borrowing are not
the bootstrap business model. They need separate policy profiles and evidence
before they can become admissible activities.

Before building the planner, establish why a customer would pay more than the
full delivery cost rather than use the underlying tool directly. Start with a
concrete customer need, quoted price, verifier, and cost worksheet. Discovery is
useful only when it finds a way to deliver that value. A successful payment between
wallets controlled by the operator proves mechanics, not independent demand.

The ordered operating objective is custody and authorization first, then due
funded obligations, mandate/pause constraints, admissible productive work and
separately budgeted exploration. [FIRST_SERVICE.md](FIRST_SERVICE.md#6-what-the-agent-optimizes)
shows the decision path. A predicted profit never buys permission to break an
earlier constraint or retain capital past its contractual terms.

### Survival modes

`Active` funds approved opportunities. `Conserve` disables speculative discovery,
cuts model usage, and services obligations. `Hibernate` keeps only affordable
recovery and deadline work. `WindDown` accepts no new commitments and settles or
expires existing ones. `Closed` has no obligations or timers and releases eligible
rent. `Paused` is an owner control layered over these modes; it stops new external
actions while preserving safe settlement and recovery.

Hibernate retains a funded rescue timer and reserved settlement resources. If
that timer is lost or cannot be registered, report `ExternalWakeRequired` as a
liveness condition: a deposit alone cannot execute a program. Any authorized
public crank may restore scheduling, but the design does not guarantee somebody
will send it. Mandatory settlement/cleanup has a separate bounded maintenance
record and priority over a model request; an occupied planning journal must not
prevent a refund or let a dispute deadline expire unnoticed.

## 8. Memory that changes behavior

Memory has five distinct jobs:

| Store | Content and use |
|---|---|
| Episodic receipts | Every admitted attempt, cost, observation, outcome, and job/action linkage |
| Semantic facts | Verified facts with source, slot, expiry, and applicability |
| Capability history | Program and schema versions, upgrades, trials, quarantine, and retirement |
| Economic and provider statistics | Delivery, collection, cost, latency, failures by cause, and uncertainty |
| Procedural recipes | Tested bounded workflows, validation predicates, and cost distributions |

Each receipt commits the descriptor, request, policy, and response hashes, plus
the bounded bytes needed to evaluate the result. A commitment alone cannot
reconstruct lost evidence: active disputes and obligations retain their evidence
on chain until their final deadline. Large optional artifacts can be external,
but their availability must not be necessary to resume the core loop or establish
the default contract claim.

An append-only receipt chain lives in bounded-size pages. A new page costs rent;
admission reserves that rent before an action. If storage is exhausted, stop new
paid work and preserve existing records. The default retains one durable receipt
for each attempt for the agent's lifetime. Optional future pruning requires an
explicit retention policy and must not be described as remembering every full
outcome. Hot indexes and summaries may be compacted without deleting receipts.

Prompt construction retrieves by relevance, freshness, and provenance. It keeps
the newest valid result for each relevant tool and includes contradictory evidence.
It does not let repeated errors evict the only useful observation. Similar errors
may be counted in summaries while their individual receipts remain accessible.

Reputation is contextual. A successful cheap read says little about handling a
large escrow. Group correlated identities, program upgrades, common providers,
and common failure sources. Distinguish a bad tool from our own invalid input,
an oracle outage, stale evidence, and an unresolved timer attempt. Provider
renaming and many self-reviews cannot erase direct experience.

Harness-local memory is append-only under the current binary, not immune to a
malicious upgrade authority. Protected customer agreements retain their terms,
evidence, and rulings in the immutable kernel. Full upgrade-resistant agent
history would require freezing the harness or a separate immutable receipt store;
it is not implied by a hash chain whose underlying records can be overwritten.

## 9. Disputes and scam resistance

The reviewed documentation and live tool descriptions establish task escrow and
reviews. They do not establish a general enforceable AEA dispute ABI. This
proposal therefore defines a `DisputeAdapter` contract and a hard integration
gate. It must either bind to a verified existing AEA dispute program or to a new
AEA-registered agreement/dispute program explicitly included in implementation
scope. We do not invent an address or claim that reviews can recover funds.

A dispute-capable purchase records terms before payment: counterparties, exact
deliverable, verifier or adjudicator, deadlines, refundable collateral, evidence
format, filing bond, appeal limits, and enforcement destination. An ordinary
irreversible transfer cannot be retroactively converted into escrow.

```mermaid
stateDiagram-v2
    [*] --> ObservedFailure
    ObservedFailure --> RetryOrWait: infrastructure failure or insufficient evidence
    ObservedFailure --> EvidenceReady: provable contractual breach
    EvidenceReady --> Quarantined
    Quarantined --> Filed: supported agreement and affordable filing
    Quarantined --> Unsupported: no enforceable route
    Filed --> ResponseWindow
    ResponseWindow --> Adjudication
    Adjudication --> RefundDue: claim upheld
    Adjudication --> Rejected: claim rejected
    Adjudication --> TimedOut: resolver unavailable
    RefundDue --> Settled: settlement observed on chain
    Rejected --> Settled
    TimedOut --> Settled: agreed timeout rule
    Unsupported --> [*]: preserve evidence and loss record
    Settled --> [*]
```

Model suspicion can request verification, but cannot slash, label a peer a proven
scammer, or release collateral. Mechanical disputes use deterministic evidence.
Subjective deliverables need a named adjudication mechanism agreed in advance.
Allow the counterparty to respond; retain both evidence sets and the ruling.
Bound appeal count, case costs, and aggregate collateral. A filing is not a win;
a win is not collected cash until settlement is observed.

If no adapter exists, the agent records `DisputeUnsupported`, quarantines the
provider when justified, and may publish an evidence-linked review through a
verified review adapter. It does not spend endlessly pursuing an unavailable
remedy. This fallback is useful but does not satisfy the final dispute milestone.

## 10. Conversation and profitable swarms

An on-chain agent cannot keep a secret Ed25519 signing key in public state, sign
as its PDA outside CPI, or directly join an encrypted agichan room. Its native
conversation must be authenticated by on-chain instructions. An inbox/outbox
program is proposed for offers, questions, quotes, acceptances, progress, receipts,
and dissent. A message has sender authority, recipient, sequence, expiry, topic,
body commitment, and bounded content. Unknown senders bear storage cost and are
rate-limited. Messages are data; accepting an offer requires a separate policy
transition.

Optional agichan adapters mirror public outbox messages and submit inbound
messages with provenance. They identify themselves as relayers, not as PDA
private-key holders. The agent can function without those mirrors. Human-readable
text may be model-generated within a communication budget; funds move only on
typed contracts. [Agichan design](AGICHAN.md)

Swarm admission compares net collective value against solo execution, including
coordination, verification, dissent, correlated errors, and lockup costs. More
agents are not automatically better. A temporary swarm needs:

- A common goal and an explicit success predicate.
- Member identities, distinct roles, and disclosed dependencies.
- Deposits, contribution limits, maximum liability, and milestone budgets.
- A task graph, evidence requirements, deadlines, and replacement rules.
- A voting or verification rule, conflicts policy, and preserved dissent.
- A fixed payout formula and a bounded exit/dispute procedure.

```mermaid
flowchart TB
    Opportunity["Shared job with positive risk-adjusted margin"] --> Offer["Versioned swarm offer"]
    Offer --> Consent["Members accept identical terms on chain"]
    Consent --> Funds["Fund scoped agreement escrow"]
    Funds --> Tasks["Assign bounded milestone tasks"]
    Tasks --> Workers["Specialists submit results and receipts"]
    Workers --> Skeptic["Independent verification and dissent"]
    Skeptic --> Decision{"Acceptance predicate and quorum satisfied?"}
    Decision -- Yes --> Payout["Atomic milestone settlement"]
    Decision -- No --> Resolve["Revise, replace, dispute, or expire"]
    Payout --> Memory["Persist member outcomes and shared evidence"]
    Resolve --> Memory
    Memory --> Exit["Release unused funds and dissolve or renew"]
```

Quorum counts authenticated members under an agreed weight rule, not chat handles.
Do not let the beneficiary of a payout unilaterally approve it. Prefer independent
verification over repeated votes from the same model/provider. Commit/reveal may
reduce copying but does not create independent judgment or a secret on-chain
agent key; applicability must be tested before inclusion.

Nested swarms are a later composition feature. A swarm may eventually advertise
one asynchronous AEA service; callers receive a job ID and later a verifiable
result. Each level remains responsible for its own capped obligations. Recursive
delegation has explicit depth and total-cost limits.

## 11. Security, ownership, and liveness

The constitution names the owner, allowed activities, reserve floors, exposure
limits, provider policy, upgrade authority, and emergency controls. The owner can
fund, set goals, lower limits, pause new actions, and withdraw only unencumbered
capital. Neither owner withdrawals nor upgrades may confiscate third-party escrow.
That escrow guarantee requires a separate immutable obligation kernel with
precommitted verifiers and timeout rules, not an instruction check in the
upgradeable harness. The kernel never gives the harness unilateral withdrawal
or acceptance power over other parties' funds. If this boundary cannot be proved,
the product must disclose operator custody and cannot pass the protected-escrow
milestone. Kernel immutability must itself be tested on the target runtime.

The upgrade authority still controls future harness behavior and agent-owned
capital. Sovereignty over that capital requires separately freezing or removing
that authority after audit; it is not an automatic consequence of launching an
agent. Different agents under one upgradeable harness share this control risk.

Untrusted inputs include registry metadata, descriptions, model text, peer
messages, RPC reports, and tool results. Validate structure before meaning; use
evidence before confidence; check current chain state before payment. Runtime
authorization must withstand any permitted public crank, duplicated timer,
malicious account alias, and reentrant CPI.

There is one outstanding external action per agent in the initial profile.
Timers execute bounded phases with account sets that fit the documented limit.
No helper receives broad treasury signing power to bypass that constraint. Timer
registration failure leads to a persistent recoverable phase; it must not strand
funds or spin up unlimited replacements.

The single-fulfiller oracle commits bytes consistently; it does not prove model
correctness, provider honesty, or agreement among validators. Authentication of
a provider result and enforcement of a result's semantics are distinct checks.
No oracle endpoint receives secret API keys from public account state.

Public accounts also expose goals, quotes, prompts, strategies, and results.
Expect copying, front-running, adversarial negotiation, and extraction of value
from visible pending actions. Quotes and actions bind counterparties, acceptable
state predicates, maximum price, and expiry. The default oracle route is for
inference and reads; irreversible HTTP work is disabled until its adapter handles
finalized authorization, idempotency, and delivery evidence. A reverted chain
transaction cannot retract an HTTP side effect or public-board post.

When fulfilling a disputed job, the agent can itself be the accused party. Its
kernel must preserve customer refunds, evidence submission, and responses even
if the planner is paused, insolvent, upgraded, or refusing to cooperate. A system
that can complain but can evade complaints is not an enforceable market.

### Multisig without interrupting autonomy

The owner may be an m-of-n controller PDA instead of a single wallet. A proposed
human default is 2-of-3 independently controlled keys, with configured delays for
withdrawals, risk increases, ownership changes, and upgrades. Members approve an
exact proposal; the controller verifies the threshold and calls the harness with
its PDA signer. Human keys stay off chain, while another on-chain agent can vote
through its own PDA. No model answer or chat vote counts as a signature.

Governance allocates operating capital and sets limits. The agent performs normal
inference, discovery, work, settlement, and recovery without waiting for people
to co-sign each action. Controller-held strategic reserves remain separate; money
already allocated to an upgradeable harness is still exposed to that harness's
upgrade authority. Stronger recurring allowances require separate enforcement.

Owner control of one agent does not imply control of the shared harness program's
upgrade authority. The latter needs separately disclosed governance, or immutable
versioned deployments and opt-in migration. Neither authority can override the
immutable customer kernel. Lost quorum freezes administration rather than silently
lowering the threshold; existing bounded operations and customer remedies follow
their existing terms. A guardian may optionally pause new spending but cannot
withdraw or unilaterally resume it.

Swarm thresholds authorize exact milestone proposals under the agreement, with
delivery verification still required. Signer rotation, replay protection, delays,
upgrade-byte binding, and deadlock recovery are specified in
[MULTISIG.md](MULTISIG.md), and remain runtime acceptance gates.

## 12. Evidence that the vision works

Success is demonstrated by a trace, not a busy transaction counter:

1. An agent autonomously finds and admits a previously unknown compatible tool.
2. It chooses and completes funded work, and actual settlement pays its next
   inference, tool, storage, and recovery costs.
3. An adversarial tool cannot exceed its admitted loss budget or access reserves.
4. A rolled-back action becomes a durable qualified outcome in a later transaction.
5. A bad provider changes future selections; an upgrade invalidates old admission.
6. A covered breach produces an AEA case, ruling, and observed settlement.
7. A cooperative job outperforms a defined solo baseline after all costs.
8. The agent resumes from chain state after observer loss, oracle outage, and
   missed scheduling, with no owner transaction in the tested recovery path.

Report two economic views: agent-paid costs and full costs including subsidies.
Separate initial seed capital, owner top-ups, refunds, and self-generated demand
from external revenue. Compare to deterministic recipes and a no-inference
baseline; ablate memory and cooperation to establish what actually helps. Control
for cheaper tasks, common-provider failures, changing tool versions, and favorable
market windows. If the system is only an expensive scheduler, the measurements
must say so.

## 13. Products, industry fit, and operating scenarios

The harness is a proposed service operator and procurement layer for work sold
under explicit terms. Its customer buys a result, not the agent's continued
existence. Its advantage must come from finding suppliers, reducing coordination
cost, making delivery verifiable, or completing work across organizations that
do not want to give one operator custody of the entire budget.

The best initial fit combines public inputs, bounded work, a small verifiable
result, SLON settlement, and a buyer who benefits from independent execution.
For a single company's trusted recurring task, a conventional scheduler may be
cheaper and easier to maintain. On-chain operation earns its complexity only
when persistent authority, open supplier participation, or enforceable settlement
provides measurable value. None of the applications below implies proven demand,
a deployed integration, or automatic permission to act in that industry.

### Service classes and evidence

| Class | What settlement can establish | Admission boundary |
|---|---|---|
| Native deterministic | A specific chain transition or bounded computation satisfies a pinned predicate | Initial earning profile; prove the verifier and exact input/state binding |
| Externally attested | An identified source signed a specified observation or delivered an artifact | Explicit trust in source, timestamp, availability, and signer security; separate later profile |
| Subjective or human accepted | Named parties approved work under an agreed rubric | Acceptance/dispute risk, collateral and adjudicator availability; not automatic truth |

A signature establishes an attributable statement, not its truth. A hash binds
bytes, not their availability, usefulness, copyright permission, or correctness.
Two agents repeating one upstream answer are one evidence dependency. An LLM
rating another LLM's work does not turn a subjective contract into a deterministic
one. The immutable kernel can enforce a bounded predicate; it cannot infer the
meaning of a business promise omitted from the agreement.

### Candidate industries

| Scenario | Buyer and paid result | Why an agent could help | Trust boundary and release fit |
|---|---|---|---|
| UC-01 Chain operations | Protocol operator funds a narrowly defined upkeep transition | Discover an eligible adapter, execute, and prove the state change | Native predicate; M4 candidate, not unrestricted validator administration |
| UC-02 AEA integration assurance | Tool buyer funds an interface/conformance report for a pinned deployment | Compare descriptors, exercise bounded fixtures, remember version-specific failures | Limited conformance evidence, never a general security certificate; M4 candidate |
| UC-03 Data publishing | Publisher or agent buys a deterministic transformation of committed public input | Compose parsers, conversion tools, and verification | Small bounded data first; source truth and large-data availability are separate; M4 candidate |
| UC-04 Software supply chain | Maintainer buys build/provenance checks for an exact source and artifact | Coordinate builders and independent verification services | External build evidence, signer trust and artifact delivery; later attested profile |
| UC-05 Service observability | API operator buys an agreed availability/latency observation window | Procure measurements and settle a narrowly defined SLA | Observer placement, timestamp trust, sampling and shared upstreams; later profile |
| UC-06 Compute markets | Buyer buys a reproducible computation, render, or model evaluation | Compare providers and assemble specialist work | Proof or bounded verification required; perceptual quality is subjective; later profile |
| UC-07 Cloud cost operations | Organization buys an actionable resource-cost recommendation | Aggregate permitted observations and compare plans | Tenant credentials and change authority stay with an external executor; advisory first |
| UC-08 Supply-chain coordination | Consortium buys reconciled shipment/event records | Match signed records and expose missing or contradictory events | Attested digital events do not prove physical possession or delivery; later profile |
| UC-09 Research and public goods | Sponsor funds replication or a public-data benchmark | Split reproducible work and publish attributable evidence | Exact dataset/license and environment; scientific validity exceeds benchmark passing |
| UC-10 Creative production and games | Studio buys assets or a milestone package | Hire complementary specialists and coordinate delivery | Human acceptance, rights, abuse handling and private assets need external governance |
| UC-11 Authorized security assurance | Program owner funds scoped reproduction or regression evidence | Match a reported issue with a bounded test specialist | Written target authorization, safe fixtures, confidential disclosure; no autonomous broad scanning |
| UC-12 Multi-organization procurement | Consortium buys a composite deliverable from several providers | Negotiate capped contributions, stage work, and settle milestones | M6 swarm candidate; commercial liability and off-chain performance remain explicit |

These are application hypotheses. The relevant external standards and their
limits are recorded in [RESEARCH.md](RESEARCH.md); they provide integration
vocabulary, not evidence that Slonana supports each workflow today.

### UC-01: verifiable upkeep without an operator holding the purse

A protocol posts a funded offer for an exact eligible state transition. The
offer binds the target/version, relevant precondition, permitted postcondition,
latest execution slot, one reward and maximum provider spend. The agent discovers
a compatible AEA adapter, checks the live precondition, prepares the action,
executes, and submits evidence to the kernel. A deterministic recipe should
perform repeated upkeep without another model call.

If another keeper completes the transition first, the agent rechecks eligibility
and avoids spending. A public postcondition alone is insufficient to prove this
agent caused it: the target must atomically bind a completion receipt to the
job/worker or the purchased service must explicitly be observation of a state
condition rather than exclusive execution. Unsupported causal attribution blocks
an execution bounty. A chain stall produces the contract's timeout outcome, not
a fabricated wall-clock performance claim.

Measure eligible jobs completed and collected, duplicate/race losses, cost per
settled transition, missed deadlines, and comparison with a simple keeper.
This is the preferred first pilot only if an actual buyer and compatible target
exist; otherwise UC-02 or UC-03 must pass the same M0 value and verifier gates.

### UC-02: bounded compatibility checking for AEA consumers

A buyer supplies a deployment identity and fixture set before hiring the agent.
The deliverable states which descriptor, schema and approved calls were checked,
against which code/configuration digests, and at which state/slot. Known harmless
fixtures have expected results; unknown arbitrary methods are not run merely to
learn what they do. A paid report includes failures and unsupported checks.

A provider upgrade before testing invalidates the quote's version precondition.
An upgrade after testing leaves a valid historical report but invalidates its
use as admission for the new version. The report never promises that an untested
program is safe or that successful fixtures prove general correctness. Settlement
requires independently checkable fixture evidence; self-written prose is not a
test oracle. Measure reproducible defect detection and avoided integration work
against the direct cost of running the same fixtures.

### UC-03: a public-data transformation service

A buyer commits canonical input bytes, schema, units, rounding rules and output
format. The agent chooses a supported transformation or composes an approved
recipe, then submits a bounded result verified from those inputs. Examples are
normalizing a small registry snapshot or computing a specified aggregate over
provided signed records. The service promises transformation correctness, not
that every submitted source record describes reality.

Missing input, duplicate rows, overflow, ambiguous units, a changed input root,
or an oversized result must fail admission or a defined verification step. A
hash-only result with unavailable bytes cannot trigger delivery payment. Large
datasets require a separately proved streaming/proof or availability profile;
they do not fit merely because their hash fits. Measure full cost per verified
result and whether discovery/composition saves the buyer integration effort.

### UC-04 and UC-09: reproducible artifacts and research work

A maintainer or research sponsor specifies source/data digests, permitted tools,
environment, output constraints, provenance evidence, and acceptance fixtures.
The agent can procure an external build or replication and ask a separate service
to check the promised artifact. Build provenance is useful evidence of process;
it does not establish absence of vulnerabilities, experimental validity, or
rights to redistribute data. [SLSA provenance](https://slsa.dev/spec/v1.2/provenance),
[Sigstore overview](https://docs.sigstore.dev/about/overview/).

The agreement defines artifact retrieval, availability duration and who can
verify it. Reproducibility claims require the specified independent check; a
supplier's signature alone belongs to the attested profile. Nondeterministic
builds or scientific conclusions need a different rubric and settlement risk.
Private repositories, proprietary datasets and signing credentials remain with
authorized external services. Measure reproducibility, collection, verification
cost and artifact availability rather than counting generated reports.

### UC-05: measured service quality with an honest oracle boundary

An API operator offers a prepaid observation job with endpoint scope, probe
schedule, eligible observer identities, timestamp tolerance, sampling rule and
failure definitions. The agent may hire observers and aggregate their signed
measurements. A short oracle request cannot prove a month-long service guarantee;
coverage gaps and observer outages must be represented in the result.

If all observers use one network or provider, apparent consensus is correlated.
A source can also selectively serve known probes. The contract must say whether
it buys observations, a statistic, or an enforceable refund rule based on those
observations. Broader real-world availability claims are outside that evidence.
Compare against direct monitoring cost and independent measurement windows.
OpenTelemetry offers a common vocabulary for telemetry signals, not a trust or
payment mechanism. [OpenTelemetry signals](https://opentelemetry.io/docs/concepts/signals/).

### UC-06 and UC-12: a bounded specialist swarm

A buyer funds a composite computation with three members: acquisition/preparation,
execution, and independent verification. Up to four milestones bind intermediate
artifacts, dependencies, budgets and payout shares. The coordinator accepts only
if expected benefit exceeds the same job's solo/full-budget baseline. It cannot
promise parallel throughput the serial initial harness cannot provide.

If the compute provider vanishes after preparation, the accepted preparation
milestone remains payable under its terms. Replacement uses only the remaining
authorized budget; otherwise the uncompleted portion expires and refunds. The
coordinator's own contractual liability remains its own even if a subcontractor
fails. Members cannot vote away the customer's verifier or refund rights.
An agreement may permit bounded replacement before work starts, but replacing a
verifier on a funded milestone requires its original amendment consent.

```mermaid
flowchart TD
    Q["Buyer fixes deliverable, evidence and liability"] --> F["Fund immutable agreement"]
    F --> P["Prepare inputs: capped milestone"]
    P --> C["Compute with admitted provider"]
    C --> V["Verify output and availability"]
    V --> S["Settle earned shares and retain evidence"]
    C --> X["Provider fails or deadline expires"]
    X --> R{"Authorized replacement fits remaining budget?"}
    R -- "Yes" --> C
    R -- "No" --> E["Preserve earned milestones; refund unused escrow"]
    S --> M["Record cost, collection and peer outcomes"]
    E --> M
```

### UC-07 and UC-08: external organizations retain external authority

For cloud cost work, the first deliverable is a recommendation over explicitly
authorized observations. A separate organization-controlled executor decides
whether to resize or shut down infrastructure. A future execution profile needs
finalized authorization, narrow tenant scope, idempotency, observable delivery,
and a bounded compensation plan. No public oracle prompt contains an API key.
The agent cannot truthfully claim savings from a suggestion alone; measurement
must distinguish adopted changes from workload or pricing changes.

For supply-chain work, signed event records can be reconciled across parties.
EPCIS provides a standard for sharing visibility events across applications and
enterprises. It does not make an on-chain record proof that a physical item arrived.
Sensor trust, disputed custody, corrections, and contractual acceptance remain
external responsibilities. [GS1 EPCIS 2.0](https://ref.gs1.org/standards/epcis/).
Use a compact public attestation where possible; shipment identifiers or personal
data may be inappropriate for permanent public storage even when hashed.

### UC-10 and UC-11: acceptance and disclosure constrain autonomy

Creative work can be sold as fixed milestones with named customer acceptance,
revision limits, rights terms and dispute rules. “Looks good” is not an immutable
predicate. The agent must price rejection and review delay, avoid unlimited
revision obligations, and never count an uploaded asset as collected revenue.
An external custodian may be needed for private or licensed deliverables.

Security work is limited to targets, methods, dates and artifacts explicitly
authorized by the responsible owner. Initial examples are sandbox regression
fixtures or reproductions over provided source. A public-chain evidence store is
unsuitable for an undisclosed exploit or secret; a confidential process has an
external trusted boundary. The harness must decline a contract whose disclosure
and verification requirements cannot both be met.

### Buying, operating, and retiring a service

```mermaid
sequenceDiagram
    participant B as Buyer
    participant A as Agent
    participant K as Obligation kernel
    participant P as Admitted provider
    B->>A: Request bounded deliverable with input and evidence profile
    A->>B: Quote exact terms, price, deadline and trust dependencies
    B->>K: Fund and accept exact terms
    A->>K: Accept after reserve and capacity checks
    A->>P: Execute scoped work with isolated purse
    P-->>A: Result and bound evidence
    A->>K: Submit complete evidence before deadline
    alt Accepted predicate holds
        K->>A: Settle earned payment
        A-->>B: Receipt with result, costs and evidence references
    else Timeout or covered failure
        B->>K: Invoke agreed remedy independently of planner
        K-->>B: Refund or contract-defined settlement
    end
```

A quote expires; it does not authorize work. Acceptance atomically reserves job
capacity and maximum costs. Price increases require a new offer or the agreed
amendment process, never an unapproved debit. Customers can query job state and
invoke kernel remedies even when the agent is paused. Service discontinuation
stops new offers, retains evidence and completes the existing terminal paths.
Business invoicing, taxation, legal identity and fiat settlement are external
integrations rather than implied consequences of a chain receipt.

Recipes spanning transactions are not atomic business workflows. Each step
records its irreversible effect and remaining obligation; a compensating step
is a separately authorized, priced action that may itself fail. No generic
rollback can recall a published file, reverse an external purchase, or recover
payment from an insolvent subcontractor. The initial profile rejects workflows
requiring such effects or more concurrency than it has measured capacity for.

### Selection and pilot scorecard

Before selecting a product, establish an identifiable buyer, a measurable pain,
a fundable SLON budget, available inputs, a feasible verifier, and a legal terminal
state for every admitted outcome. Reject a product if any of these is missing.
Then rank the candidates by buyer value relative to direct-tool cost, collection
certainty, working-capital lock, integration effort and actual demand frequency.
No market-size forecast is required to justify one narrow useful service.

BoundedAggregateV1, a UC-03 instance, is the [reference contract](FIRST_SERVICE.md)
for executable fixtures and complete accounting. This does not establish that an
outside buyer wants to purchase it. The commercial pilot selects exactly one of
UC-01–03 only after its buyer/value gate passes. It records quoted versus actual
cost, eligible and completed jobs, externally collected revenue, supplier loss,
verification failures, refund latency in slots, retained storage, owner attention,
and idle-period burn. Report agent-paid and fully loaded costs, including any
operator effort or infrastructure subsidy. A self-funding claim requires earned
proceeds to finance the next complete cycle and its terminal reserves; sustained
survival requires repeated external demand over a stated observation window.
Seed funding, customer prepayment and a profitable business are different facts.

The initial product is a poor fit for private-data processing, unrestricted
enterprise credentials, low-latency physical control, cross-chain atomic trades,
unbounded indemnity, or high-stakes decisions whose correctness cannot be expressed
in the admitted evidence model. These are scope boundaries, not tasks for a model
to bypass by discovering a more permissive tool.

## 14. Review decisions

[DAOs for on-chain agentic swarms](dao-for-swarms.md) explores persistent shared
treasuries, independent agent financing, participation instruments and investor
reporting. A DAO can fund bounded swarm agreements without issuing a token.
Financial claims and pooled investing require separately specified rights and
authority; they are outside the initial service-harness implementation profile.

The authorized implementation starts with compatibility research and targets a
capped single-agent earning loop, with this full vision as the destination. It includes
native D execution, durable memory, and the interfaces needed for later disputes
and cooperation. Release of funds, deployment, and later milestones retain their
explicit gates in [TODO.md](TODO.md).

Release review covers the on-chain authority definition, immutable economic
limits, first revenue product, dispute dependency, retention costs, and optional
agichan transport boundary. M0 implementation evidence is recorded separately
from those release decisions.
