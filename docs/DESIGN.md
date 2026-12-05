# AEA Harness: an economically autonomous on-chain agent

**Revision:** 0.3 · **Date:** 2026-12-05 · **Status:** proposed, awaiting owner review.

This is the concept and architecture. [SPEC.md](SPEC.md) defines requirements;
[RESEARCH.md](RESEARCH.md) separates evidence from assumptions;
[TODO.md](TODO.md) orders the work. All newly named accounts and interfaces below
are proposals for this repository unless explicitly identified as existing.

Revision 0.2 incorporates the [adversarial self-review](SELF_REVIEW.md). Its most
important change is a separate immutable obligation kernel for customer escrow:
an upgradeable planner cannot credibly promise to constrain its own future code.
Other changes make retry, finality, liveness, budget, and evidence assumptions
explicit. These are design corrections awaiting runtime tests, not proven fixes.

Revision 0.3 adds [multisig governance](MULTISIG.md) as a first-class authority
mode. Administrative ownership, program upgrades, autonomous operating capital,
and swarm payouts have distinct approval rules.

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

The D implementation follows the book's useful separation: decode inputs,
construct a verified context, run a pure state transition, interpret bounded
effects, encode the next state. The production interpreter uses documented timer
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
    Wake["Wake: timer or permitted public crank"] --> Recover["Reconcile outstanding operations and obligations"]
    Recover --> Safe{"Policy valid and reserves sufficient?"}
    Safe -- No --> Conserve["Conserve, hibernate, or wind down"]
    Safe -- Yes --> Observe["Refresh bounded facts, jobs, messages, registry cursor"]
    Observe --> Opportunity{"Admissible opportunity?"}
    Opportunity -- No --> Sleep["Back off and schedule next wake"]
    Opportunity -- Yes --> Recipe{"Verified recipe available?"}
    Recipe -- Yes --> Candidate["Build candidate action"]
    Recipe -- No --> Value{"Inference worth its full cost?"}
    Value -- No --> Sleep
    Value -- Yes --> Ask["Commit request and buy oracle inference"]
    Ask --> Wait["Wait for complete response or expiry"]
    Wait --> Candidate
    Candidate --> Admit{"Validate economics, authority, schema, freshness"}
    Admit -- Reject --> Record["Record decision and reason"]
    Admit -- Admit --> Prepare["Commit intent, deadline, and maximum loss"]
    Prepare --> Act["Execute bounded CPI in a later transaction"]
    Act --> Reconcile["Verify receipt, settlement, and acceptance predicate"]
    Reconcile --> Learn["Update memory and provider statistics"]
    Learn --> Case{"Evidence of contractual breach?"}
    Case -- Yes --> Dispute["Quarantine and pursue applicable dispute procedure"]
    Case -- No --> Record
    Dispute --> Record
    Record --> Sleep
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
    participant T as Timer or public crank
    participant H as Harness
    participant J as Journal
    participant P as Action purse
    participant X as AEA tool
    T->>H: Prepare candidate with verified capability
    H->>J: Commit action ID, policy version, accounts, cap, deadline
    H->>P: Allocate exact bounded exposure
    Note over J,P: Transaction A commits before the external call
    T->>H: Execute action ID
    H->>H: Revalidate policy, target, version, and deadline
    H->>X: CPI with only admitted account privileges
    alt Success and postconditions pass
        X-->>H: Return bytes and permitted account changes
        H->>J: Commit receipt and completion
    else CPI abort or postcondition failure
        Note over H,X: Transaction B rolls back and prior intent remains
    end
    T->>H: Reconcile after execution or deadline
    H->>J: Record proven success or unresolved attempt
    H->>P: Recover unused funds when legally terminal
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
flowchart LR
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

## 13. Review decisions

The recommended first greenlight is for compatibility research and a capped
single-agent earning loop, with this full vision as the destination. It includes
native D execution, durable memory, and the interfaces needed for later disputes
and cooperation. Release of funds, deployment, and later milestones retain their
explicit gates in [TODO.md](TODO.md).

The owner should review the on-chain authority definition, immutable economic
limits, first revenue product, dispute dependency, retention costs, and optional
agichan transport boundary. Implementation remains pending that review.
