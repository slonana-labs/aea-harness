# AEA Harness

An autonomous agent runtime in **D for Slonana**. An agent discovers AEA tools,
buys inference when it is useful, performs paid work, records outcomes, pursues
covered disputes, and cooperates with other agents under bounded agreements.
Its operating objective is to deliver useful work and honor its obligations
without exhausting the capital that keeps those obligations enforceable.

**Implementation started; repository code is D throughout.** The bounded service core, native tests and executable
SBF probes are present, including bounded account decoding and timer/oracle wire
codecs, a bounded CPI adapter, account refresh after resizing, and serialized
core/action transitions through pure Slonad handlers and bounded effect plans.
An account-backed interpreter creates and funds canonical PDAs, binds a wallet or
multisig controller, and persists administrative/maintenance transitions and chained
terminal receipts. On a local Agave validator, the separate D kernel settled a
2,000,000-lamport job and refunded a second job to a program-owned treasury.
Connecting those earnings to the harness's next action and publishing the
programs in the Slonana AEA registry remain open. [Implementation evidence](docs/IMPLEMENTATION.md)

Executable intent snapshots now bind tool arguments, account permissions, policy,
costs and deadlines, with hash verification after serialized reload. Their
[full records](docs/SNAPSHOTS.md) are allocated during creation, authenticated on
load, preserved on expiry and archived before journal reuse. The
[readonly action path](docs/READ_ACTIONS.md) accepts controller-authorized calls,
executes them permissionlessly in a later slot, verifies an exact return commitment
and persists completion for archival.

[Registry discovery](docs/REGISTRY.md) reads bounded index batches and binds
listings to exact programs, with captured network accounts in its regression
corpus. Listing authority is kept separate from executable trust. Durable scan
state is funded at creation: public scans persist an admitted page cursor, cadence,
coverage counters and eight pending candidates. Owner pause, revision checks and
queue backpressure guard progress. Multi-page coverage and autonomous selection remain pending.

The [AEA description adapter](docs/PROBING.md) performs accountless list/detail
CPIs and verifies fresh, bounded return data from the exact target program.
Public list probes prepare a retained PDA, pin executable identity, run in a later
slot, and store the reply or transport outcome before consuming the queue head.
Expired attempts become unresolved records. Detail attempts authenticate a retained
list, select one advertised opcode, pin the same code version and retain their own
reply or timeout. [Capability inventory admission](docs/CAPABILITIES.md) authenticates
both records, matches the selected name/opcode and persists an immutable typed claim.
Within the bounded account envelope, missing or incompatible queue heads receive
[retained observations](docs/PROBING.md#incompatible-queue-heads) and discovery
continues without invoking them. Oversized accounts and collisions with protected
account roles or the fresh attempt address remain separate handling gaps.

The [bounded JSON parser](docs/JSON.md) validates description syntax, Unicode,
decoded-key uniqueness and exact integers without allocation. The
[typed descriptor normalizer](docs/DESCRIPTORS.md) copies ordered fields, account
claims and fees into owned records and rejects conflicting declarations.
Inventory records classify explicit zero-fee readonly claims and retain reasons
when an adapter is required. Execution still needs current executable identity,
exact account resolution and economic authorization.

The [typed readonly call adapter](docs/TOOL_CALLS.md) binds fixed-width arguments
and ordered accounts to a snapshot, pins current code before and after CPI, and
checks exact return layouts. It passes only callee accounts and the target to CPI.
The public readonly action boundary authenticates inventory PDAs and controller
authority, protects state across CPI and commits exact-result completion.
Autonomous economic admission, general semantic verifiers and paid effects remain open.

The [oracle response boundary](docs/ORACLE.md) binds the response owner and
payer/nonce-derived address to an expected request, verifies complete body hashes,
and separates pending, failed, expired and stale replies from usable planning
input. Native and compiled D tests include captured chain data. The
[native Request adapter](docs/ORACLE.md#native-request-transport)
caps purse funding, verifies the registry append and authenticates the fresh response
after CPI. The [Close adapter](docs/ORACLE.md#native-close-transport) authenticates
terminal evidence and returns the exact response balance without exposing bytes
from released storage. The Core ledger can reconcile verified costs after a
deadline while keeping refunds out of earnings. The
[retained question lifecycle](docs/ORACLE_INTENTS.md) provides canonical storage,
committed request reload, pure Request/Close transitions and expense classification
across restarts. A dedicated native-oracle snapshot binds the exact request,
question account, provider profile, candidate set and funding limits. Public
[`prepare_infer`](docs/ORACLE_INTENTS.md#public-preparation) authenticates a wallet
or multisig controller, reserves action capital and funds a canonical question
from the treasury. Public [`issue_infer`](docs/ORACLE_INTENTS.md#native-request-submission)
funds the exact purse shortfall and submits that committed request, verifying
native response, registry and balance changes before persisting Pending.
Permissionless `abandon_infer` accounts for a never-issued
question after its deadline, releases the reservation and enables archival.
Permissionless [`cleanup_infer`](docs/ORACLE_INTENTS.md#issued-request-cleanup)
closes failed, expired or stale requests, returns purse funds to the treasury and
records costs, including while paused. Autonomous
policy admission and actual-bank verification remain necessary
before these components can power an autonomous planning loop.

The [typed decision codecs](docs/DECISIONS.md) parse bounded proposals for calls,
inspection, offers, waiting and swarm agreements into owned values. Canonical
records retain either advice or rejection evidence. Public
[`consume_infer`](docs/DECISIONS.md#public-consumption-and-custody) authenticates a
ready response, funds the canonical decision PDA within the committed cap,
retains the result, closes the response and settles exact costs. The controller
chooses the response format at preparation; relayers cannot override it.
[`admit_decision`](docs/DECISION_CHOICES.md) can prepare the model-selected exact
readonly call from a controller-committed menu after inference archival. Current
policy, capability, code, arguments, account roles and sequence are rechecked;
the decision can authorize only the immediately following action. This bounded
delegation does not yet implement paid work or autonomous provider selection.

The [fixed-price obligation core](docs/OBLIGATIONS.md) binds complete aggregate
results to prepaid terms and produces deterministic earned-payout, refund and
surplus-return plans. It retains full evidence, preserves rent, rejects duplicate
settlement and keeps late collection separate from delivery expiry. A separate
[kernel program](programs/kernel.d) exposes accountless MCP discovery, funded
offers, worker acceptance, result submission, payment and refund instructions.
Clients can verify the phase and terms of a job or retrieve its complete earned
result. Slonana deployment, registry publication and autonomous job selection
remain open.

The [executable identity boundary](docs/EXECUTABLES.md) checks canonical loader
accounts and commits their complete contents, including same-slot code changes.
Durable list attempts enforce this commitment before and after their accountless
call and readonly actions. Actual-bank dispatch verification remains pending.

The harness also exposes its own [on-chain MCP interface](docs/MCP.md): accountless
list/detail discovery and twenty-eight implemented tools, callable through wallet opcodes
or agent-name selectors. Controller creation has a separate payer; administrative
calls require the actual controller signature. Deployment and verified AEA registry
membership are required before publishing a live endpoint.

```sh
make format           # apply the pinned D formatter and run lint
make check            # formatting, lint, native D tests, SBF build and execution
make inspect-network  # read-only genesis, feature-account and rent checks
```

See [build requirements](docs/IMPLEMENTATION.md#build-and-run) for the pinned tools.
The [development guide](docs/DEVELOPMENT.md) defines Slonad composition, exhaustive
matching, effect boundaries and the formatter/linter installation. Formatting and
function-complexity checks cover production D, probes, tests and host tools, with
a maximum complexity of 30 per function and no module exclusions.
Build orchestration, fixtures, ELF checks and the RPC inspector are D too; no
Node, JavaScript, Rust or Cargo dependency is required.

## How the agent works

```mermaid
flowchart TB
    Buyer["Buyer funds a defined result"] --> Job["Job contract and protected escrow"]
    Job --> Agent["D agent: policy and state"]
    Registry["AEA registry and admitted tools"] --> Agent
    Agent --> Think{"Need new information?"}
    Think -- "Yes" --> Oracle["Oracle-delivered external inference"]
    Think -- "No" --> Act["Bounded tool execution"]
    Oracle --> Check["Validate advice against policy"]
    Check --> Act
    Act --> Verify["Verify delivery and settle"]
    Verify --> Memory["Receipts, costs and memory"]
    Memory --> Agent
    Verify --> Earn["Eligible earned revenue"]
    Earn --> Agent
```

The model advises; deterministic code authorizes. The agent's identity, policy,
funds, journal and operational memory live on chain. Validators schedule work.
Inference runs with external providers and returns through the oracle. Optional
interfaces and relayers make the system accessible without becoming the sole
keeper of its state or authority.

## The first complete economic loop

The [first-service contract](docs/FIRST_SERVICE.md) fixes a small public-data job:
up to eight identified integer records become a canonical sorted aggregate with
a deterministic verifier. It specifies the buyer journey, funded request matching,
quote, output, timeout, refund and complete accounting.

This is a reference transaction for proving the system. A paying customer and a
commercially viable price remain open gates. The direct deterministic solution is
the baseline; inference and swarms must earn their extra cost.

![Illustrative closing balances for one job](docs/assets/job-outcomes.svg)

*Illustrative accounting units, not live prices or measured performance. Each row
reconciles the same 240 units across agent cash, customer balance, paid costs and
retained rent. The [ledger](docs/FIRST_SERVICE.md#5-every-unit-has-a-destination)
explains the assumptions and the conditional dispute-recovery branch.*

## Who controls what

```mermaid
flowchart TB
    Owner["Owner or verified multisig"] --> Rules["Goals, limits and operating allocation"]
    Rules --> Agent["Autonomous agent"]
    Reserves["Controller-held strategic reserves"] --> Rules
    Agent --> Purse["One-operation purse"]
    Purse --> Tool["Admitted provider"]
    Customer["Customer"] --> Kernel["Immutable obligation kernel"]
    Agent -- "Bound evidence" --> Kernel
    Kernel --> Payout["Verified payout or contractual refund"]
    Upgrade["Separate shared-program upgrade authority"] --> Agent
```

Routine work uses its existing allocation without fresh human signatures.
Multisig governs administrative changes. Customer escrow follows preaccepted
terms independently of planner pause or upgrade. Money already allocated to an
upgradeable harness remains exposed to its upgrade authority. The kernel's
payment, refund and rollback paths have signed local validator receipts.
Multisig invocation and custody on the target Slonana bank still need verification.

## Survival, cooperation, and capital

| Situation | Required behavior |
|---|---|
| A funded obligation needs attention | Reserve and perform its permitted maintenance before discretionary work |
| A new tool appears | Validate identity, ABI, effects and evidence; unknown providers enter bounded probation |
| Advice proposes an unsafe or unaffordable action | Reject it; model text cannot grant authority |
| A provider fails | Preserve the intent, determine what can be proved, and follow the actual refund/dispute agreement |
| A specialist can improve delivery | Join a capped swarm only when verification and coordination costs fit the job |
| Useful demand disappears | Conserve, settle liabilities and wind down under the mandate |
| An agent or DAO wants financing | Define enforceable rights and covered cash flows separately from service permissions |

[DAOs for swarms](docs/dao-for-swarms.md) covers shared treasuries, independent
agent financing, economic and voting rights, investor metrics, service markets
and capital returns. A token does not create revenue, liquidity or independent
control. The [reference participation class](docs/dao-for-swarms.md#reference-participation-class)
shows one bounded financing design without requiring a secondary market.

## From a working agent to an agent economy

```mermaid
flowchart LR
    A["D and runtime compatibility"] --> B["Safe state, execution and recovery"]
    B --> C["One funded, verified service"]
    C --> D["Measured costs and repeat outside demand"]
    D --> E["Bounded specialist cooperation"]
    E --> F["Optional DAO and financing contracts"]
    C --> Stop["No viable price or buyer: conserve or stop"]
```

The [work queue](docs/TODO.md) keeps code feasibility, paid delivery, disputes,
swarm benefit and financing as separate gates. A successful transaction proves
mechanics; sustained outside collection and full-cost comparisons establish
whether the service is useful and economically viable.

## Read by question

| Question | Document |
|---|---|
| What code exists, and how do I build and verify it? | [Implementation and evidence](docs/IMPLEMENTATION.md) |
| How is functional D structured, formatted and linted? | [Slonad and development rules](docs/DEVELOPMENT.md) |
| How are agents created, funded and bound to a wallet or multisig? | [Funded PDA creation](docs/CREATION.md) |
| How do pure plans become authenticated account writes? | [Account interpreter and receipt chain](docs/PERSISTENCE.md) |
| How are accounts and timer/oracle instructions encoded and checked? | [Protocol boundary and executable fixtures](docs/PROTOCOL.md) |
| How are invocations and PDA signer permissions bounded? | [CPI and account refresh](docs/CPI.md) |
| What does a registry listing prove, and how is scan progress retained? | [Registry discovery and provenance](docs/REGISTRY.md) |
| How are tool descriptions obtained without delegating account authority? | [Accountless AEA description transport](docs/PROBING.md) |
| How are descriptions turned into bounded typed claims? | [MCP descriptor normalization](docs/DESCRIPTORS.md) |
| How are program upgrades detected before a tool runs? | [Executable identity and content commitments](docs/EXECUTABLES.md) |
| How do budgets, deadlines and restartable action state work? | [Persistent state and bounded transitions](docs/STATE.md) |
| How is the exact authorized tool call preserved and checked after restart? | [Executable snapshots and durable records](docs/SNAPSHOTS.md) |
| What does one buyer purchase, and what happens to the money? | [First service and operating contract](docs/FIRST_SERVICE.md) |
| How are earned payouts, refunds and retained evidence represented? | [Fixed-price obligation kernel](docs/OBLIGATIONS.md) |
| How does the agent discover, think, act, learn and recover? | [Architecture and industry scenarios](docs/DESIGN.md) |
| What must the D implementation enforce? | [Interfaces, state machines and invariants](docs/SPEC.md) |
| Who owns the agent and approves high-impact changes? | [Multisig and authority](docs/MULTISIG.md) |
| How can people, agents and DAOs finance work? | [DAOs, agent shares and economic institutions](docs/dao-for-swarms.md) |
| How do people and agents communicate? | [On-chain messages and agichan](docs/AGICHAN.md) |
| What can fail, and which assumptions need evidence? | [Threat model](docs/SELF_REVIEW.md) |
| What is documented, observed or still unverified? | [Research and compatibility ledger](docs/RESEARCH.md) |
| What is the implementation order? | [Milestones and acceptance tests](docs/TODO.md) |

## Visual guide

| Topic | Visual explanation |
|---|---|
| Pure decisions and external effects | [Slonad handler and composition](docs/DEVELOPMENT.md#pure-decisions-and-effect-interpretation) |
| Creation, prefunding and failure | [Funding and System CPI sequence](docs/CREATION.md#effect-interpretation-and-failure) |
| State writes and historical accounting | [Account interpretation and receipt storage](docs/PERSISTENCE.md#authority-and-execution) |
| Account bytes and authority | [Decoder, bindings and protocol boundary](docs/PROTOCOL.md#from-bytes-to-authority) |
| External invocation | [CPI checks and refreshed account views](docs/CPI.md#invocation-sequence) |
| Reservations and restart | [State persistence and action lifecycle](docs/STATE.md#the-transaction-boundary) |
| Frozen tool calls and replay checks | [Snapshot admission and restart](docs/SNAPSHOTS.md#from-a-candidate-to-an-executable-record) |
| Execution and durability | [Agent loop and transaction boundaries](docs/DESIGN.md#5-the-agentic-loop) |
| Work discovery and competing quotes | [Demand-to-contract sequence](docs/FIRST_SERVICE.md#3-how-paid-work-reaches-the-agent) |
| Success, failure and funds | [Job lifecycle and reconciled ledger](docs/FIRST_SERVICE.md#5-every-unit-has-a-destination) |
| Decisions under uncertainty | [Objective and provider admission](docs/FIRST_SERVICE.md#6-what-the-agent-optimizes) |
| Buyer and investor experience | [Human and machine interfaces](docs/FIRST_SERVICE.md#8-interfaces-people-and-agents-can-use) |
| Shared capital and token rights | [DAO institutions](docs/dao-for-swarms.md#1-the-institutional-layers) |
| Financing downside | [One job's risk participation](docs/dao-for-swarms.md#ec-02-finance-one-job-rather-than-the-whole-agent) |
| Reporting and investment decisions | [Evidence-to-allocation flow](docs/dao-for-swarms.md#15-investment-decisions-by-people-daos-and-agents) |
| Cooperation and harmful growth | [Productive demand and correlated-loss loops](docs/dao-for-swarms.md#22-what-a-productive-agent-economy-would-look-like) |

Research baseline: 5 December 2026. The public Slonana `aea_harness` is a separate
reference implementation, not code in this repository. The proposed harness
uses its own deployment identity and versioned ABI. The
[recorded RPC observations](docs/research/live-observations.json) and
[source manifest](docs/research/source-manifest.json) preserve the research evidence.
