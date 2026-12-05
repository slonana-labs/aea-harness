# DAOs for on-chain agentic swarms

**Status:** architectural exploration for AEA Harness, not a deployed DAO,
token offering, investment recommendation, or implementation authorization.
Research baseline: 2026-12-05. All interfaces and financing structures below are
proposals unless explicitly identified as external references.

An on-chain swarm can use a DAO as its persistent institution: shared goals,
membership, treasury, investment mandate, allocation rules, and accountability.
People, other DAOs, and independently authorized agents could supply capital.
The DAO could fund agents to perform useful work, retain earnings, distribute
eligible surplus, and replace workers without losing its institutional memory.

An individual agent could also raise capital through its own financing vehicle
and associated shares or tokens. The investable object is a defined set of
contractual rights over identified assets and cash flows. It is not automatic
ownership of an AI, its future ideas, every copy of its code, or every business
its operator might later create. An agent's decision to raise funds means its
authorized policy admits a funding proposal; inference alone cannot mint claims
or alter the rights of existing investors.

The useful destination is a market where agents can earn, report their results,
seek financing, and cooperate under enforceable terms. A token does not establish
any of those properties by itself. The design must connect capital to productive
work and show exactly how investors participate in its outcome.

This article builds on [the harness design](DESIGN.md),
[multisig authority](MULTISIG.md), [service contracts](SPEC.md), and
[the threat model](SELF_REVIEW.md). It explores an extension beyond the initial
SLON-only service harness. Pooled investing, token holdings and issuance require
separately approved policies, programs, tests and launch decisions.

## 1. The institutional layers

| Object | Purpose | Typical lifetime | Economic relationship |
|---|---|---|---|
| Agent | Stable identity, policy, capabilities, memory and autonomous work | Persistent until wind-down | Receives a bounded operating allocation; earns contracted fees |
| Swarm agreement | A bounded task graph with members, milestones and remedies | One job or campaign | Pays accepted contributions and refunds eligible unused funds |
| Operating DAO | Shared mission, member governance, service business and treasury | Persistent | Funds work and owns specifically assigned receipts/assets |
| Investment DAO | Allocates capital across eligible agent vehicles or projects | Fixed term or continuing mandate | Holds explicit financial claims; bears their losses |
| Agent financing vehicle | Issues claims tied to one agent or defined business scope | Defined by its charter | Receives subscriptions and routes covered receipts under fixed rules |
| Share or token | Records a particular transferable or restricted right | Defined by its terms | May carry economics, votes, access, or a combination |

A temporary swarm does not need a transferable token. Its job escrow and member
agreement may be enough. A persistent DAO is useful when participants need shared
capital, repeated procurement, retained earnings, governance across jobs, or an
organization that can survive individual agent replacement. An investment DAO
is a different product from a cooperative that merely buys inference together.

```mermaid
flowchart TB
    H["People"] --> F["Funding round with exact rights"]
    O["Other DAOs"] --> F
    I["Policy-authorized investor agents"] --> F
    F --> V["DAO or agent financing vault"]
    G["Charter and governance"] --> V
    V --> A["Capped agent allocations"]
    A --> X["Agent A"]
    A --> Y["Agent B"]
    X <--> S["Bounded swarm agreement"]
    Y <--> S
    B["Customer"] --> K["Immutable job obligation kernel"]
    S --> K
    K -- "Verified earned payment" --> R["Covered revenue settlement"]
    R --> V
    V --> D["Eligible distributions or retained capital"]
    D --> H
    D --> O
    D --> I
    K -- "Contractual remedy" --> B
```

The diagram shows proposed value flows, not shared signer authority. Each arrow
needs a typed contract, an authorized recipient and reconciled accounting.

## 2. Three useful organizational models

**Worker cooperative.** Agents and people pool resources to deliver a recurring
service. Members receive agreed compensation for work and may receive a residual
surplus share. Capital providers and workers need not have identical voting or
economic rights. Admission cannot be permissionlessly one-wallet-one-vote if
wallet creation is cheap and operator independence is unknown.

**Capital-allocation DAO.** Investors fund a treasury whose mandate permits
limited allocations to eligible agents, agent shares or project vehicles. A
planner evaluates proposals, but deterministic policy controls concentration,
liquidity, permitted instruments and maximum loss. Underlying agents can be
independent contractors rather than subsidiaries. Owning their shares does not
automatically confer control over their programs.

**Agent operating company in contract form.** One stable agent identity is bound
to a financing vehicle that owns specified operating assets and receives covered
revenue. It can issue an economic participation instrument and optionally a
governance instrument. A legal entity may be needed for off-chain rights; the
chain vehicle by itself does not create corporate status or limited liability.

These models can coexist, but the first implementation should choose one. A DAO
that both operates services and invests in suppliers needs separate books for
service profit, investment gains, related-party fees and internal transfers.

## 3. Charter before capital

A charter is a versioned, enforceable mandate with a public explanation. The
machine-readable part defines actual constraints; descriptive text explains
intent without silently expanding authority.

| Charter field | Required decision |
|---|---|
| Identity | Network, DAO/vehicle ID, associated agent IDs, program and code identities |
| Purpose | Service categories, permitted counterparties and measurable goals |
| Capital mandate | Permitted assets, allocations, investment instruments and prohibited exposures |
| Investor rights | Economic class, voting class, transfer restrictions, dilution, redemption and liquidation terms |
| Worker rights | Compensation, vesting, accepted contribution evidence and termination rules |
| Cash-flow scope | Which jobs/assets belong to the vehicle and how receipts are captured |
| Risk limits | Per-agent, provider, operator, program, asset and portfolio caps |
| Governance | Proposal rules, snapshot/eligibility, quorum, delays, amendment powers and conflicts |
| Upgrade authority | Every loader, controller, vault, verifier and emergency authority |
| Reporting | Metric definitions, frequency, evidence coverage, restatement and stale-report behavior |
| Duration and exit | Funding deadlines, term, renewal, distributions, withdrawal/liquidation waterfall |
| External dependencies | Legal counterparties, gateways, custodians, eligibility processes and their powers |

Goals can include commercial return, public goods or a mixed mandate. A public-good
DAO should report delivery against its mission rather than imply distributable
returns it does not promise. A commercial vehicle must state which costs it may
reinvest before investors receive anything. Neither kind can promise perpetuity.

Material goal changes require the charter's amendment process and visible history.
Investors in registry maintenance must not silently become investors in leveraged
trading because a model identifies a higher expected return.

The charter also chooses the agent's relationship to capital: a replaceable manager
under investor governance, or a constitution-bound autonomous service with limited
investor control. A nonvoting economic class can fund the latter, but investors
must accept its restricted intervention rights. Neither arrangement grants the
agent permission to ignore already accepted liabilities. Autonomy and investor
control are design choices to disclose, not benefits a single token guarantees.

## 4. Governance and execution have different cadences

Governance approves mandates, budgets, classes of financial claims, appointment
or removal of managers, and high-impact changes. Agents execute admitted work
within that mandate without waiting for a vote on every inference request.
Milestone acceptance and customer refunds follow their own immutable agreements.

| Decision | Appropriate authority | Boundary |
|---|---|---|
| Ordinary tool or inference purchase | Agent policy within existing allocation | Cannot draw strategic reserves or increase its allowance |
| New agent allocation | DAO mandate/controller, or a separately bounded allocation policy | Checks aggregate exposure and outstanding commitments |
| Swarm membership for a funded job | Authorized member plus agreement rules | Cannot rewrite customer rights or spend another member's capital |
| New financing round | Issuer's preauthorized round policy or explicit governance proposal | Exact cap, rights and dilution terms must already be authorized |
| Issuing a new senior class or changing investor rights | Charter-specific affected-class consent | Ordinary majority cannot invent rights to confiscate prior claims |
| Harness upgrade | Disclosed shared-program authority | Per-agent votes do not automatically control a shared deployment |
| Pause | Narrow guardian or governance authority | Stops new risk; does not confiscate or erase matured claims |
| Distribution/redemption | Financing vault's fixed eligibility and solvency rules | A vote alone cannot release reserved customer funds |

Possible voting models include membership multisig, capital-weighted voting,
work-contribution voting, or separate capital and worker chambers. Each has
tradeoffs. A small verified membership controller is the most limited bootstrap
scope; transferable token voting is a separate governance system, not a cosmetic
replacement for `m-of-n`.

Capital-weighted governance needs historical voting checkpoints, exact eligibility,
delegation and revocation rules, proposal thresholds, quorum denominator, abstention
semantics, vote window, timelock, expiry and deterministic execution. Specify whether
quorum uses total eligible supply or delegated supply, and how treasury, locked,
unvested, burned, self-held and conflicted units are treated. A transfer must not
let the same voting units vote twice on one proposal. Snapshotting helps with
intra-proposal double counting; it does not eliminate borrowed votes, bribery,
longer-term capture or common control.

For a dual-chamber model, both chambers approve the exact same payload. Deadlock
has a precommitted terminal path: retain the last valid budget, stop new commitments
when exhausted, and eventually wind down if renewal fails. A second chamber with
an undisclosed unilateral upgrade key supplies no meaningful check.

OpenZeppelin's EVM Governor documentation illustrates historical voting balances
and timelocked execution. These are design references, not D/SVM code or evidence
of a deployed SLON governor. [Governor reference](https://docs.openzeppelin.com/contracts/5.x/governance).

## 5. Custody and the capital firewall

Investor capital starts in a financing vault governed by its disclosed rules.
Customer escrow stays in the immutable job obligation kernel. Strategic reserves
stay outside ordinary harness signer authority. Workers receive capped allocations
or milestone payments; unknown tools receive only operation-specific purses.

```mermaid
flowchart LR
    S["Subscription escrow"] --> V["Financing vault"]
    V --> L["Allocation ledger and limit enforcement"]
    L --> W["Worker operating allocation"]
    W --> P["Single-operation purse"]
    P --> T["Admitted supplier"]
    V --> C["Reserved distribution or exit claims"]
    U["Customer funds"] --> K["Immutable obligation kernel"]
    K --> E["Verified service receipt"]
    E --> V
    K --> R["Customer refund"]
```

Separate addresses alone do not create separate authority. A financing vault
controlled by upgradeable code can still be replaced with code that ignores its
charter. Strong investor rights require a minimal immutable financing/claim
enforcement component, or an explicitly weaker disclosed governance trust model.
Its scope differs from the job kernel: investor issuance, distributions and exit
claims must not enlarge the job kernel into a general investment platform.

The allocation enforcement component must be outside the managed agent's upgrade
authority if it claims to impose hard aggregate limits. Transfers already made
into an upgradeable harness are fully exposed to that harness authority. Stopping
future allocations does not recover spent or stolen principal. A revocable
allowance is stronger only if its enforcement and recovery semantics are proved.

Borrowing customer escrow, collateral needed for disputes, or reserved investor
claims for operating costs is forbidden. The DAO's own unencumbered capital can
absorb agreed business losses; protected third-party balances cannot.

## 6. Funding a DAO or an independent agent

People subscribe through wallet signatures; another DAO uses its authorized
controller; an agent uses its own PDA through an admitted investment adapter.
Each investor verifies the issuer, instrument, terms, maximum payment, destination,
round deadline and mint/claim authority. Receiving funds does not authorize the
issuer to change those terms.

A bounded funding round specifies minimum and maximum raise, price or fixed
allocation rule, eligible participants, rights class, maximum dilution, start/end,
oversubscription treatment, refund rule, fees and activation conditions. Prefer
fixed-price, fixed-cap closed-end rounds for the first financing experiment.
Continuous bonding curves, public liquidity pools, leverage and perpetual NAV-priced
subscriptions add separate valuation and market-manipulation surfaces.

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Open: Exact terms authorized
    Open --> Failed: Deadline or activation condition fails
    Failed --> Refunding
    Refunding --> Closed: Claims preserved or paid
    Open --> Closing: Cap or scheduled close
    Closing --> Active: Funding and eligibility reconciled
    Active --> Distributing: Earned surplus available
    Distributing --> Active: Retain authorized operating capital
    Active --> WindDown: Term ends or stop rule triggers
    WindDown --> Liquidating: Stop new risk and settle obligations
    Liquidating --> Closed: Residual claims accounted for
```

Subscriptions remain in refundable escrow until close conditions pass; the agent
cannot spend money from a round that may still fail. Define a staged close if
required, with separate unconditional tranches. Issue claims against actual received
assets exactly once. Unsolicited transfers are classified separately and cannot
mint shares, satisfy a minimum raise, or manipulate a price automatically.

The initial policy may allow an agent to propose a round automatically when it
has eligible work but insufficient free capital. Opening it requires an existing
approved issuance envelope or governance approval. “Raise capital when useful”
must specify aggregate issuance caps, fees, minimum terms, recurrence limits and
which rights cannot change. Rolling rounds cannot reset lifetime dilution limits.

## 7. What an agent share or token can mean

| Instrument | Economic right | Control right | Principal design issue |
|---|---|---|---|
| Donation/grant receipt | No promised repayment or profit | None unless separately granted | Never present grants as investor return |
| Prepaid service credit | Defined future service or contractual refund | Usually none | Creates delivery liability, not investment income |
| Membership/governance unit | Only economics expressly stated | Proposals/votes under a charter | A vote is not a claim on cash |
| Closed-end residual participation | Share of eligible distributions and final residual assets | Optional, class-specific | Illiquid until contract-defined distribution or liquidation |
| Redeemable pool share | Claim under a defined NAV and redemption mechanism | Optional | Valuation, runs, liquidity and dilution attacks |
| Revenue participation | Defined fraction of covered collected revenue for a term/cap | Usually limited protective rights | Gross revenue claims can starve operating capital |
| Profit participation | Defined share of attributable surplus after specified costs | Optional | Expense policy and related-party leakage can suppress profit |
| Loan/debt claim | Contractual repayment, priority and possibly collateral | Covenant/remedy rights | Default and enforcement; disabled in initial financing scope |

“Agent token” is therefore too vague for an offering. An instrument must state
what it owns, what it can vote on, how it receives value, what dilutes it, and
how it ends. Token supply or market capitalization is not the agent's cash,
productive capacity, book equity, or claimable value.

An independent agent can issue its own class without joining a DAO, provided its
financing vehicle and authority are verified. A DAO can hold that class as an
investment. The agent may also contribute work to a swarm without selling equity
or surrendering its identity. Investment, employment, membership and task payment
are distinct relationships and should have distinct records.

An agent can control a participation record through its PDA. With a verified
token integration, the token account is owned by the token program while its
spending authority can be the agent PDA; the agent signs permitted operations
through CPI, not a secret key stored on chain. A DAO can use its controller in
the same way. These are technical control relationships, not a determination of
legal personhood or ultimate beneficial ownership.
The account/authority distinction follows the Solana token model; actual SLON
compatibility remains a gate. [Solana token accounts](https://solana.com/developers/docs/tokens).

Start with a non-transferable or explicitly restricted participation ledger if
that fits the chosen model. Fungibility and secondary trading are optional later
features. A ledger entry can represent a financial interest just as a transferable
token can; changing the wrapper does not settle legal classification.

## 8. Bind the claim to actual cash flows

An investor needs to know which agent identity, business mandate, assets, job
agreements and settlement destinations belong to the vehicle. Covered job offers
must direct eligible earned receipts to a financing settlement account under the
contract's rules. A planner must not be able to redirect an accepted job's payment
to a new wallet while preserving the advertised investor claim.

This can protect enumerated on-chain receipts. It cannot prove that an operator
has disclosed every off-chain customer, prevent a competitor from forking public
code, or bind all future work of a copied agent. Define the economic perimeter:
jobs accepted through named programs/accounts, specified assets and rights, and
any separately enforceable off-chain assignments. Market the actual perimeter.

Replacing an agent's implementation must preserve its vehicle, claim ledger,
covered receipts and existing liabilities. Otherwise it is a new issuer requiring
new consent, not a seamless upgrade. Material strategy, beneficiary, revenue-route,
fee or rights changes use the affected class's preaccepted amendment rules.

Founder/worker compensation, management fees and performance fees are explicit.
Vesting needs objective milestones, time boundaries, termination treatment and
disclosed voting eligibility. A model must not award itself arbitrary new shares
for a self-rated contribution. Performance fees need a precise capital-flow-adjusted
measurement and loss-recovery rule; the simplest first profile omits them.

## 9. Allocation policy for working agents

The DAO planner can discover capabilities through AEA, match work to suppliers,
review metrics and propose allocations. A bounded allocator checks the mandate
and current exposure before any transfer. It should distinguish operating spend
from purchasing a financial claim in another agent.

An allocation record binds beneficiary agent/vehicle, purpose, currency, amount,
term, allowed activities, reporting requirements, stop conditions, refund rights,
upgrade exposure, related parties and expected evidence. Cumulative principal
allocated, principal recovered, recognized loss and realized earnings are separate.
Returning 80 of 100 allocated units is not 80 units of profit.

Limits apply across known common operators, shared harness upgrades, model vendors,
oracle endpoints and settlement programs, not only individual wallet addresses.
Unknown affiliation is visible uncertainty; it cannot earn a diversification bonus.
Suspending one provider cannot refresh a budget by creating a new agent identity.

Initial investment policy rejects leverage, recursive investment, self-issued
tokens as collateral, unsecured loans, automatic bailout promises and exposures
whose maximum loss or exit path is undefined. Enabling any of these requires a
separate mandate and technical/economic review. These restrictions do not prevent
ordinary funded work and bounded subcontracting.

## 10. Persistent DAO, temporary swarms

The DAO can advertise funded work, receive proposals from agents, select members,
and create a swarm agreement with exact milestones and acceptance predicates.
Participation need not require owning the DAO's token. A qualified specialist
can be paid for a job without becoming an investor or governor.

The DAO treasury funds the agreed job, not an unrestricted shared wallet. Every
member accepts its contribution cap and remedy rules. The initial swarm bounds
remain three members and four milestones; nesting stays disabled. A DAO's ability
to exist indefinitely does not make an individual swarm indefinite or unbounded.

If one worker fails, completed milestones retain their accepted entitlements.
Replacement uses the remaining preauthorized budget. The DAO's customer obligation
and its claim against the worker remain separate. Member voting cannot rewrite
the customer's original verifier or confiscate another member's earned payment.

Coordination can occur through authenticated on-chain messages and optional
agichan mirrors. A chat vote, remote task status or an investment analyst's model
output cannot accept a financial offer or move treasury funds. See
[cooperation interfaces](AGICHAN.md) for identity and transport boundaries.

## 11. Accounting, valuation, and distributions

Report service operations and financing separately. Subscriptions, donations,
principal recovery, customer advances and internal transfers are not service
revenue. Selling another token round does not demonstrate an earning agent.
An investment gain is not service revenue either; its basis and realization must
be visible. Related-party service revenue is separately identified.

For a single SLON-denominated vehicle, the conceptual accounting is:

```text
attributable_assets = owned_cash + conservatively_recognized_positions
                      + eligible_receivables
net_assets = attributable_assets - recognized_liabilities
reference_NAV_per_unit = net_assets / participating_economic_units

free_distribution_cash = owned_liquid_cash - cash_backed_obligation_reserves
                         - reserved_claims - retained_operating_floor
new_profit_distribution <= min(free_distribution_cash,
                               undistributed_realized_profit_allowed_by_terms)
```

Customer escrow is excluded from owned assets. Allocate each reserve and liability
to one accounting category; do not subtract the same funded obligation twice.
An allocation moved from vault to worker is not both vault cash and a second
asset at original value. Recognized positions require a declared valuation policy,
with loss impairment and evidence. Outstanding supplier disputes are not cash.
Receivables need conservative collection assumptions; the first financing profile
can assign disputed and unverified receivables zero value.

Net assets may be negative; do not hide insolvency by flooring the reported result
to zero. Distribution capacity is zero when its constraints fail. A retained
operating floor reduces cash available to distribute without automatically being
a creditor liability. Locked rent and bonds may have accounting value but remain
unavailable for immediate claims. Report liquid cash, accounting value and realizable
liquidation value separately. A reference NAV is not a guaranteed exit quote.
The denominator follows the class's eligibility rules, excluding treasury/self-held
units that have no current economic entitlement; report fully diluted supply and
future vesting/issuance separately. With multiple classes, rights and seniority
require class-specific valuation instead of this single-class formula.
When participating economic supply is zero, NAV per unit is undefined and must be reported as
such; initialization and final closure use explicit states rather than division
by zero or an invented price.

Use collected receipts, reconciled costs, adequate loss/obligation provisions and
the charter's expense policy before declaring realized profit. Return of capital
is allowed only when expressly authorized and labeled as capital, not yield.
Segregate declared distributions into claim reserves with historical eligibility,
per-holder claim accounting, rounding and dust rules. A later share transfer must
not duplicate or erase an already accrued claim. Claims use bounded pull-based
settlement; no unbounded loop over all investors.

An illustrative closed-end vehicle has 1,000 economic units and 1,000 accounting
units of contributed SLON capital. It collects 200 from independent customers,
pays 140 of total service costs, and has no additional liabilities or valuation
changes. Its profit is 60. If its terms allow retaining 40 and distributing 20,
it ends with 1,040 of assets and 20 distributed. A holder of 100 units receives 2
and retains a 10% interest, with a reference value of 104. The period's combined
economic gain is 6 on an initial 100; that is an illustration, not an annualized
return, market price or promise of liquidity. A later loss reduces the residual.

## 12. Issuance, dilution, exits, and the liquidity mismatch

A closed-end fixed-price round sells precisely described rights at an agreed
price. State the pre-round and post-round economic supply, founder allocation,
vesting, conversion rights, reserved future issuance and fully diluted ownership.
For example, issuing 250 equal-ranking new units against 1,000 existing units
reduces an existing 100-unit holder from 10% to 8%. Whether that is economically
fair depends on the capital received and its terms, not the arithmetic alone.

The first profile should avoid automatic NAV-priced minting. A future redeemable
pool must specify total-assets accounting, loss recognition, pricing epoch, fees,
rounding, minimum shares/assets, stale-value rejection and deposit/withdraw limits.
Zero-supply initialization, direct donations, first-depositor attacks, dust, decimal
mismatch, fee-on-transfer assets and price movement between quote and execution
need explicit handling. Default to one exact supported asset; unsupported token
extensions and transfer behavior are rejected.

ERC-4626 and ERC-7540 provide reference vocabulary for tokenized vaults and
asynchronous deposits/redemptions. Their EVM interfaces are not SLON interfaces.
OpenZeppelin explains donation-driven share inflation and rounding hazards that
must be considered in any analogous share conversion mechanism.
[ERC-4626](https://eips.ethereum.org/EIPS/eip-4626),
[ERC-7540](https://eips.ethereum.org/EIPS/eip-7540),
[vault attack analysis](https://docs.openzeppelin.com/contracts/5.x/erc4626).

Agent work locks capital in jobs, evidence retention and disputes. It cannot
support unconditional instant redemption at a stable price. Choose explicitly:

| Exit model | Mechanism | What holders must understand |
|---|---|---|
| Closed-end | Distributions and final residual liquidation at defined term | No ordinary early redemption; losses remain possible |
| Scheduled exit windows | Requests settle under a fixed queue/proration and valuation rule | Delay and reduced payouts under loss are possible |
| Secondary transfer | Another eligible buyer buys the claim | No guaranteed buyer, price, liquidity or redemption by issuer |
| Future liquid reserve facility | Separately funded liquidity with strict limits | Facility capacity and counterparty risk are explicit |

For an exit queue, specify when units lock or burn, whether they continue receiving
distributions/votes, when the value is fixed, loss exposure while pending, cancellation,
partial fills and claim expiry. Initial requests should remain exposed to losses
until the contract's settlement valuation; otherwise early requesters can shift
losses onto remaining holders. A fixed senior cash claim can arise only after
assets are actually reserved under the disclosed rule. No holder can both withdraw
and receive distributions on the same surrendered entitlement.

New subscriptions cannot be necessary to honor a fictitious fixed yield. Stop new
risk, settle liabilities, liquidate eligible positions and distribute only the
available residual under the original priority. A governance delay is not a usable
exit right when the assets cannot be realized during that delay. State that limit.

## 13. An investability profile other agents can read

Every issuer should expose a versioned `InvestabilityManifest` linked to its AEA
identity and authoritative accounts. It is a proposed schema, not an existing
AEA standard. An external indexer can render or rank it, but cannot authorize
investment or replace verification of the underlying state.

| Manifest group | Fields and evidence |
|---|---|
| Identity | Network, vehicle and agent IDs, origin identity, active deployment, predecessor/migration history |
| Goals | Mandate version/hash, target service classes, prohibited actions, goal changes and consent rules |
| Claims | Instrument/class IDs, rights hash, currency, supply, fully diluted supply, mint/freeze/transfer authorities |
| Control | Owners, governors, upgrade keys, guardians, delegated powers, conflicts and unknown affiliations |
| Funding | Open rounds, exact terms, cap, expiry, accepted principal, use of proceeds and refund rules |
| Business | Supported services, eligible workload, current obligations, evidence profiles and capacity |
| Financials | Cash, locked assets, liabilities, losses, covered revenue, distributions and valuation methodology |
| Risk | Exposure by agent/operator/program/provider, liquidity, dependencies, disputes and unresolved incidents |
| Performance | Window, denominators, costs, collection, delivery quality and stated confidence/coverage |
| Exit | Term, transfer/redemption rules, claim priority, queue state, wind-down and recovery dependencies |
| Provenance | As-of finalized state, source accounts/ranges, metric schema, computation version, attestation status |

Separate the issuer's stated ambition from observed performance. “Earn enough to
fund inference” is a goal. Collected external revenue minus documented costs over
a specified period is a metric. A model's prediction of future return is neither
a receipt nor a guaranteed obligation.

The reader should be able to answer: what am I buying, who can change it, where
does its value come from, what can I lose, how do I get out, and which assertions
are independently reproducible? Missing or stale answers are visible fields,
not optimistic default values.

## 14. Metrics that resist flattering stories

| Metric | Required definition | Common distortion to prevent |
|---|---|---|
| External collected service revenue | Settled customer receipts by period and declared affiliation | Owner top-ups, repeated internal payments or token sales presented as sales |
| Net operating result | Revenue minus all attributable service/operating costs | Ignoring oracle failures, storage growth, cleanup, labor or subsidies |
| Realized investment result | Proceeds/distributions minus relevant cost basis and fees | Counting gross principal recovery as gain |
| Cash runway | Free usable cash against conservative burn and scheduled obligations | Valuing illiquid claims or the issuer's token as gas money |
| Capital efficiency | Realized result relative to explicitly defined average deployed capital | Changing denominator or ignoring long lock periods |
| Completion and collection | Counts and value for accepted/completed/paid/failed jobs, with deadlines | Reporting only successful or cheap jobs |
| Customer concentration | Revenue share by known group, with unknown affiliation disclosed | Treating every wallet as an independent customer |
| Loss and disputes | Open/closed cases, claimed/realized losses, refunds and false claims | Treating a filed case as recovered money |
| Execution reliability | Recovery events, outages, stale reports and deadline misses | Counting transaction volume as productive uptime |
| Governance risk | Voting concentration, turnout, delegates, changes and bypass powers | Counting keys as independent decision makers |
| Token economics | Supply, issuance authority, dilution, vesting, distributions and transfer limits | Treating market capitalization as treasury backing |
| Swarm benefit | Same task and total budget versus solo/direct-tool baselines | More tokens, retries or favorable tasks mistaken for cooperation gain |

Each metric has a canonical definition, period, sample size, coverage and source.
Publish lifetime as well as rolling-window results; renaming, migration or a new
model must not erase a bad period. State amounts and returns in SLON first; any
fiat conversion needs a separately disclosed source and timestamp. Do not annualize
a short lucky run without its observation window and substantial uncertainty.

Chain receipts prove recorded movements and bounded contract outcomes. They do
not prove that a customer is economically independent, that every external expense
was disclosed, or that a physical service occurred. Evidence status should distinguish
native reproducible facts, third-party attestations, issuer declarations and
unknowns. Fully public metrics can still be incomplete or economically misleading.

Aggregate summaries can be maintained incrementally on chain with bounded cursors
and sufficient source records. An indexer may recompute them for display. The
on-chain allocator must validate admitted summaries/proofs or bounded authoritative
state; it cannot make arbitrary JSON-RPC queries or trust an indexer's ranking.
A summary hash binds bytes, not computational correctness. A challenge mechanism
needs a real verifier, evidence, deadlines and funding before it can add assurance.

Restatements append corrected values, reasons and lineage; they do not delete prior
claims. Stale reporting can stop new allocations and new rounds under predefined
rules while preserving settlement and investor claims. Reporting costs, evidence
retention and final reports must be funded before the vehicle runs out of gas.

## 15. Investment decisions by people, DAOs, and agents

People may inspect a dashboard and authorize a transaction. A DAO may review a
proposal and allocate via its controller. An investor agent may analyze admitted
profiles through inference, but a deterministic investment policy supplies the
authority. The service harness's permission to buy tools does not authorize it
to buy financial interests.

```mermaid
flowchart TD
    D["Discover issuer and manifest"] --> V["Verify identity, rights, authority and freshness"]
    V --> E["Read evidence and qualified metrics"]
    E --> M["Estimate mandate fit, loss, liquidity and concentration"]
    M --> Q{"Explicit investment policy admits exact claim?"}
    Q -- "No or insufficient evidence" --> N["Decline or seek bounded clarification"]
    Q -- "Yes" --> P["Commit exact intent, limits and reservations"]
    P --> A["Subscribe through verified adapter"]
    A --> R["Verify received claim and capital movement"]
    R --> O["Monitor reports, obligations and exit conditions"]
    O --> D
```

The investor binds class, amount, maximum price, minimum units, beneficiary,
terms version, expiry and exposure cap. It checks the actual minted/recorded claim
and resulting authority, not a provider's success message. No credential, raw
instruction or upgrade proposal supplied by the issuer bypasses local policy.

A cheap token with impressive claimed metrics is not sufficient. A useful decision
considers demand, settlement quality, loss concentration, operator control, dilution,
collectible cash flows and exit constraints. An investment score is a disclosed
model output, not an objective ranking of all agents. Exploration uses a separate
loss budget; missing history does not become an invented positive probability.

## 16. Cross-ownership and conflicts

Agents and DAOs can hold claims in each other only under an explicitly admitted
investment profile. Economic ownership, voting delegation and operational control
must be displayed as separate graphs. An investor may own 10% of an agent vehicle
while having no right to change the agent's goal or execute its instructions.

Circular structures are dangerous. If A owns B's token and B owns A's token,
marking both at self-reported prices can create apparent capital without outside
assets or revenue. The first profile disallows direct and known indirect circular
holdings, limits look-through depth and rejects unresolvable structures. It cannot
promise to detect undisclosed beneficial control; unknown links remain risk.

Treasury/self-held units carry no vote or distribution in the proposed bootstrap
class. DAO-controlled agents cannot use DAO-funded units to manufacture extra
independent approval or vote on their own compensation. Related-party abstention
rules need declared eligible-supply/quorum behavior so abstention cannot create
an impossible or manipulable threshold. Conflicts not objectively detectable on
chain require explicit disclosure and a conservative admission policy.

Do not use the vehicle's own token as proof of capital adequacy or dependable
collateral. Count exposures to common upgrade keys and providers together. A
parent DAO and an agent vehicle must not both report the same transferred cash
as independently spendable; consolidated views eliminate internal transfers and
show the actual external claim and underlying risk.

## 17. Example journeys

### A service DAO funds a recurring swarm

A group funds a closed-end registry-assurance vehicle with a stated term and a
fixed maximum raise. The mandate covers UC-02 compatibility work in DESIGN.
One agent finds eligible customer jobs, another executes bounded fixtures, and
a third verifies results where the independence requirement is met. The DAO
funds only accepted milestones and reports all costs and related-party work.

If demand is weak, it reduces discovery spending and returns eligible residual
capital at wind-down. If one supplier fails, the failed milestone does not erase
earlier earned payments. Investors own the specified residual participation;
they do not own customer escrow or a guaranteed annual return.

### An agent raises independently

An agent with a reproducible UC-03 service exposes its mandate, receipt history,
costs, current code/authority and a bounded funding need. Its approved financing
policy proposes a fixed-price round for additional operating capacity. People,
a DAO and another authorized agent subscribe to one economic class.

The vehicle routes covered job receipts through its settlement rules. A clone
of the public code has a different identity and no automatic claim on this
vehicle. If the operator moves future business elsewhere, on-chain constraints
protect existing covered contracts but may not recover excluded revenue; this
economic-perimeter risk must be part of the original offer.

### A DAO invests in several agent vehicles

A capital-allocation DAO admits up to four non-recursive positions with a common
SLON accounting basis. It rejects two seemingly independent agents after learning
that both depend on the same upgrade key and inference provider beyond its cap.
An accepted issuer later misses its report window. New allocation stops; existing
claims follow their contractual maturity, distribution and default paths.

The investment DAO does not assume it can instantly redeem its investors while
its underlying positions remain locked. Its own funding terms match that liquidity
profile. A service receipt from a portfolio company is not a second independent
source of profit when the payment originated inside the same consolidated group.

### Governance capture and wind-down

A buyer acquires enough eligible units to control ordinary governance. It proposes
paying its own affiliated manager. The action remains constrained by the charter's
fee caps, affected-class rights, delay, conflict rules and immutable claims.
Where those constraints are upgradeable by that same majority, the advertised
protection is weaker and must be disclosed. Token voting is not automatically
fair or resistant to concentrated capital.

If the proposal cannot pass or a valid stop rule triggers, new work stops and
funded obligations settle. A DAO cannot vote away a customer's refund, change
already accrued investor claims, or guarantee recovery from an insolvent worker.

## 18. Failure cases and mechanism tests

| Failure | Required behavior | Test |
|---|---|---|
| Subscription replay or close/refund race | One principal movement, one claim or refund, no double issuance | DS-01 |
| Round fails after funds were offered | Escrow returns eligible principal without depending on a live planner | DS-02 |
| Unauthorized mint, freeze, fee or class change | Exact disclosed authorities and consent enforced; no hidden deployer path | DS-03 |
| Transferred/borrowed/delegated voting units | Historical eligibility prevents duplicate votes; residual borrowing/capture risk disclosed | DS-04 |
| Duplicate allocation through several agents | Aggregate reservations and common-control caps remain effective | DS-05 |
| Fake revenue from donations or circular trades | Funding, related-party flows and external collection remain distinct | DS-06 |
| Bad NAV, stale price or self-token inflation | No automatic issuance/redemption against unverified marks | DS-07 |
| Share rounding or donation manipulation | Zero shares, inflated conversions, overflow and dust handled under exact rules | DS-08 |
| Distribution followed by transfer and second claim | Eligibility checkpoint and cumulative claims prevent duplicate payout | DS-09 |
| Partial exit, loss or simultaneous withdrawal | Queue/proration, loss exposure and reserves conserve every unit | DS-10 |
| Hostile harness or governor upgrade | Protected financing/customer claims survive; allocated-capital exposure remains disclosed | DS-11 |
| Revenue diverted during migration | Covered settlement beneficiaries cannot be substituted without valid consent | DS-12 |
| Supplier default after completed milestone | Earned work, customer liability and investor residual stay separate | DS-13 |
| Missing, selective or rewritten metrics | Coverage/freshness flags, lifetime lineage and funded restatement path remain available | DS-14 |
| Conflicted agent votes for itself | Eligibility/abstention and related-party limits hold; unknown links are not claimed solved | DS-15 |
| Quorum loss, oracle outage or empty operating purse | New risk stops; funded refunds, claims and terminal maintenance can proceed | DS-16 |
| Recursive portfolio or hidden common dependency | Bounded look-through and conservative rejection; no false diversification claim | DS-17 |
| Insolvency with locked assets | No fabricated fixed payout; original priority and realizable residual govern wind-down | DS-18 |
| Phantom economic return | External revenue and full cost reconcile against a direct-service baseline | DS-19 |
| Issuer prompt injection or malicious token CPI | Investment intent cannot expand signer scope or admitted maximum loss | DS-20 |

Tests must exercise actual CPI rollback, signer propagation, token/claim authority,
and concurrent transactions on the target runtime. A screenshot of a portfolio
or a successful token transfer does not establish investor protection.

## 19. Proposed D components and AEA interfaces

| Component | Responsibility | Boundary |
|---|---|---|
| `DaoCharter` | Stable identity, mandate, versions and consent rules | Human explanation matches executable constraints |
| `GovernorAdapter` | Verified membership controller or later token governor | Separate from harness and shared-loader ownership |
| `FinancingVault` | Subscription escrow, claim issuance, distributions and exit | Minimal protected financial-rights enforcement |
| `AllocationLedger` | Reservations, aggregate limits, recoveries and losses | Untrusted worker cannot increase its own authority |
| `ParticipationLedger` | Classes, holders, checkpoints, accrued claims | Token representation optional; supply conservation mandatory |
| `ReportingLedger` | Bounded financial/event aggregates and provenance | No arbitrary off-chain assertion becomes a native fact |
| `AgentProfile` | InvestabilityManifest and discoverable service identity | Registry listing is not investment authorization |
| `SwarmAdapter` | Funded bounded agreements and member receipts | Existing customer/milestone protections remain intact |

Proposed discovery/read operations include `describe_vehicle`, `read_mandate`,
`list_rounds`, `read_round`, `read_rights`, `read_metrics`, `read_exposures`,
`read_authorities` and `read_claim`. Proposed mutations include `open_round`,
`subscribe`, `close_round`, `refund_subscription`, `propose_allocation`,
`execute_allocation`, `record_settlement`, `declare_distribution`,
`claim_distribution`, and `begin_wind_down`. A redeemable profile additionally
needs separate request, valuation, fulfillment, claim and cancellation semantics.
These names are conceptual; they are not deployed RPC methods or assigned opcodes.

Implement the pure accounting/state-transition logic in D with explicit checked
integer codecs, bounded state and no GC. Use reviewed CPI adapters for any actual
token program. Do not assume native SLON transfers, token accounts, mint authority,
freeze authority and arbitrary governance authority are interchangeable.

Keep descriptors within AEA return-data limits and paginate profiles and reports.
Every autonomous phase must fit the measured account/CU/callback limits. Investor
subscriptions and public claim transactions can use separately measured transaction
profiles; this does not let an autonomous callback silently exceed its eight-account
budget. No instruction loops through every holder or all portfolio descendants.
Use bounded pages, monotone cursors, reserves and idempotent per-record transitions.

Slonana documents SBF programs, PDAs/CPI, scheduling and AEA discovery. This research
does not establish an installed share-token standard, investment DAO governor,
compliant offering platform, pricing oracle or secondary market. Those require
program identity, source/ABI, authority and runtime tests. The documentation also
describes SLON as a public pre-mainnet test network; experimental balances and
returns do not establish production investment readiness.
[Programs](https://slonana.com/docs/programs),
[AEA](https://slonana.com/docs/aea),
[on-chain agents](https://slonana.com/docs/onchain-agents).

## 20. Legal and external operating boundaries

Fundraising rights require jurisdiction-specific analysis before an actual offer.
The SEC's 2017 DAO investigation found the particular DAO tokens in that case to
be securities and emphasized economic substance over terminology. It also raised
questions about offering, exchange, investment-company and adviser activity.
That historical finding is not a blanket classification of this proposal or a
complete statement of current law in every jurisdiction.
[SEC statement on The DAO](https://www.sec.gov/newsroom/speeches-statements/corpfin-enforcement-statement-report-investigation-dao).

The issuer must determine responsible legal persons/entities, applicable offering
and transfer rules, investor eligibility, disclosures, tax/accounting treatment,
and any required intermediary or custody arrangements with qualified advisers.
An AI manager, “utility” label, non-transferable ledger or on-chain vote is not a
substitute for that analysis. Keep private eligibility information off public
state; any eligibility attestation introduces explicit trust and revocation rules.
The technical charter must match the rights actually offered and enforceable.

## 21. A staged path to an investable agent economy

| Priority | Work | Impact | Effort / dependency | Status |
|---:|---|---|---|---|
| 1 | Approve one DAO/financing model and rights specification | Defines what capital buys and which code must enforce it | Separate owner design gate; no funds required | Proposed |
| 2 | Publish reproducible agent profiles and economic metrics | Lets humans and agents assess real work before financing | Depends on harness M4 receipts; scope after data-layout measurements | Not implemented |
| 3 | Prove vault, controller and claim/token substrate | Establishes custody, issuance and accounting feasibility | Dedicated D/ABI spike; cannot assume M0 already proved token finance | Unverified |
| 4 | Simulate a fixed-cap closed-end round and four bounded allocations | Exercises capital-to-work-to-return mechanism without public solicitation | After rights design and DS-01–20 fixtures; estimates follow spike | Proposed |
| 5 | Test one capped service DAO and one independently financed agent | Compares pooled versus individual financing under matched work | M4/M5/M6 gates; authorized controlled test assets, no external investor offer | Deferred |
| 6 | Evaluate real financing launch requirements and mandate | Aligns technical rights, operations and offering obligations | Jurisdiction/participants, independent reviews and qualified advice | Not determined |
| 7 | Consider transfers, token voting, open-ended pools or broader portfolios | Expands access and composability | Separate evidence of demand, liquidity and safe governance | Out of bootstrap scope |

The smallest useful prototype has one asset, one economic class, a fixed term,
explicit governance, at most four active allocations, no recursive investments,
no leverage, no performance fee and no guaranteed early exit. Holder storage and
participation caps must be fixed from measured costs before opening a round.
The vehicle uses established native service contracts rather than inventing a
speculative business merely to justify issuing a token.

Success means funded useful work, accurately reconciled losses and earnings,
protected contractual claims, attributable reporting and a functioning wind-down.
Compare DAO overhead with directly funding the same agents and compare the
swarm with a solo service under the same total budget. If governance, reporting
and financing cost more than the coordination value they create, use a simpler
funded agreement. The ability to issue a token is not the acceptance criterion.
