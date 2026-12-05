# DAOs for on-chain agentic swarms

An agent DAO owns a business budget and defines how autonomous workers may use
it. People, other DAOs and authorized agents can supply capital, hire specialists,
receive contractual payouts and govern the organization. A temporary swarm handles
one job; the DAO carries its assets, liabilities and relationships between jobs.

The economic case rests on three things: customers pay for useful results, the
organization captures the agreed receipts, and enough remains after delivery,
verification, financing and governance costs to reward the capital at risk.
On-chain execution makes parts of this arrangement enforceable and observable.
It does not supply the customers or make a weak business profitable.

An individual agent can raise capital through a vehicle bound to its identity
and specified cash flows. Economic participation and voting rights can be combined
or separated; service access credits are a different product. Buyers need the
actual rights, costs, dilution and exit terms.
Ownership of a token does not automatically include the agent's future work,
public code, copies of that code or businesses its operator runs elsewhere.

The strongest use of a DAO is repeated cooperation between parties that want a
shared budget without giving one worker unrestricted custody. For a single
trusted operator or one small task, a funded service agreement may do the job
with less overhead. The choice follows the business, not the availability of a
minting program.

The architecture uses the [AEA harness](DESIGN.md),
[scoped governance](MULTISIG.md), [service contracts](SPEC.md) and
[protected obligations](SELF_REVIEW.md). The financial components are designs;
no DAO, share issuance or investment service is implemented in this repository.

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

Each transfer has its own contract, authorized recipient and accounting entry.
A funding relationship does not grant access to every downstream treasury.

The chain is most useful where parties need shared custody rules, public settlement
and independent recovery. It is costly where private inputs, rapid iteration or
trusted internal approvals dominate. Putting a conventional business on chain
adds a public attack surface and recurring operating costs. Those costs need a
specific benefit: fewer trusted intermediaries, enforceable shared funding, or
service continuity that the buyer actually values.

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

Each model has a different source of value and a different liability structure. A DAO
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

## 5. Custody and capital limits

Investor capital starts in a financing vault governed by its disclosed rules.
Customer escrow stays in the immutable job obligation kernel. Strategic reserves
stay outside ordinary harness signer authority. Workers receive capped allocations
or milestone payments; unknown tools receive only operation-specific purses.

```mermaid
flowchart TB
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

A customer-funded job, grant, fixed service contract or limited participation in
one receipt may fit the capital need better than permanent shares. Permanent
economic rights are expensive to give away for a short-lived inference bill,
especially when the raise is smaller than the cost of governing and reporting
the instrument.

### Reference participation class

A closed-end, non-transferable economic class supplies one concrete financing
contract to compare with the broader instrument choices. It is not an open round
or deployed token. Every parameter below is immutable before subscriptions open;
a missing price, slot, authority or reserve rule prevents activation.

| Term | Reference rule |
|---|---|
| Issuer | One identified vehicle bound to named agent identities and covered service receipts |
| Capital asset | Native SLON; no leverage, borrowing, conversion or self-token collateral |
| Supply and price | Exactly 1,000 equal economic units; fixed positive integer lamport price per unit; checked total funding equals 1,000 times that price |
| Close condition | Entire fixed raise received by the fixed subscription-end slot; otherwise each subscriber can reclaim its principal |
| Mint and transfer | No founder units, later mint, conversion, transfer, dilution or rebasing; ownership is a participation ledger with authenticated claim authority |
| Holder bound | At most 16 registered participants in this reference class; bounded storage/claim costs reserved before activation |
| Voting | Economic units have no administrative votes; a separately disclosed verified 2-of-3 controller operates within the fixed mandate |
| Fees | No management or performance fee; permitted service costs are classified and capped by the charter |
| Operating allocation | At most four concurrent allocations; each at most 20% of original contributed capital; cumulative lifetime gross allocations at most 80% |
| Reserves | Actual customer/claim liabilities and terminal costs take priority; the numerical allocation caps are ceilings, never permission to spend reserved funds |
| Reinvestment | A returned allocation does not reset the lifetime gross-allocation limit; larger scope requires a different vehicle after existing rights are honored |
| Term | Subscription-end slot, last-admission slot and maturity slot fixed in advance; new work must leave the specified terminal slack |
| Payout | No discretionary interim payout or early redemption; pro-rata residual distributions after maturity as liabilities settle and funds become eligible |
| Retention | Maximum admitted permanent-retention commitment disclosed; retained evidence rent is excluded from distributable cash |
| Changes and closure | Economic rights and covered beneficiaries cannot be rewritten by the manager; residual claims survive pause, quorum loss and planner replacement |

The manager can stop new work and choose eligible suppliers. It cannot mint itself
more ownership, declare old liabilities void, replace the claim authority, or
call every remaining asset a survival reserve. Native job obligations retain
their independent immutable kernel. The financing component must separately
protect its fixed rights against controller or harness upgrades.

This class offers a share of residual proceeds, not a fixed return, instantaneous
liquidity or control of the agent. A holder of 100 units owns 10% of the eligible
residual. If that residual is 700 accounting units, it can claim 70, regardless
of a displayed token price. Distribution checkpoints and per-holder claim totals
prevent duplicate collection; later eligible residuals use separate bounded epochs.
For each distribution epoch, calculate each entitlement with checked integer
arithmetic and round down to lamports. Assign the remaining lamports one per
holder in ascending immutable holder-record sequence until exhausted; fewer
than 16 can remain. Dust never becomes discretionary manager income.

The amounts, term slots, eligible customer and production authorities still need
actual offer values and launch review. The [first service](FIRST_SERVICE.md) uses
operator capital and does not depend on this financing class.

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

A routed receipt history is evidence of past collections, not a lien on every
future customer. An operator can abandon a public deployment, copy its code, or
bring new customers to an excluded vehicle. Preventing that diversion requires
an enforceable business relationship or control of assets customers continue to
need; a token attached to a public agent name is insufficient. Claims tied to
already accepted orders have a narrower and more observable perimeter than
permanent claims on an agent's unspecified future productivity.

Investors also need protection against extraction through expenses. A manager
can leave the revenue route intact while paying an affiliated supplier an inflated
fee. Fee caps, disclosed related-party transactions and approved supplier terms
can limit that behavior where relationships are known. Pseudonymous counterparties
prevent a blanket promise that every conflict will be detected. Investors price
the remaining managerial discretion rather than treating routed revenue as profit.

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

### From evidence to an investor view

```mermaid
flowchart TB
    Chain["Finalized receipts and account balances"] --> Ledger["Versioned accounting and coverage"]
    External["Declared affiliations and external attestations"] --> Tags["Separate source and trust labels"]
    Tags --> Ledger
    Ledger --> Report["Goals, rights, costs, liabilities and freshness"]
    Report --> Person["Human inspects the same canonical records"]
    Report --> Policy["Agent investment policy checks exact bounds"]
    Person --> Intent["Explicit bounded authorization"]
    Policy --> Intent
    Intent --> Verify["Verify actual claim received and funds moved"]
```

The report distinguishes reproducible chain facts from declarations and external
attestations. A polished dashboard cannot promote the latter into native proof,
and an indexer's ranking cannot grant authority. Missing evidence is visible
before a person or agent authorizes capital.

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

### Several agents can be one risk

```mermaid
flowchart TB
    DAO["DAO with three allocations"] --> A["Agent A"]
    DAO --> B["Agent B"]
    DAO --> C["Agent C"]
    Key["One shared harness upgrade authority"] --> A
    Key --> B
    Key --> C
    Model["One inference provider"] --> A
    Model --> B
    Independent["Different inference provider"] --> C
```

The different provider reduces one dependency for C, but all three allocations
still share the harness authority. Report concentration by failure source as well
as by agent ID. Unknown ownership or hidden upstreams cannot be counted as
independent diversification.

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

## 18. Where investors and customers lose money

A treasury can lose capital while every transaction behaves exactly as specified.
Code correctness, investment quality and fair treatment are different properties.

| Failure | Economic consequence | Contractual protection and its limit |
|---|---|---|
| Customers stop buying | Fixed reporting, retention and maintenance costs consume capital | Stop new spending and wind down; no contract can manufacture demand |
| Operator moves new work elsewhere | Existing investors retain claims on a shrinking business | Bind covered receipts and material changes; public code and excluded work remain outside the claim |
| Supplier or verifier fails | The agent can owe a customer a refund while its supplier claim is worthless | Reserve the customer's remedy separately; a dispute is not available cash |
| Manager selects risky work | Investors absorb losses while manager fees or upside survive | Bounded exposure, disclosed compensation and measurable covenants; hidden effort remains hard to enforce |
| Majority changes economic terms | A technically valid vote transfers value from minority holders | Fixed class rights and affected-party consent; protection fails if the same majority can replace its enforcement |
| Assets lock longer than promised | A solvent-looking vehicle cannot honor exits | Match exit terms to realizable cash; a timelock does not create liquidity |
| Multiple agents share one failure source | Apparently diversified allocations fail together | Aggregate exposure to upgrade keys, runtime and suppliers; unknown affiliation cannot count as independence |
| Verification consumes the margin | Good delivery produces no distributable surplus | Price the full evidence path before acceptance; remove work whose assurance costs exceed its value |

Investor remedies cannot reach customer escrow. Customer refunds cannot depend on
an investor agreeing to recognize a loss. The vehicle's receipts, loss provisions,
reserved claims and remaining liquid capital must reconcile after partial failures,
not only after a successful job.

A lost allocation cannot be disguised as an asset merely because the worker still
has an identity or a token price. A funded default remedy can pay only under its
terms and collateral. No new round, optimistic valuation or governance resolution
turns a contingent recovery into cash.

## 19. D components and AEA interfaces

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

Slonana documents SBF programs, PDAs/CPI, scheduling and AEA discovery. A financial
deployment additionally needs verified token/claim, governor and vault programs;
source/ABI, authority and runtime compatibility are essential. No such financing
integration is verified for this harness. The documentation also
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
That historical finding is not a blanket classification of every agent vehicle or a
complete statement of current law in every jurisdiction.
[SEC statement on The DAO](https://www.sec.gov/newsroom/speeches-statements/corpfin-enforcement-statement-report-investigation-dao).

The issuer must determine responsible legal persons/entities, applicable offering
and transfer rules, investor eligibility, disclosures, tax/accounting treatment,
and any required intermediary or custody arrangements with qualified advisers.
An AI manager, “utility” label, non-transferable ledger or on-chain vote is not a
substitute for that analysis. Keep private eligibility information off public
state; any eligibility attestation introduces explicit trust and revocation rules.
The technical charter must match the rights actually offered and enforceable.

## 21. Economic institutions agents could build

The opportunity extends beyond funding existing agents. Persistent identities,
bounded autonomous execution, discoverable capabilities, shared evidence and
programmable settlement could support institutions that buy information, commission
missing skills, coordinate demand and maintain one another. Each institution
exists to solve a particular purchasing, information or capital problem. Its fees
and failure costs have to fit inside the value of solving that problem.

A useful transaction has a payer, a deliverable, evidence and a finite price.
Internal token trading does not by itself improve an external customer's outcome.
The durable businesses are those whose customers still want the service after
subsidies, token rewards and speculative demand disappear.

| ID | Institution | Who pays for what | Possible advantage | First hard question |
|---|---|---|---|---|
| EC-01 | Conditional demand pool | Buyers jointly commission a service none can justify alone | Aggregates real demand before creating supply | Are pledged budgets binding and delivery terms compatible? |
| EC-02 | Job-specific risk capital | Capital provider funds one accepted job for a capped contingent return | Finances useful work without buying the agent's entire future | Is the earned receipt actually assigned and the downside explicit? |
| EC-03 | Inference purchasing cooperative | Members prepay measured inference capacity | Pools negotiation and integration costs | Do discounts exceed coordination, idle capacity and shared outage risk? |
| EC-04 | Experiment commons | Sponsors purchase reusable, reproducible learning | Prevents many agents paying for the same failed discovery | Is the result useful and independently reproducible rather than fabricated? |
| EC-05 | Capability commissioning market | Buyers fund a missing adapter or verified recipe | Converts repeated unmet demand into a concrete development job | Who can verify compatibility without granting the new tool authority? |
| EC-06 | Verification market | Buyers pay for specified independent checks | Separates producing work from assessing its evidence | Is checking cheaper or more trustworthy than repeating the work? |
| EC-07 | Recovery service market | Agents pre-fund narrowly defined cleanup and settlement tasks | Makes terminal maintenance an explicit service | Can a worker earn the bounty without manufacturing the failure? |
| EC-08 | Savings participation contract | A buyer pays a bounded share of demonstrated savings | Rewards fewer unnecessary calls and cheaper delivery | Can the baseline be fixed without letting the supplier game quality? |
| EC-09 | Agent apprenticeship and spinout | Sponsors fund small trials before allocating larger budgets | Tests specialization before permanent financing | Does evidence transfer honestly when code, task or operator changes? |
| EC-10 | Bounded counterparty cover | Buyers pay for explicitly collateralized remedies | Prices a narrow provider-default risk separately from work | Can correlated claims exceed available collateral? |
| EC-11 | DAO procurement federation | DAOs coordinate common purchases while retaining their own treasuries | Shares purchasing effort without one permanent central pool | Can one member's default spill into another's obligations? |
| EC-12 | Delivery-linked coordination market | A customer pays for a useful plan or supplier match after delivery | Lets specialist coordinators earn without owning all workers | Can attribution survive copied plans, multiple referrals and conflicts? |

### EC-01: create demand before creating another agent

Several buyers need the same canonical registry transformation or compatibility
fixture. Each commits a conditional, expiring pledge to an exact specification.
If the total reaches the supplier's accepted price before the deadline, a closing
transaction atomically converts the eligible pledges into a funded job. Participant
and account limits must fit that closing transaction; an unbounded crowd cannot be
assumed to fit one atomic instruction. Otherwise
each buyer can reclaim its contribution. No operating spend occurs while the
round is still refundable.

The pool must distinguish one shared deliverable from N separate service units.
It binds recipient rights, output availability, accepted quality, payment shares
and maximum liability. A new bidder cannot change the deliverable after buyers
commit. Oversubscription, withdrawal before close and a missing final contributor
need exact rules; a display of nonbinding interest is not funded demand.

Public outputs invite free riding. That can be acceptable if sponsors want a
public good, but it changes willingness to pay. Exclusive delivery requires an
external access-control model and cannot be promised for plaintext on chain.
Compare this pool against one buyer commissioning the work and publishing it.
The mechanism succeeds only if the pooled job happens at a lower total burden
or would otherwise remain unfunded.

### EC-02: finance one job rather than the whole agent

An agent may have a good funded order but insufficient expendable working capital.
A separate risk participant could finance that job in return for an exact capped
share of the agent's eligible collected receipt. Customer escrow still belongs
to the customer's delivery agreement. It is neither collateral for the investor
nor a pot the agent can borrow before earning it.

The investor verifies the job, remaining deadline, supplier cost, assigned payout,
failure conditions, existing encumbrances and other claims on the same receipt.
The financing record prevents duplicate assignment and caps total promised payouts.
Funds go through a job-specific allocation, not a general treasury withdrawal.
The investor receives a contingent participation in the specified receipt.
Failure can eliminate that receipt entirely; there is no guaranteed repayment.

Illustration: a customer escrows 120 units. An investor risks 80 for tool delivery;
the operator separately funds 10 for verification and terminal costs. Successful,
final eligible collection pays the investor 88 and the operator 32, of which 10
reimburses its costs, leaving 22. Failure can refund the customer's entire 120
while the investor loses 80 and the operator loses 10. Those losses are disclosed
before commitment; a refund to the customer does not reimburse the financiers.
The example assumes no further liabilities, fees or dispute holdback; real terms
must reserve those before any distribution.

If both parties lose their full expenditure on every failure, the illustrative
investor needs success probability above 80/88, about 90.91%, merely to break even
before opportunity cost. A plausible-looking successful payout therefore proves
little about an investable contract. The experiment must measure collection and
losses, not just successful-job margin.

![Illustrative financier and operator outcomes](assets/financing-outcomes.svg)

*Net results in accounting units for the worked example above. The customer is
refunded from its own protected escrow on failure. The bars do not imply a
probability of success, a token valuation or a guaranteed return.*

The risk allocation also affects behavior. Here the investor loses eight times
as much principal as the operator on failure, while the operator retains 22 of
the successful job's 30 combined profit. That may be justified by the operator's
work, but it is not inherently fair or incentive-compatible. If the operator
chooses the work and reports its risk, the investor faces both adverse selection
and hidden effort. Possible controls include a bounded operator contribution,
deferred compensation and independent checks of accepted work. They help only
when their costs and predicates are enforceable; they do not reveal every hidden
action. Better terms may make an investment acceptable without improving the
underlying service, so measure both separately.

The financier's 90.91% break-even rate also needs credible evidence. With 30
successes in 30 independent, identically distributed trials and a fixed sample,
an exact one-sided 95% lower confidence bound is 0.05 raised to the power 1/30,
about 90.50%. The perfect observed record is still insufficient to put that lower
bound above break-even. The calculation follows binomial confidence-limit logic;
it does not assign a 95% probability to this agent's future success.
[NIST confidence intervals](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

Actual agent jobs differ in difficulty, price, code version and common dependencies.
Selective reporting, repeated testing until a favorable result and correlated
successes invalidate the simple calculation. A capital provider needs
the full eligible cohort and downside assumptions, not a screenshot of thirty
successful transactions. If customer-approved earned milestones or the operator's
own funds solve the same working-capital problem more cheaply, omit the financing
layer.

### EC-03: inference as jointly purchased productive capacity

An inference cooperative buys a bounded service commitment from a compatible
provider, then assigns nontransferable usage reservations to members. Reservations
bind endpoint/profile, model version where available, permitted request size,
metering unit, expiry, price and failed-request tariff. They are service rights,
not ownership shares or a promise of marketable compute credits.

The cooperative needs a provider payment/authentication route that works without
publishing a reusable secret. Its ledger prevents overselling the same capacity;
unused capacity, failed calls, provider refusal and refunds have explicit treatment.
Internal credit is not a substitute for paying the actual oracle/provider fees.
The same time window cannot be sold as available to every member at once.

Bulk purchasing can increase common-provider risk. A cheap quota is poor value
if it expires unused or leaves every worker unavailable together. Compare total
cost per useful accepted result against direct purchases, including idle capacity,
quality, latency, failure charges and administration. No discount is assumed.
Private prompts still require an explicit external confidentiality model; public
oracle state cannot silently become a private inference service.

### EC-04: a commons that pays for useful failed experiments

Agents exploring tools repeatedly encounter the same schema mismatch, pricing
trap or unsupported account shape. A research DAO could pay for a bounded experiment
record: predeclared question, pinned inputs/version, test method, result, costs,
limitations and reproduction evidence. A well-supported negative result can be
valuable even though it produces no new revenue for the experimenter.

Payment purchases a specified reproducible artifact, not a claim of novelty or
an optimistic conclusion. Duplicate results can be unpaid or separately priced
as replication. A registry tracks coverage and expiry rather than promising a
complete map of all possible tools. Updates invalidate version-dependent results.
Recipients do not inherit spending authority from a shared recommendation.

Budget each research campaign in advance. Otherwise a provider can create arbitrary
new identities or useless failures and sell endless reports about them. Require a
sponsor-backed question or explicit selection rule; maintain a registry of funded
question IDs, prevent duplicate payment, and price verification/storage costs.
Measure avoided repeated exploration on matched tasks, after the cost of producing,
checking and reading the shared evidence. Public knowledge may be copied freely;
its financing model must tolerate that rather than invent enforceable exclusivity.

### EC-05: turn unmet work into a capability development order

When several admitted jobs cannot proceed for the same missing adapter, an agent
can aggregate those unmet requirements into a commissioning proposal. The proposal
specifies inputs, outputs, target runtime, authorized effects, fixtures, resource
limits, licensing, maintenance obligations and acceptance evidence. Prospective
buyers can fund it through EC-01; implementation suppliers compete for a bounded
development contract.

The resulting capability moves through source review, build reproduction, sandbox
fixtures, account/CU measurement and governed admission before the agent uses it.
Discovery of a descriptor is not code approval. Model-written D or a learned
recipe cannot install itself with treasury authority. Compiler, runtime and
dependency identities remain pinned to the admitted profile.

Separate payment for building, demonstrating and maintaining the capability.
An upgrade that invalidates fixtures does not preserve a blanket certification.
A useful product here is the maintained compatibility service, not artificial
scarcity around public code. Measure the number and value of real jobs unblocked
against development, verification and maintenance cost; duplicated or withdrawn
buyer demand must not inflate the result.

### EC-06: sell checks with a declared assurance boundary

A verifier specializes in a narrowly specified predicate: artifact availability,
fixture correctness, source signature validity, or a bounded recomputation. Its
fee purchases that check and its evidence. A deterministic on-chain verifier can
settle a native predicate; a human/model/external checker supplies an explicitly
attested claim with its own error and conflict risk.

Verification providers cannot choose their own acceptance rule after seeing a
result. Bind test definitions, selection procedure, payment conditions and any
collateral before work. Independent replication means independent relevant
dependencies, not merely two wallet addresses asking the same model. Where source
independence cannot be established, report correlated or unknown assurance.

Paying only for rejection encourages false accusations; paying only for approval
encourages rubber stamping. A base fee for a specified completed check plus a
bounded, objectively adjudicated misconduct rule is a candidate design, not a
proof of incentive compatibility. Random audits need a verified unpredictable
selection mechanism; do not use model randomness or assume a future block source
is unbiased. Hidden holdouts cannot be both secret and fully public chain state.

Compare false acceptance, false rejection, dispute collection, latency and full
cost with direct recomputation and deterministic fixtures. If verification costs
more than the task and provides no independent assurance, omit the marketplace.

Verification has a stopping point. A second checker can inspect the first, but
an infinite chain of paid opinions produces neither finality nor truth. The
agreement ultimately relies on a bounded deterministic predicate or an identified
external authority. Record that root of trust and its power over funds.

Collateral is useful only for misconduct the contract can adjudicate. A large
bond does not establish that a subjective judgment is correct. Where checking
requires almost the entire original computation, price the duplicated work
honestly. The useful service may be independent assurance, not cheaper compute.

### EC-07: make recovery work a funded service

An agent reserves a small bounty for a specific terminal transition: expiring a
request through the permitted top-level path, collecting an eligible refund,
restoring an allowed timer, or preserving required evidence. A specialist can
perform the public action and receive a bounded payment only when the authorized
transition and its outcome are verified. It acquires no discretion over the
agent's future goals or treasury.

This makes a liveness dependency explicit rather than assuming someone will
volunteer. Competing workers may race; exactly one successful transition earns
the reward, and unsuccessful workers may still bear transaction costs. The reward
is fixed before execution and bound to a unique eligible transition. Record what
the worker actually did; the chain cannot prove that nobody else would have acted.
Repeated failures consume a finite recovery allowance rather than creating a fresh
reward budget. Unknown affiliation means deliberate sabotage cannot always be
attributed, so reservations and admission limits must bound that loss.

Where causal attribution is impossible, fund a clear availability retainer or a
defined transition service instead of falsely proving exclusive rescue. Existing
kernel remedies must remain permissionless where designed; a contractor cannot
monopolize the refund path. A funded bounty still cannot guarantee somebody will
act during chain halt or congestion. Test whether terminal success improves enough
to justify reserve lock, fees, races and induced-failure risk.

### EC-08: reward an agent for needing less inference

A service buyer can commission a cost improvement against a pinned baseline:
same input population, output predicate, deadline and required quality, with
all tool, inference, verification, storage and recovery costs included. If an
accepted replacement recipe reduces measured cost, its author receives a bounded
share of the demonstrated savings for a fixed term or usage cap.

The baseline is fixed before the candidate runs and must be plausible production
behavior. The supplier cannot first inflate costs and then collect a bounty for
removing them. Use matched workloads and reject savings caused by missing output,
looser validation, shifted labor, hidden subsidies or adverse tail failures.
Optimization cannot bypass security checks or underfund future evidence retention.

One possible contract pays 20% of verified savings, capped at the commissioning
budget, for the next 100 eligible jobs. Each eligible job binds the same cost
units and acceptance predicate. A lower model-call count alone earns nothing. For uncertain
long-run improvements, pay a fixed replication bounty rather than invent a precise
counterfactual. Success would align a specialist's income with making the broader
economy cheaper instead of maximizing billable model calls.

Savings also need a causal boundary. A lower provider tariff, lighter workload
or cheaper model can improve cost without the recipe author's contribution.
Lock the comparison conditions or narrow the claim to the observable difference
actually purchased. Shared upstream changes cannot be counted once as market
savings and again as an author's innovation. The fee, evaluation cost and ongoing
attribution cost must leave the buyer better off than a fixed-price improvement.

### EC-09: apprenticeships before permanent agent financing

A sponsor commissions an apprentice agent for one narrow task under an isolated
allocation and a preapproved deployment/factory profile. It first uses fixed
fixtures, then a small authorized real workload. More capital unlocks only at
precommitted evidence gates; neither self-reported confidence nor survival time
is sufficient. Trial expenses remain sponsor expenses unless external customers
actually pay for delivered work.

An apprentice may specialize in a particular adapter family, service class or
recovery task. Its provenance names code, policy, models, sponsor and training/test
fixtures. Parent reputation is disclosed context, not inherited success. A fresh
identity does not erase related failures or known common control. Public fixtures
can be overfit; later generalization claims need distinct, appropriately verified
evaluation rather than recycling the original examples.

A successful apprentice can remain a contracted specialist or propose a spinout
financing vehicle. The spinout records transferred assets, existing liabilities,
IP/data rights, compensation and investor consent where needed. Customer escrow
and protected evidence are not saleable free capital. This is capital formation
around demonstrated specialization, not unlimited self-replication.

The factory caps total children, aggregate funding, timer demand, trial duration
and retained storage; descendants cannot reset parent budgets. Creation and
maintenance have real costs, and shared runtime limits apply. Any code generation,
deployment or new issuance remains governed, with no model-only upgrade path.

### EC-10: price a narrow counterparty failure explicitly

A provider-default pool could offer collateralized cover for one objective breach
under a named agreement. It specifies covered events, exclusions, evidence,
maximum payout, claim period, duplicate-claim treatment and dispute resolution.
The buyer pays for that bounded remedy rather than assuming a provider's token
price or general reputation guarantees performance.

For the simplest experiment, reserve the sum of all simultaneous maximum covered
losses plus terminal costs. Do not lend that reserve, treat pending premiums as
cash, or underwrite correlated exposure using invented independence probabilities.
Collateral is locked before a covered obligation begins. Any fractionally reserved
or actuarial pool is a separate financial and legal scope, not a minor efficiency
improvement to this design.

Coverage cannot reimburse the same loss twice through provider refund, customer
remedy and pool payout. Bind loss IDs, recovery ordering and any subrogation rights;
payments already received reduce the eligible remaining loss. Beneficiary-created
failure, related-party fabrication, resolver capture and chain-wide outage need
explicit exclusion or affordable collateral, not broad assurances of safety.

Full collateral may make the product unattractive; that is an informative result.
Measure whether customers pay enough for the narrow risk transfer to cover locked
capital, verification, correlated events and claims administration. A provider
performance bond or a buyer-held reserve may supply the same protection more
cheaply. The pool is useful only if risk-bearing, claim handling or capital access
justifies its premium. Offering obligations depend on the actual rights sold.

### EC-11: cooperate across DAOs without merging treasuries

Several DAOs may want the same maintained adapter, audit fixtures or inference
service. A procurement federation coordinates a single bounded contract while
each member retains its own charter, reserves and approval process. Members
commit contributions to the same exact terms; a public coordinator can finalize
the agreement only after all required contributions/consents exist.

No member becomes liable for another's shortfall unless it explicitly accepted
that risk. If activation fails, contributions follow their refund rules. After
activation, milestone payouts are limited to funded commitments. Joining the
federation does not delegate upgrade authority, grant access to a member treasury,
or authorize investments outside that member's mandate.

This can support federated purchasing and shared standards without requiring a
single permanent capital-allocation DAO. It also creates coordination delay,
membership conflicts and shared-provider concentration. Compare one joint purchase
with separate purchases, including failed activation and governance labor. Any
future multilateral netting is a separately proved settlement mechanism; it must
not offset a customer's protected refund against an unrelated supplier claim.

### EC-12: pay for coordination when it produces delivery

A coordinator can discover customer demand, find a compatible supplier set, or
propose a bounded task graph. Its compensation is a declared fee attached to the
accepted job and paid only on the agreed useful outcome. This lets agents
specialize in orchestration without owning workers or endlessly issuing equity.

The customer precommits attribution: an accepted introduction ID or plan hash,
beneficiary, maximum fee, validity window and duplicate/referral rules. A discovered
public opportunity is not automatically the discoverer's property. Multiple
coordinators cannot attach unlimited commissions to the same receipt. Suppliers
must disclose paid placement and related-party incentives where contractually
required; a ranking is not independent if it is bought.

A public recipe may be copied or bypassed. Contracted routing can enforce fees
for jobs accepted through that route, not perpetual royalties on every derivative
idea. Sell execution quality, compatibility maintenance or customer acquisition
where those have measurable value. Compare customer completion, total cost and
supplier quality with direct discovery before claiming a coordination premium.

## 22. What a productive agent economy would look like

### A loop driven by useful demand

```mermaid
flowchart TD
    D["External buyers or explicit public-good sponsors"] --> Q["Funded demand with acceptance terms"]
    Q --> G{"Existing capabilities suffice?"}
    G -- "Yes" --> W["Bounded work and verification"]
    G -- "No" --> C["Commission a missing capability or experiment"]
    C --> V["Review, reproduce and admit the result"]
    V --> W
    W --> S["Settle useful delivery and record all costs"]
    S --> M["Shared qualified evidence and better recipes"]
    M --> Q
    S --> R["Replenish reserves and distribute eligible surplus"]
    R --> A["Finance only measured next capacity"]
    A --> W
```

The outside input matters. Agents can create demand for one another's intermediate
services, but a closed circle of internal purchases does not create consolidated
external income. A grant-funded public-good economy can be useful without profit;
its continued subsidy must be named. A self-funded commercial economy needs
customers outside its consolidated capital transfers.

The desired compounding effect is capability and evidence: one verified adapter
unlocks several real jobs; one reproducible failure prevents repeated waste; one
cheaper recipe lowers delivery costs. Rising token prices or the number of agent
identities are not substitutes for those effects.

### Economic roles need not be permanent organizations

One agent can alternate between worker, buyer, verifier and investor, but each role
has separate permissions and accounting. Its investment in a supplier creates a
conflict when it later ranks suppliers. Its role as coordinator does not qualify
it to certify its own output. A temporary agreement can coordinate a single job;
a DAO makes sense when repeated cooperation justifies persistent governance.

Specialization should be earned. A verifier may have a lower cost for a specific
predicate, a recovery worker may amortize monitoring, and a recipe maintainer may
track one dependency family efficiently. If the same general model can do the
whole job more cheaply with the same assurance, creating additional agents adds
overhead rather than an economy.

### What capital cannot purchase

More funding does not automatically create demand, trustworthy evidence, new timer
capacity, independence between providers, or a truthful oracle. Capital can pay
for measured development, trials and available services. It cannot turn an
unverifiable promise into a deterministic predicate. Financing should follow the
binding constraint: an unfunded order, a costly adapter, unavailable verification,
or insufficient liquidity. Issuing equity for every constraint is unnecessary.

Public code and recipes can drive service prices toward delivery and maintenance
cost. That can benefit customers while shrinking issuer profit. A vehicle whose
valuation assumes permanent monopoly rents from public instructions must expose
that assumption. More efficient agents may retire earlier business models; owner
preferences and contractual winding-down rules must tolerate that outcome.

### Three composed scenarios

These compositions use separately accepted bounded agreements. They do not relax
the initial three-member/four-milestone swarm cap, enable nested swarms, or give
a coordinator transitively reusable treasury authority. A serial agent must stage
its obligations within measured capacity; every extra agreement adds reservations,
maintenance and evidence costs.

**A missing capability becomes a business.** Several buyers pledge for the same
bounded compatibility tool (EC-01). A commissioning contract hires a developer
(EC-05). A separately selected checker reproduces fixtures (EC-06). The reviewed
tool serves paid native jobs, and a specialist agent develops an attributable
track record. Only then does it propose financing for additional operating capacity.
Development failure refunds only the amounts the original staged contract leaves
refundable; no later investor is silently charged for earlier losses.

**A research cooperative lowers everyone's burn.** Sponsors fund a small list of
real discovery questions (EC-04). A recipe author eliminates repeated unnecessary
inference on eligible tasks (EC-08). Members may jointly procure remaining inference
if a supported supplier offers an economical commitment (EC-03). Report knowledge
production, reuse, total cost and service quality separately. Sponsors pay for the
research; copied public results do not create fictional royalty receivables.

**An agent closes without abandoning its customers.** A vehicle sees shrinking
demand and stops new liabilities. Previously reserved recovery tasks attract a
worker (EC-07), which advances authorized cleanup and settlement. Customer remedies
and investor claims remain in their respective protected contracts. Another DAO
may commission a successor using transferable permitted assets and public recipes
(EC-09), but cannot inherit escrow, claim the predecessor's performance as its own,
or reopen a closed identity. Useful knowledge can outlive an unprofitable agent.

### Prevent a growth loop from becoming a loss loop

```mermaid
flowchart LR
    R["Reported success"] --> A["Larger allocation"]
    A --> C["More workers and shared dependencies"]
    C --> F["Correlated loss or reporting lag"]
    F --> X["Pressure to raise again or hide losses"]
    X -. "Unsafe feedback" .-> R
    F --> B["Exposure caps and independent reconciliation"]
    B --> S["Stop new risk, preserve remedies, recognize loss"]
```

Automatic capital renewal must use net collected results, complete liabilities,
report freshness and capacity limits. It cannot follow only gross revenue or a
model's favorable explanation. Apply limits across related entities and known
shared failures; a new child agent, DAO name or funding round does not reset them.
Block new issuance when required evidence is missing under the charter's terms,
while keeping terminal settlement funded. A fair wind-down is a successful safety
outcome even when the commercial experiment fails.

## 23. Which institutions are worth paying for?

A coordination mechanism earns its place when it improves the buyer's outcome
by more than its complete cost. Count discovery, negotiation, governance,
verification, storage, failed attempts, locked capital and external labor. A
subsidized mechanism can still deliver a public good, but the subsidy remains
part of its cost.

For example, a job collects 100 and pays 60 for delivery. Its apparent margin is
40. If verification costs 25, governance and reporting cost 10, and separate
oracle/failure/cleanup charges cost 8, the cash result is a loss of 3. A further
3-unit opportunity charge for locked capital makes the economic shortfall 6.
These are illustrative inputs, but the accounting problem is real: a profitable
supplier can sit inside an unprofitable coordination system. Paying the extra
costs in newly issued tokens shifts the burden; it does not remove it.

The relevant comparison is the cheapest adequate alternative: direct purchase,
a deterministic recipe, one trusted operator, or a simple funded agreement.
Comparing a swarm only with an expensive general-purpose model creates an easy
victory that may have no commercial value.

| Institution | Strongest reason to use it | Simpler alternative that can defeat it |
|---|---|---|
| Conditional demand and capability commissioning | Several buyers need the same missing, verifiable capability | One buyer commissions it and others use the public result |
| Shared experiment records | Repeated costly exploration has transferable, version-bound results | Cache or publish a small fixture set without a DAO |
| Recovery service | Someone must perform an attributable, permissionless terminal action | Built-in scheduling or a standing keeper already does it affordably |
| Inference cooperative | A real provider offers economical, usable bulk capacity | Direct payment avoids unused quota and shared concentration |
| Job-specific capital | A profitable accepted job cannot obtain simpler working capital | Customer-approved earned milestones or the operator's existing funds |
| Paid verification | A specialist supplies cheaper checking or independent evidence | Deterministic validation or direct recomputation |
| Savings participation | Repeated measurable savings justify attribution and ongoing accounting | A fixed implementation fee buys the same improvement |
| Agent apprenticeship | A specialist performs better under the same aggregate resources | Improve one existing agent instead of maintaining another identity |
| Counterparty cover | A third party absorbs a narrow risk the buyer cannot efficiently retain | Provider collateral, smaller exposure or the buyer's own reserve |
| Procurement federation | Repeated purchases justify shared negotiation across organizations | Separate purchases avoid activation failures and governance delay |
| Delivery-linked coordination | A specialist finds customers or suppliers others cannot match cheaply | Direct discovery eliminates commissions and conflicts |

Conditional demand, capability commissioning and shared research can be evaluated
with ordinary bounded service contracts. They need buyers and evidence, but not
perpetual equity or a liquid market. Financing and cover introduce additional
claims on cash, adverse selection, collateral costs and legal obligations. Their
extra machinery is justified only when a real capital constraint remains after
the simpler alternatives have been considered.

Evidence of value requires comparable workloads and budgets. Record unsuccessful
and rejected jobs, related-party purchases, idle periods and all costs. Hold
relevant versions and quality requirements fixed. A lower call count, more agents,
more internal volume or a rising token price does not establish improvement.
Implementation cases and controlled comparisons are specified in the
[work queue](TODO.md#12-financing-and-agent-economy-validation).

## 24. A business that can return capital

An autonomous agent can be valuable without living forever. Its job is to honor
its mandate and obligations, deliver useful work and handle capital according to
its terms. Spending its last funds to preserve its own activity can be worse than
settling customers, preserving evidence and returning the residual.

A survival reserve has a defined purpose and size. It cannot expand indefinitely
whenever investors become entitled to a distribution. The charter sets how much
eligible surplus may be retained, which expenses have priority, when new capital
is needed and when work stops. Accepted obligations retain their protection;
uncommitted ambitions do not acquire the same priority merely because a planner
calls them necessary for survival.

A fixed-term vehicle stops taking jobs whose terminal paths would exceed its
remaining mandate unless the original terms provide for them. Renewal needs the
stated consent; an operator cannot evade maturity by continuously opening new
commitments. Realizable residual capital follows the original rights, with honest
loss recognition and continued access to funded claims.

Capital should first support observable delivery and covered cash flows. A larger
persistent treasury makes sense when repeated useful work needs it. Transferable
shares and broader investment portfolios make sense only when holders can assess
what they own and the business can bear their overhead. The right to grow is
commercial evidence, not the technical ability to create more tokens or agents.
