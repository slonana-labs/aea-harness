# Multisig ownership, upgrades, and agent cooperation

**Status:** proposed design, 2026-12-05; no deployed controller is selected or
verified. Implementation remains subject to owner authorization.

Multisig is a first-class authority mode. It governs who may change the agent's
constitution, allocate capital, withdraw free funds, and authorize upgrades.
It does not require a human signature for each ordinary inference or tool call.

[DAOs for swarms](dao-for-swarms.md) extends this authority model to shared capital
and agent financing. Membership multisig, token-weighted voting and economic
ownership are distinct: owning a participation claim grants only its stated
rights, and a token governor needs separately verified voting/checkpoint semantics.

## 1. Authority model

Threshold ownership includes signer rotation, timelocks, recovery, and a defined
relationship to global upgrade authority. An m-of-n controller PDA can satisfy
an exact signer check through CPI, but only after its own threshold rules are
verified; an unsigned account containing a list of members cannot.

Slonana's [D book](https://slonana.com/book) includes an appendix entry for
`coop_escrow.d`, describing permissioned m-of-n release and replay protection.
It is a conceptual/source example, not evidence here of a deployed ABI,
audited custody, wallet integration, or
compatibility with the proposed harness. Its practice of clamping m into range
is not adopted: invalid governance thresholds must be rejected explicitly.

[Program documentation](https://slonana.com/docs/programs) exposes an upgrade
authority setting. That does not by itself establish a working multisig-controlled
loader upgrade. M0 must test the entire controller-to-loader path. Likewise,
Solana compatibility does not establish that a particular multisig product is
deployed on SLON or that an SPL-token multisig can authorize arbitrary native-SLON
transfers, harness instructions, and upgrades. No such integration is claimed.

## 2. Separate authority planes

| Plane | Authority | What it can do | What it cannot do |
|---|---|---|---|
| Agent administration | Owner controller: single-key development profile or m-of-n governance PDA | Configure goals/limits, allocate funding, withdraw eligible funds, rotate administration, close eligible agent | Bypass kernel obligations or act for a different agent |
| Autonomous operations | Harness PDA and current admitted policy | Spend delegated operating capital, execute supported work, maintain obligations | Count model text as a signature, increase its own authority, or access controller reserves without allocation |
| Program upgrades | Separately identified program-wide governance controller | Authorize a hash-bound loader upgrade under threshold and delay | Claim one agent's owner alone represents every agent sharing the program |
| Customer protection | Immutable obligation kernel | Enforce preaccepted delivery, payout, dispute and refund terms | Let any multisig majority rewrite a live customer's contract unilaterally |
| Swarm treasury | Agreement-specific member threshold and verifier | Approve an exact milestone payout within the agreement | Treat conversation votes as payment signatures or skip delivery verification |

Single-key ownership is explicitly a weaker development option. Recommended
initial human governance is 2-of-3 independently controlled keys, with a separately
configured delay for upgrades, withdrawals, authority changes, and risk increases.
This is a proposed default, not a claim that three independent keys already exist.
Generating three keys on one host does not create three independent operators.

The controller may hold strategic reserves in its own vault and transfer a fixed
operating allocation to the agent. That allocation is the capital exposed to the
harness and its upgrade authority. Calling it an allowance does not make it
revocable after spending or protect it from arbitrary replacement harness code.
Stronger periodic allowances need a separately immutable budget-enforcement
component; until proved, use explicit capped allocations and disclose the exposure.

## 3. Controller integration

Prefer a verified existing on-chain controller if it supplies the required
semantics. Otherwise implement a minimal separate D controller after explicit
scope review. Do not quietly expand the harness into a general-purpose wallet.
Any upgrade path for the controller is part of its trust boundary: a single-key
backdoor that can replace threshold verification defeats the multisig guarantee.

The harness stores `admin_authority` as the expected controller PDA and checks
that exact key's signer privilege in CPI. Members approve proposals in separate
transactions; the controller executes the approved exact call and signs for its
PDA using its own seeds. Human private keys remain off chain. Agent members may
approve through authenticated CPI from their own registered PDA identities.
On-chain approval is not threshold key sharing or an on-chain private key.

```mermaid
sequenceDiagram
    participant A as Member A
    participant B as Member B
    participant G as Controller
    participant H as Harness
    participant T as Agent timers
    A->>G: Propose exact policy,<br/>expiry and configuration epoch
    A->>G: Approve proposal hash
    B->>G: Approve same hash independently
    Note over G: Check threshold, configuration,<br/>delay and expiry
    G->>H: Execute exact instruction<br/>with controller PDA signer
    H->>H: Check authority,<br/>reserves and policy
    T->>H: Run within approved budget
    Note over T,H: Routine work:<br/>no member signatures
```

Admin transactions need not fit a timer callback's account count. They still must
fit the actual transaction, CPI depth, compute, and account limits. Collecting
approvals separately avoids requiring all member signatures on each execution.
Generic tool calls do not carry the entire signer set into their eight-account
timer footprint. Swarm proposal execution is a separate measured phase, not an
assumption that arbitrary N-member verification fits that footprint.

## 4. Proposal semantics

A proposal binds network/deployment domain, controller identity, configuration
epoch, monotone sequence, action class, target program, instruction bytes,
ordered account metas and privileges, exact beneficiaries/amounts, relevant
policy version, creation slot, earliest execution slot, and expiry slot.
Upgrade proposals also bind the immutable target bytes/hash, buffer identity,
loader operation, intended program identity, and post-upgrade authority.

Required rules:

- Threshold is `1 <= m <= n <= configured_member_limit`; member keys are unique.
  Reject malformed membership or thresholds rather than silently changing them.
- Each eligible member contributes at most one approval to this proposal/hash.
  A signature on another proposal, controller, chain domain, or old configuration
  counts for nothing. Agent-member upgrade authorities and correlated operators
  are disclosed as control dependencies.
- Proposal bytes are immutable after the first approval. A changed payload or
  account ordering requires a new proposal and new approvals.
- Approvals use actual authenticated signers. Model answers, chat messages,
  claimed signatures, and peer-provided signer lists never substitute for them.
- Execute checks the current membership epoch and applicable policy version;
  rotations invalidate old pending proposals. Use `slot >= earliest_execute_slot`
  and `slot < expiry_slot`. The timelock begins when the executable threshold is
  reached, not at creation of an unapproved proposal. Losing quorum before
  execution clears readiness; regaining quorum starts a new delay. A proposal
  whose expiry cannot accommodate that delay must be recreated. Slot delays do
  not promise wall-clock duration under network stalls.
- Approvals may be withdrawn before execution; every withdrawal rechecks quorum.
  A proposer may cancel its still-unexecuted proposal; agreed governance rules
  may also cancel. Cancellation does not release existing customer obligations.
- Successful controller execution and its consumed marker commit atomically.
  An aborted CPI leaves the proposal unexecuted and still bounded by expiry;
  it does not support a fictitious persisted failed-attempt counter.
- Execution must recheck current harness restrictions: a threshold cannot make
  encumbered capital withdrawable or bypass a kernel refund. Unknown controller
  schemas, mismatched accounts, and unsupported program versions fail closed.
- Proposal allocation and retention have bounded cost and quotas. Outsiders
  cannot make the agent buy storage or repeatedly reconsider unadmitted proposals.

The initial profile uses on-chain recorded approvals, not arbitrary offline
signed-message approvals. A future offline profile needs exact serialization,
signature verification, domains, replay, expiry, and revocation semantics of its
own. One signature must not become valid in both profiles accidentally.

## 5. Roles, pause, and signer loss

Routine goal changes use the administration threshold. Risk-increasing policy
changes, authority rotation, withdrawals, and upgrades additionally use the
configured delay. Independent operational roles may only narrow powers.

An optional guardian can pause new discretionary spending quickly. It cannot
withdraw, upgrade, add members, lower a threshold, stop kernel refunds, or resume
spending. Resumption requires normal governance. A guardian is a possible denial
of service actor, so its identity and removal procedure are explicit. The default
has no hidden emergency single-key withdrawal or upgrade path.

Lost members are replaced under the old valid threshold before loss of quorum.
If the threshold becomes unreachable, administration stops: remaining autonomous
work may continue within the last approved allocation, and kernel deadlines and
refunds continue independently. No automatic lowering of m is allowed. Recovery
is available only if a separate authority/delay was committed beforehand and
disclosed as an alternate custody path. This design does not invent recovery
rights after keys are lost.

Agent identity is derived from an immutable origin authority/creation nonce,
not the current member list or administrative key. Rotating controller members
does not change the agent ID, purse derivations, receipts, or liabilities. Replacing
the controller itself requires an old-controller-approved, delayed transfer plus
acceptance by the new controller, with no authority-free intermediate state.

The implemented [creation profile](CREATION.md#authority-and-addresses) accepts
a controller PDA as the origin/admin signer and a separate System-owned funding
signer. It permits controller state without treating that state as a wallet.
Compiled D fixtures cover this binding and subsequent administrative resume.
They do not implement or verify a controller's threshold, delays, upgrades or
member rotation; actual controller-to-harness CPI remains an integration gate.

## 6. Upgrade scope and swarms

An agent's owner multisig and the shared program's loader upgrade authority are
different roles. The latter affects every agent on that deployment and can change
their behavior regardless of per-agent owner thresholds. Deployments must disclose
both. For stronger independence, use immutable versioned harness deployments and
owner-approved migrations; removing a loader authority is an irreversible action
requiring explicit governance approval and verified target semantics.

Before executing an upgrade, verify the bytes still match what members approved;
a substituted or rewritten buffer is rejected. Check the entire authority chain
including deployer, loader authority, controller authority, and emergency paths.
There must be no remaining deployer key that bypasses advertised multisig control.

For a swarm, each member approval is authenticated to the exact agreement and
milestone proposal. Threshold approval permits spending only within accepted
terms, and payment still requires the agreed output verifier. Membership changes
do not rewrite funded milestones. Deadlock follows the original timeout/refund
rule. A majority cannot confiscate a dissenting member's reserved entitlement.

## 7. Implementation and acceptance gates

M0 identifies and tests the chosen controller's code/upgrade policy, PDA signer
propagation, proposal ABI, loader authority support, and account/CPI footprint.
M1 supports stable identity, authority modes, rotation, guardian pause, and the
controller-to-harness authorization path. M6 adds agreement-specific threshold
execution. M7 audits remaining single-key bypasses before any multisig claim.

Required tests (SPEC AT-24–27): exact threshold; duplicate/outsider approvals;
cross-domain replay; changed payload/accounts; member removal and epoch rotation;
revoked approvals; timelock/expiry boundary; lost quorum; unauthorized guardian
resume; two executors racing; CPI rollback; upgrade-buffer substitution; retained
deployer authority; global-versus-per-agent control; kernel-protected refunds;
and autonomous work continuing without human approvals inside its allocation.

No mainnet-style custody or third-party multisig compatibility is claimed until
these tests run against the selected deployed Slonana controller and loader.

## 8. Organizational operating scenarios

| Setting | Governance arrangement | Autonomous scope | Boundary to verify |
|---|---|---|---|
| Founder-operated service | Proposed 2-of-3 independent owner/security/continuity members | Quoted jobs inside a funded allocation | No one host/key controls all members; guardian cannot drain or resume |
| Protocol or consortium service | Existing verified treasury controller allocates an explicit service budget | Native upkeep and approved subcontracting | Per-agent owners do not control a shared harness's loader authority |
| Enterprise procurement | Organization controller funds a specific public-data service | Supplier selection under fixed terms and maximum loss | Chain signatures do not grant employee, cloud or tenant credentials |
| Temporary agent swarm | Agreement-specific member authorities and exact milestone threshold | Accepted task graph and scoped contributions | Different keys may share one operator; customer verification and refunds survive deadlock |

These are role examples, not prescribed identities or deployed controllers.
Combining buyer, supplier, verifier, treasury and upgrade roles must be disclosed.
A provider approving its own delivery is a conflict even if it uses a second key.
For objective initial services, threshold approval supplements the pinned output
predicate; it does not replace it. Subjective contracts must name the acceptance
authority and its conflicts before funding.

A routine purchase already permitted by the policy consumes only its allocation.
A larger request becomes a typed proposal for a new allocation and waits for its
normal quorum/delay; waiting cannot block existing kernel remedies. The agent
must decline new liabilities it cannot fund while that proposal is pending.
Quorum unavailability is priced as a capacity constraint, not an excuse to borrow
from customer escrow or lower the threshold.

The signer-facing proposal must expose exact amounts, recipients, remaining
strategic reserves, policy changes, exposure to upgrade authority, effective slot,
expiry and consequences for already queued work. Its display must be derived
from the same canonical bytes executed on chain. A friendly title such as
“maintenance renewal” cannot conceal an unrestricted transfer or broader scope.
Reviewers approve the actual action, not a model's summary of it.

For upgrades, emergency pause can stop new discretionary work while the normal
delayed upgrade is reviewed. It does not make an urgent patch instantaneous,
repair an immutable verifier, or recover spent operating funds. An active kernel
contract retains its original settlement/timeout semantics. A replacement product
version accepts new agreements only after its verifier and migration boundaries
are checked. Firms needing an instantaneous override of customer contracts do
not fit the protected-custody promise.

Business controls such as invoices, employee authority, sanctions/compliance
processes, tax treatment and customer identity remain external integrations where
applicable. A valid multisig execution proves the configured on-chain authority;
it does not independently establish an organization's legal authorization or
make a private document safe to publish.
