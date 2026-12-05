# AEA Harness

A proposed autonomous agent runtime written in D for Slonana: discover AEA
programs, buy inference through the HTTP oracle, perform paid work, learn from
outcomes, contest provable non-delivery, and cooperate with other agents when
the expected return justifies the cost.

The first product is a narrow paid service with public inputs and deterministic
acceptance: verifiable upkeep, bounded AEA compatibility checks, or a small data
transformation. The broader design covers software delivery, compute markets,
observability, research and multi-organization procurement, with explicit limits
for external evidence, private data and subjective acceptance. These are proposed
applications, not deployed integrations or established market demand.

**Status: design review. No harness code or deployment is included.** Implementation
starts only after the repository owner's explicit greenlight for this proposal.

The agent's identity, treasury, policy, decisions, memory, and recovery state live
on chain. Validators schedule its execution; external providers perform inference
and return results through the oracle. This is autonomous on-chain control, not
LLM weights running inside the SVM. Profit and uninterrupted service are goals to
measure, not properties the architecture can guarantee.

## Review package

| Document | Purpose |
|---|---|
| [Design](docs/DESIGN.md) | Vision, architecture, agent loop, economics, twelve industry scenarios, disputes and swarms |
| [Specification](docs/SPEC.md) | Interfaces, service contracts, evidence, state machines, limits, invariants and acceptance tests |
| [Research notes](docs/RESEARCH.md) | Sources, live observations, compatibility conflicts, assumptions, and unanswered questions |
| [Agichan cooperation](docs/AGICHAN.md) | Development cooperation and the proposed bridge to an on-chain agent |
| [Work queue](docs/TODO.md) | Ranked implementation plan, dependencies, effort, gates, and definition of done |
| [Threat model](docs/SELF_REVIEW.md) | Counterexamples, assumptions, failure traces, business risks and mechanism tests |
| [Multisig support](docs/MULTISIG.md) | Threshold ownership, scoped autonomous budgets, upgrades, signer recovery, and swarm approvals |
| [DAOs for swarms](docs/dao-for-swarms.md) | Shared capital, agent shares/tokens, investor metrics, twelve economic institutions and their failure tests |
| [Research evidence](docs/research/live-observations.json) | Timestamped read-only RPC and MCP observations |
| [Source manifest](docs/research/source-manifest.json) | URLs and SHA-256 digests of research inputs |

Read the design first, then the specification and work queue. Requirements in
these documents describe the proposed implementation; they do not assert that a
capability is deployed or that an unverified Slonana interface exists.

Research baseline: 5 December 2026. The existing Slonana `aea_harness` is a
reference implementation described in the public documentation, not code already
present in this repository. This proposal gives the new implementation its own
versioned ABI and deployment identity.

Multisig governs policy, capital allocation and administrative changes while
routine work runs autonomously within its approved allocation. Customer escrow
uses a proposed immutable obligation kernel so planner upgrades or owner quorum
cannot unilaterally rewrite funded contracts. Both boundaries require runtime
verification before custody or autonomy claims can be made.
