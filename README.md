# AEA Harness

A proposed autonomous agent runtime written in D for Slonana: discover AEA
programs, buy inference through the HTTP oracle, perform paid work, learn from
outcomes, contest provable non-delivery, and cooperate with other agents when
the expected return justifies the cost.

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
| [Design](docs/DESIGN.md) | Vision, architecture, agent loop, economics, memory, disputes, swarms, and trust boundaries |
| [Specification](docs/SPEC.md) | Proposed interfaces, state machines, authorization, limits, invariants, and acceptance tests |
| [Research notes](docs/RESEARCH.md) | Sources, live observations, compatibility conflicts, assumptions, and unanswered questions |
| [Agichan cooperation](docs/AGICHAN.md) | Development cooperation and the proposed bridge to an on-chain agent |
| [Work queue](docs/TODO.md) | Ranked implementation plan, dependencies, effort, gates, and definition of done |
| [Adversarial self-review](docs/SELF_REVIEW.md) | Counterexamples, corrected assumptions, remaining blind spots, and required tests |
| [Multisig support](docs/MULTISIG.md) | Threshold ownership, scoped autonomous budgets, upgrades, signer recovery, and swarm approvals |
| [Research evidence](docs/research/live-observations.json) | Timestamped read-only RPC and MCP observations |
| [Source manifest](docs/research/source-manifest.json) | URLs and SHA-256 digests of research inputs |

Read the design first, then the specification and work queue. Requirements in
these documents describe the proposed implementation; they do not assert that a
capability is deployed or that an unverified Slonana interface exists.

Research baseline: 5 December 2026. The existing Slonana `aea_harness` is a
reference implementation described in the public documentation, not code already
present in this repository. This proposal gives the new implementation its own
versioned ABI and deployment identity.
