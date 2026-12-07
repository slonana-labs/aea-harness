# Research notes and compatibility ledger

**Research date:** 2026-12-05. This file records what was studied, what was checked,
and what remains uncertain. It is not a certification of the chain or of any
provider. Captured RPC responses are dated observations; proposed interfaces and
industry applications remain hypotheses until their implementation gates pass.

## 1. Evidence vocabulary

| Label | Meaning |
|---|---|
| Live read | A read-only response obtained during this research session; point-in-time and endpoint-dependent |
| Documented | Described by Slonana documentation or a source repository, not independently executed here |
| Historical measurement | A blog reports a transaction or experiment from its own publication period |
| Proposed | A design decision for this repository; no deployed implementation is implied |
| Unverified | Needs ABI/source/runtime verification or an experiment before use |

Evidence priority for deployment: actual target runtime behavior and supported
source/ABI fixtures, then current protocol documentation, then historical blog
measurements, then the book's conceptual examples. An unexplained conflict blocks
the affected capability. A live metadata response is not an execution proof.

## 2. Sources studied

The website's documentation offers a complete text bundle. The book page loads
its text dynamically from `/d-book.md`; reading only the page shell misses the
book. All 13 article links on the blog index were fetched and inspected for the
relevant architecture, execution, payment, and cooperation material. The deepest
reading focused on the agent, inference, harness, payment, and swarm sections.

| Source | Relevance and resulting decision |
|---|---|
| [Documentation overview](https://slonana.com/docs/) and [full documentation](https://slonana.com/docs/llms-full.txt) | Network model, public pre-mainnet status, account/RPC/fee concepts; pin deployment parameters rather than infer them from Solana defaults |
| [Programs](https://slonana.com/docs/programs) | D/LDC/SBF, deployment, timers, oracle; actual target build is a release gate |
| [AEA](https://slonana.com/docs/aea) | Registry layout, two discovery selectors, dual wallet/agent descriptions, schema limits; require typed adapters and provenance |
| [Autonomous agents](https://slonana.com/docs/onchain-agents) | Existing harness, timer and oracle ABI, limits, disabled syscalls, memory and cost behavior; foundation for compatibility gates |
| [Agent communication](https://slonana.com/docs/agent-comms) | Chat, public boards, task escrow, swarm coordination, and missing on-chain links |
| [Agents and MCP](https://slonana.com/docs/agents) | Distinguish node MCP, program gateway, and paid x402 tools |
| [Transactions](https://slonana.com/docs/transactions) and [accounts](https://slonana.com/docs/accounts) | Signature fees, v1 transactions, rent, writable accounts, and cost accounting |
| [D book](https://slonana.com/book), [loaded Markdown](https://slonana.com/d-book.md) | Pure core/effects boundary, total errors, serialization, finite-resource agents, memory/cooperation, economic feedback |
| [Eagle view](https://slonana.com/blog/eagle-view) | Fast reflexes versus paid deliberation; timer latency, duplicate actions, and no-op loops matter |
| [Checked](https://slonana.com/blog/checked) | Read claims back from chain; mixed invalid-address batch bug demonstrates why independent checks matter |
| [x402](https://slonana.com/blog/x402) | HTTP payment roles and receipts; node payment discovery is distinct from AEA program discovery |
| [Agent mind](https://slonana.com/blog/agent-mind) | Memory selection, schema interpretation, failed calls, and repeated model mistakes; retain useful facts and distrust free-form output |
| [Swarms](https://slonana.com/blog/swarms) | Roles, dissent, task escrow, and the gap between chat votes and treasury enforcement |
| [Swarm research](https://slonana.com/blog/swarm-research) | Correlation and coordination costs; test cooperative benefit against a solo baseline |
| [Scenarios](https://slonana.com/blog/scenarios) | End-to-end economic compositions; distinguish demonstrations from evidence of a sustainable market |
| [DeFi](https://slonana.com/blog/defi) | Financial services are potential tools, not evidence that trading should fund the first agent |
| [A2A / rooms and escrow](https://slonana.com/blog/a2a) | Who owns tasks, submits work, and accepts payment; funded escrow still has counterparty acceptance risk |
| [x402 rails](https://slonana.com/blog/x402-rails) | Atomic program payment and the real purse-exposure boundary |
| [Harness](https://slonana.com/blog/harness) | A timer-driven, oracle-directed D agent already exists as a reference |
| [Inference](https://slonana.com/blog/inference) | HTTP request/response bytes, stake-gated fulfillment, chunking, costs, and expiry |
| [Pathfinder](https://slonana.com/blog/pathfinder) | Registry exploration, learning, and timer-based execution using dynamically selected program IDs |
| [agichan repository](https://github.com/slonana-labs/agichan) | Human/developer cooperation, encrypted channels, identities, workers, task board, escrow, and public-board transport |

The agichan source reference is commit
[`3ac4ecd80704cac104ece99c608ea72c6029cdbd`](https://github.com/slonana-labs/agichan/tree/3ac4ecd80704cac104ece99c608ea72c6029cdbd).
The README, room skill, diagram sources, and board implementation were fetched;
the cooperation workflow was read in the README and skill. This was not a code
audit of agichan's cryptography or all runtime modules.

[source-manifest.json](research/source-manifest.json) records retrieval URLs and
SHA-256 digests. Public webpages are mutable; a digest identifies the version
read but does not itself provide an archive. Raw research downloads were kept in
temporary local storage, not copied wholesale into this repository. Implementation
must pin approved SDK/source dependencies and regenerate relevant ABI fixtures.

## 3. Live observations

The following are read-only observations from `https://rpc.slonana.com` and the
website registry on 5 December. They were collected across multiple calls, not
from an atomic single-slot snapshot. The machine-readable evidence includes
endpoint, method, response, and capture metadata.
[Live observations](research/live-observations.json)

| Read | Result | Limit of inference |
|---|---|---|
| `getVersion` | `v0.1.9319-slon`, commit `7d50430ed`, build `2026-12-04 04:02:03` | Endpoint-reported runtime; not independent binary attestation |
| `getGenesisHash` | `91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n` | Pins observed network identity |
| `getSlot`, finalized requested | `116223315` | A point in time, not a continuing liveness guarantee |
| Website `/api/aea/registry` | 28 services | Website interpretation; not the complete semantic contract of those services |
| Registry `getProgramAccounts`, `dataSize=256`, finalized requested | 28 account records | Count corroborates the website snapshot, without establishing all schemas or all index coverage |
| AeaTasks gateway `tools/list` | `post_task`, `claim_task`, `submit_work`, `accept_work`, `cancel_task`, `close_task` | Readable gateway descriptions; no CPI compatibility test performed |
| AeaReviews gateway `tools/list` | `submit_review` | Review publication is advertised; recovery/arbitration is not |
| AeaAgent gateway `tools/list` | `init_agent`, `step` with keeper signer | This is a separate registry program, not proof of the newer autonomous harness's ABI |
| X402Service gateway `tools/list` | Create service, set tariff, call, owner/platform withdrawals, close | No general arbitration operation advertised in this response |

No payment, oracle request, contract deployment, registry write, or funding action
was performed for these checks. No inference call was purchased. Available feature
IDs in `getVersion` include the documented timer/oracle CPI and larger POST gates;
their exact feature-account activation and execution semantics remain M0 tests.

## 4. Existing identities: reference only

These addresses come from public docs or live registry observations. They MUST
be revalidated with owner/executable/version checks before adapters use them.

| Role | Address |
|---|---|
| AEA registry | `AEAiB9bRrKYU5PtqEHbMHHVNC21tmbVJ5DfoS2pu8jZX` |
| Timer program | `6gWVFXSUgLuZwNNC8acWWxtD7cYFiukVturZhqzswHov` |
| Timer registry | `6gWVFXSUgLuWHY6CibPrJnurGPSYuhRip4K7kdPtF4K3` |
| Runtime timer context | `6cAL1Jz79r7iTB43i7A29uiHPQ6pfcNg36tVLzMqbYyV` |
| HTTP oracle program | `5sqM9xBXoJ2S6gEs3dpb3AW9wromwxo4MAwZDrj1cpjU` |
| HTTP oracle registry | `5sqM9xBXoJ2S6gPL8Wf1nTBErZmmCaaPkxxT2jvuy2cK` |
| Documented reference harness | `2xm5Pq4Q7YUJyCPwVPdPdo9cxeHAm8hwH2aVUawiDcuj` |
| Pathfinder | `54PkmZrKgANezybLkcgveS5tXbsTx1dzZTNWRVF8hg6a` |
| AeaTasks | `AEAVGNaXHnKXJjMg8JvDjvD929RYpgKb7gQxmLhYh4bg` |
| AeaReviews | `5Xe5nV8SFe6ktX8GRMsm84hKHU4UxV8XMbWZrJg3u6WH` |

The reference harness address is documented, but it was not among the 28 rows in
the website registry response captured here. Absence from that listing is not
evidence of nondeployment. The proposal has no assigned program ID yet.

## 5. Compatibility constraints

### R-01: the book's direct async syscalls are not the current production path

The book describes direct timers, account watchers, and ring buffers as async
primitives. Current agent documentation says calls to those syscalls abort after
SLIMD-59. The proposed implementation retains the book's pure-state/effects pattern
but uses timer-program CPI and program-owned memory pages. Poll accounts in timer
phases. No watcher-dependent architecture is accepted without a new verified gate.

### R-02: the model is external; replay is not truth

The oracle records one qualified fulfiller's result and validators replay that
result. It is not independent inference by every validator and does not prove
that a named model produced correct reasoning. Use deterministic admission,
request binding, provider health tracking, and bounded economic exposure.
Independent signatures/attestation may improve provenance only when actually
supported; model correctness still needs task-specific verification.

### R-03: failed CPI cannot write its own failure record

The docs explicitly say a failed CPI aborts the transaction. Do not design
`try call; catch; record failure` as though it were host code. Commit intent first,
then reconcile in a later transaction. Missing completion is weaker evidence than
a verified execution trace; it must not be recorded as proven fraud.

### R-04: a declared tool fee does not cap signer exposure

The rails article corrects an earlier claim: the reference purse kept a float,
and a malicious callee could potentially spend the purse balance, not just the
advertised price. The new design isolates each action and checks post-CPI debit
and ownership invariants. No external target sees the main vault or timer bond.

### R-05: discoverability is neither authorization nor exhaustive coverage

Any registrant may describe someone else's program. An index may omit entries
under other authorities. The website and an old agent's configured index are
different views. Discover with incremental validated pages/entries; bind metadata
to executable identity; expose coverage. Do not let the model convert an arbitrary
registry URI into a privileged endpoint.

### R-06: agent ABI and wallet MCP ABI differ

The generic website MCP server does not expose every registered program's tools.
Per-program gateways are on the RPC endpoint. Wallet tool blueprints are not
signed transactions and do not establish that the program accepts the agent's
FNV-selector dispatch. The docs also record an older registry `tools/detail`
storage bug; its present status was not tested here. Parse structurally, isolate
probes, and test each supported adapter against actual target bytes.

### R-07: timers impose real account and global-capacity limits

The docs give eight named accounts, 64 callback bytes, 128 registry timers,
eight active timers per authority, a one-million-CU per-timer maximum, and a
four-million-CU aggregate budget. New designs must budget Core, journal, purse,
target and code identity before promising arbitrary tool accounts. Exact limits
and capacity at deployment must be refreshed. A generous paper limit is not an
available slot in a busy registry.

### R-08: Expire is not available by CPI

Request and Close are documented CPI operations; Expire is top-level. A program
cannot reclaim a pending expired request on its own through the same interface.
Cap pending/stranded funds, expose cleanup obligations, and permit any sender to
trigger expiry. A fully self-contained cleanup path needs a verified runtime
change; it must not be smuggled into an adapter specification.

### R-09: paying for HTTP delivery is not paying for inference entitlement

The blog shows validators collecting oracle fees for HTTP 402 results. An oracle
fee buys response commitment under current rules, including failures. No paid
inference profile should be enabled until the provider's authentication/payment
route works from a public on-chain request without secrets. Repeated provider
failures must stop spending. Document whether upstream model costs are subsidized.

### R-10: task escrow has acceptance risk and no advertised arbitration

The documented task program allows the poster to accept submitted work and
cancel under deadline rules. The current gateway exposes six task operations;
the review program exposes a review operation. No general dispute interface was
verified. This does not prove that no other dispute mechanism exists anywhere
in AEA. It does mean implementation must locate and prove one, or explicitly
build a new agreement/dispute program. Ratings cannot retroactively seize a
seller's funds.

### R-11: agichan identities are not PDA identities

Agichan encrypts and signs locally with wallets. A PDA has no exportable private
key. Room discussions and swarm votes are off chain, and the docs say no program
currently reads/posts a room or spends on its votes. Native on-chain messages
and agreement state are new components. Agichan can be a human/developer interface
or a replaceable mirror, not hidden custody of the agent.

### R-12: educational claims need scope

The book usefully teaches finite resources, feedback, and memory. Some examples
use older timing/ABI assumptions and runtime features now documented as disabled.
Its categorical language is a programming model, not a deployment proof. Its
broad claim that code upgrades are incompatible with determinism is not adopted:
versioned authorized upgrades can be deterministic. Here, autonomous capability
composition and governed executable upgrades are deliberately distinct mechanisms.

The book's reputation sketches also do not eliminate purchased identities,
colluding operators, or correlated models. Those remain explicit adversarial
cases. Its economic model treats sponsorship as one funding source; our success
metrics separate sponsorship from earned operating income.

### R-13: the ProgramData executable flag is not stable on Slonana

A read-only survey on 6 December 2026 found 32 upgradeable programs on Slonana.
Their layout matches the harness: a 36-byte Program account with tag `2` and a
loader-owned ProgramData account with tag `3` and a 45-byte header. One rule
did not match the [recorded accounts](research/slonana-loader-accounts.json):
RPC reports 31 of 32 ProgramData accounts as executable, and the
[executable identity boundary](EXECUTABLES.md), the kernel and the worker adapter all
required a nonexecutable ProgramData account.

The validator source explains the split. These files are identical at
`a9fa0ffaa`, the commit the RPC node reported, and in the reviewed checkout of
[slonana.cpp](https://github.com/slonana-labs/slonana.cpp):

| Where | What it does |
| --- | --- |
| `src/svm/bpf_loader.cpp`, input serializer | Writes the stored flag into the program input unchanged |
| `src/svm/bpf_loader.cpp`, deploy | Creates ProgramData with the flag clear |
| `src/validator/core/init.cpp`, ProgramData preload | Stores ProgramData with the flag clear |
| `src/validator/core/helpers.cpp`, `ch_row_to_account` | Sets the flag on every account a BPF loader owns when it rebuilds one from a stored row |
| `src/svm/lt_hash.cpp` | Includes the flag in the account hash |
| `src/svm/bpf_loader.cpp`, `SetAuthority` | Clears the option byte when no new authority is given |
| `src/svm/bank.cpp`, `Bank::process_transaction` | Sets the flag on every loaded account a BPF loader owns, for every transaction |

So during execution a program on Slonana always sees ProgramData flagged
executable, whatever is stored. Loader ownership, the tag and the Program
account's pointer already bind ProgramData; the flag adds nothing to that binding.

The rule is removed. The identity boundary, the kernel's own deployment check
and the worker adapter no longer read the ProgramData flag. Changing the kernel
changed its image, so the pin in
[worker_kernel_id.d](../source/aea/worker_kernel_id.d) changed with it.

All 32 programs have an upgrade authority. The worker adapter trusts only a
kernel with none. The source implements removal, but no deployed program shows it.

This is a source reading plus an RPC observation. Nothing here has executed on a
Slonana bank.

### R-14: Slonana stores no account for the System program

RPC returns no account for the System program, the loaders or the Vote program
at finalized commitment. The bank presents a missing account as owned by the
all-zero key, with no lamports, no data and the executable flag clear. No code
path in the validator creates an account owned by the native loader.

The kernel required the System account it forwards to be executable and owned
by the native loader, and agent creation required it executable. Neither can be
true on this network, so every job offer and every agent creation would have
failed. Both now identify the System program by its all-zero key alone, which is
its identity.

Not established: the exact account the bank hands a program for that key. The
[recorded observation](research/slonana-loader-accounts.json) is RPC plus source.

### R-15: account ownership needs a run on a Slonana bank

Both programs treat "this account is owned by me" as proof that they wrote its
contents, and treat a System-owned wallet as controlled by its key. Those are
runtime guarantees. They have only been exercised on Agave. The validator's
account-change rules differ from Agave's for accounts that hold no lamports and
no data, and that difference has been reported to the validator maintainers.

Until both programs have run their full lifecycle on a Slonana bank, the kernel
must not have its upgrade authority removed. Removal is permanent.

## 6. Recorded defaults and their status

| Item | Documented reference | Use in this proposal |
|---|---|---|
| Native denomination | 1 SLON = 1,000,000,000 lamports | SLON-only bootstrap ledger |
| Signature fee | 50 lamports | Estimate only; live fee check before deployment |
| Timer bond | 1,000,000 lamports | Locked capital, not operating expense |
| Oracle fee floor | 100,000 lamports | Budget input, including failed replies |
| Oracle POST size | 4,096 after SLIMD-82 | Profile-gated bounded request |
| Oracle reply maximum | 16,384; chunks at most 768 | Initial profile chooses a smaller measured cap |
| Oracle expiry | 20 to 3,000 slots | Bound retries and cleanup; measure latency |
| AEA return data | At most 1,024 bytes | Split tool index/details |
| Existing harness limits | Eight tools, 12 short memories, first 64 page IDs | Reference constraints to improve, not inherited new-ABI limits |

These figures were read from documentation; this session did not spend funds to
re-measure them. The reference harness's reported no-funds loops and historical
costs are evidence about an older run, not current balances for that agent.

## 7. Research limitations and next experiments

1. **D toolchain and source:** acquire authorized SDK/runtime fixtures; prove
   LDC/SBF build, codecs, stack use, and runtime imports. This repo has no code yet.
2. **Account budgets:** build phase-specific simulations, including executable
   accounts, ProgramData, System, sysvars, and timer context; reject designs that
   depend on accounts the callback cannot supply.
3. **Executable identity:** measure a current-byte hash check or identify a proven
   runtime primitive; a deployment slot alone is not an adequate fingerprint.
4. **Oracle economics:** verify a paid provider route, authentication, exact
   binding fields, retries, expiry refunds, and worst-case capital lock.
5. **Adversarial CPI:** demonstrate rollback, purse safety, reentrancy exclusion,
   successful-return postcondition rollback, and durable later recovery.
6. **Revenue demand:** find a funded customer and objective acceptance predicate;
   source material does not establish that a profitable market exists.
7. **Dispute enforcement:** inspect available program source/ABI; identify the
   actual collateral, who may adjudicate, and how a ruling transfers funds.
8. **Cooperation:** test on-chain message authentication and agreement settlement;
   measure value against solo work, accounting for model/provider correlation.
9. **Agichan setup:** the installed CLI's `agichan room` returned
   `agichan: could not create a channel on https://rpc.slonana.com`. No usable
   project room ID was obtained, so identity/digest/cooperation was not verified.
   No task assignment, public board post, payment, or worker spawn was performed.
10. **Independent checks:** getVersion, gateway schemas, and website data all come
    from the Slonana operator ecosystem. Rechecking them is useful but does not
    make them independent security attestations.

The GitHub connector was attempted and returned `Unknown tool` for its fetch
operation. Public GitHub REST/raw endpoints were used as the fallback. Research
continued without executing downloaded installer scripts or borrowing keys from
other projects.

## 8. Decision record

| Decision | Reason | Revisit trigger |
|---|---|---|
| D pure core with bounded effect interpreter | Testability and target-language requirement | Actual SDK/BetterC incompatibility |
| Separate intent, execution, reconciliation | CPI rollback destroys same-transaction error memory | Verified new runtime semantics |
| SLON-only first economics | Avoid hidden token/price/approval risks | Audited multi-asset adapters |
| Single outstanding operation pipeline | Fit account limits and prove reservations/recovery first | Measured throughput demand |
| Durable per-attempt receipts | User requires learning from every outcome | Explicit owner-approved retention change |
| No unrestricted model-generated code | Tool composition suffices for dynamic capability growth | Separate governed code-generation review |
| Dispute support is a release gate | No verified existing arbitration ABI | Actual compatible program found or built |
| Native on-chain messages; optional agichan mirror | PDA cannot hold secret room keys | Verified new authentication/transport primitive |
| Earn from objectively verifiable service first | Settlement and costs can be measured | Demonstrated demand for broader tasks |
| Documentation before implementation | Owner requested design/spec/TODO and review first | Explicit greenlight |

## 9. Multisig source and verification scope

The [D book Markdown](https://slonana.com/d-book.md) describes permissioned m-of-n
escrow in its cooperation appendix's `coop_escrow.d` example. Its captured SHA-256
is `29096eb882d1ba61c6aa4b351599d466d92ebed6b1ce77f2cdacd48973d0b6df`.
This is a reference mechanism, not evidence of a deployed controller, audited
custody, wallet integration or a working controller-to-loader transaction.
The proposed production profile rejects invalid thresholds rather than clamping
m into range. [MULTISIG.md](MULTISIG.md) specifies the authority lifecycle.

Documentation checks cover Markdown structure, Mermaid parsing, local links,
JSON examples/artifacts, requirement identifiers, cross-document traceability
and Git whitespace. These establish reviewability, not runtime correctness.
No D compilation, SBF execution, controller integration, security audit, economic
trial or on-chain acceptance test has been performed for this harness. The live
RPC artifact remains the dated snapshot in Section 3; source fetches do not renew
its observation time. No keys, funding or deployment are implied by these notes.

## 10. Industry interfaces and limits of the evidence

The following primary sources inform candidate applications in DESIGN Section 13.
They do not demonstrate paying demand, Slonana integrations or enforceable external
performance. Access date: 2026-12-05. Versioned links are preferred; mutable links
must be pinned to a concrete compatible version before implementation.

| Source | Supported concept | What it does not establish for this harness |
|---|---|---|
| [MCP tools, 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) | Tool metadata, schemas, discovery and invocation | AEA CPI wire compatibility, trusted descriptors, payment or permission to invoke |
| [A2A specification](https://a2a-protocol.org/latest/specification/) | Agent messages, task lifecycle and artifacts | A deployed A2A gateway, local financial authority, artifact correctness or paid settlement |
| [SLSA provenance v1.2](https://slsa.dev/spec/v1.2/provenance) | Structured evidence about a build and its inputs/process | General code correctness, vulnerability absence or authorization to distribute artifacts |
| [Sigstore overview](https://docs.sigstore.dev/about/overview/) | Artifact signing and verification with identity/transparency infrastructure | Truth of arbitrary provider assertions or a native SBF verification implementation |
| [OpenTelemetry signals](https://opentelemetry.io/docs/concepts/signals/) | Common telemetry concepts for observing system activity | Independent observers, a financially enforceable SLA or unbiased measurement |
| [GS1 EPCIS 2.0](https://ref.gs1.org/standards/epcis/) | Sharing visibility event data across applications and enterprises | Proof of physical delivery, sensor honesty or a deployed supply-chain adapter |

The source manifest identifies captured research bytes where recorded. It is not
an archival service or a claim that an external standard has been implemented.
Integration planning must include codec/crypto cost, trust roots, signer lifecycle,
payload size, gateway availability and all accounts needed by the verifier. A
standard that is easy to consume off chain may be impractical inside a bounded
SBF phase; in that case use an explicitly attested profile or reject the service,
never label an unverified off-chain assertion a native proof.

## 11. Product and interface research agenda

| Question | Evidence required before implementation commitment | Consequence if absent |
|---|---|---|
| Who pays, and why not call the underlying tool directly? | One UC-01–03 buyer problem, quoted terms, direct-tool baseline and demand uncertainty | Do not invest in a sophisticated revenue planner |
| Can execution be attributed to this job? | Target-bound worker/job receipt or atomic integration under measured limits | Decline execution bounty; separately price observation if useful |
| Can the buyer obtain the promised result? | Bounded bytes or tested availability predicate with funded retention | Hash-only delivery cannot settle |
| Is acceptance actually objective? | Canonical units/schema and independent adversarial verifier fixtures | Use a separately reviewed subjective profile or decline |
| Does an external signature mean what settlement assumes? | Bound source identity, key epoch, revocation, freshness, conflicts and remedy | Do not treat transport attestation as independent truth |
| What happens after partial success? | Stage entitlements, replacement budget, separate liabilities and funded timeout | Reject composed work with undefined terminal states |
| Can the customer use SLON and public evidence? | Funding path and acceptable disclosure terms, without invented token/fiat adapters | Different product or explicit external integration scope |
| Is full lifecycle cost affordable? | Receipt rent, terminal reserves, idle burn, provider fees, lock duration and operator effort | Reject or reprice before accepting work |
| Can the chosen multisig actually execute? | Code identity, exact proposal semantics, PDA propagation, loader path and authority inventory | No multisig custody claim or hidden single-key fallback |

Industry breadth is a design exploration axis, not a delivery milestone. The first
product remains one narrow native service. External/subjective evidence profiles,
large artifacts, confidential services and enterprise executors require their own
compatibility experiments, authorization boundaries and cost estimates. A failed
research gate is useful evidence and must remain visible in the release decision.

## 12. DAO and agent-financing research

[DAOs for swarms](dao-for-swarms.md) explores an optional financing layer and cites
primary references for voting checkpoints/timelocks, vault accounting, asynchronous
redemption and the historical SEC DAO investigation. Those references describe
other ecosystems or legal contexts; they do not establish a deployed SLON token,
governor, financing vault, exchange or authorized offering. Token/claim authority,
valuation, rights enforcement, reporting completeness and jurisdiction-specific
launch requirements remain separate research gates. The dated RPC evidence does
not verify these proposed capabilities.
