# Work queue and review gates

**Status:** implementation authorized; M0 is in progress. The bounded D core and
offline SBF probe pass their checks; live runtime, custody and product gates remain
open. [Implementation evidence](IMPLEMENTATION.md) records the exact scope.
Estimates below are engineering effort for one experienced contributor,
not a promised delivery date. External dependencies can dominate elapsed time.

## 1. Ranked decision queue

| Rank | Action | Impact | Effort / timing | Dependencies | Status |
|---:|---|---|---|---|---|
| 1 | Close M0 live-runtime, custody and buyer-value gates | Prevents building financial authority on unverified assumptions | Within M0 estimate; external evidence required | Approved design, compiled probe and explicit bounded pilot scope | **Current gate; local Agave proofs complete for creation and fixed-price settlement** |
| 2 | M0: prove D/SBF/runtime and immutable custody feasibility, account budgets, payable inference, and first product value | Tests whether the security boundary and business mechanism are implementable | 6–10 engineering days | Repository implementation authorized; actual runtime access required | In progress; see IMPLEMENTATION |
| 3 | M1: build deterministic core, treasury, journals, priority maintenance, codecs, recovery | Makes external actions bounded and obligations restartable | 5–9 days | M0 for custody integration | Pure transitions, funded creation and maintenance persistence tested offline; execution/custody integration pending |
| 4 | M2: implement registry discovery and safe typed CPI execution | Adds autonomous capability growth | 5–8 days | M1, executable identity proof | Durable scans, typed inventory, controller calls and delegated readonly choices implemented; paid economic selection pending |
| 5 | M3: oracle planning, memory retrieval, economic admission | Adds bounded deliberation and experience-based decisions | 5–8 days | M1/M2, proven inference entitlement | Public inference lifecycle and one-time readonly menu admission implemented; autonomous provider admission and economic planning pending |
| 6 | M4: implement immutable obligation kernel, settle paid work, fund the next cycle from earnings | Tests protected custody and the survival mechanism | 8–15 days plus demand validation | M3, M0 custody/value proof, customer, acceptance verifier | Kernel custody and settlement exercised on local Agave; harness worker admission and earning loop pending |
| 7 | M5: integrate or build enforceable AEA disputes | Makes covered misconduct recoverable | 5–15 days, scope depends on existing resolver | M2/M4, verified dispute contract | Not started; ABI unverified |
| 8 | M6: native messages and bounded swarm agreements; optional agichan mirror | Enables profitable cooperation without off-chain custody | 7–15 days | M4/M5, agreement settlement | Not started |
| 9 | M7: adversarial review, migration, capped pilot, evaluation | Tests survival and failure boundaries end to end | 5–10 days plus at least 7-day observation | M1–M6, explicit pilot budget/deployment authorization | Not started |

The owner has greenlit implementation; the initial scope follows M0–M4. M5–M7 remain
part of the full vision and final acceptance, with their own dependency checks.
Repository implementation is authorized. Deployment, paid oracle calls and funding
retain separate budget and release gates.

The [threat model](SELF_REVIEW.md) and [multisig design](MULTISIG.md) define release
blockers. An unsupported mechanism is a gate failure, not an implied extension
of these estimates. Effort ranges cover one native product from UC-01–03 and
assume a compatible reviewed controller can be reused. External attestation,
private artifacts, enterprise executors and industry-specific integrations require
separate scoping; the candidate industries are not all part of M0–M7.
If a new D controller is required, re-estimate that separate scope before coding;
do not hide a new custody subsystem inside the existing estimates.

The [DAO economic model](dao-for-swarms.md) has a separate
[financing queue and acceptance cases](#12-financing-and-agent-economy-validation). M0–M7 do not include token issuance, pooled
investment management, investor redemptions or financial offerings. Agent metrics
can build on the service receipts, but financing requires its own charter, custody,
accounting, authority and launch gates; this article does not authorize those actions.
Its EC-01–12 mechanism proposals have separate AE-01–12 experiments. Select at
most one against a concrete funded need and a direct-service baseline; conditional
demand, shared research and capability commissioning can be evaluated without
issuing equity. Financial participation and counterparty cover remain separate
rights/solvency/launch scopes, not additions to the bootstrap service budget.

## 2. Design package and authorization

- [x] Inspect repository state, applicable instructions, and available history.
- [x] Study Slonana blog, documentation, D book, and agichan source guidance.
- [x] Read live network identity/version, registry entries, and selected MCP schemas.
- [x] Write vision and architecture with Mermaid loops and interfaces.
- [x] Write proposed normative specification and acceptance criteria.
- [x] Record compatibility gaps, assumptions, risks, and research evidence.
- [x] Define cooperation workflow and disclose the current agichan setup failure.
- [x] Define a ranked implementation backlog and review gates.
- [x] Define threat cases, enforcement mechanisms and discriminating experiments.
- [x] Specify multisig control, protected obligations and autonomous allocations.
- [x] Define industry hypotheses, concrete service scenarios and evidence profiles.
- [x] Specify a bounded reference service, funded matching, complete outcome ledger,
  ordered objective, calibration profile and human/machine interface contract.
- [x] Owner reviews and greenlights implementation.

Documentation validation, Git revision, and push status are reported with the
review delivery. The M0 service probe does not imply that the autonomous harness exists yet.

## 3. M0 — prove the substrate

**Outcome:** a measured compatibility report, reproducible minimal D program, ABI
fixtures, and a funding worksheet. This milestone may revise the design if the
runtime cannot meet its stated properties.

- [x] Pin LDC, the SBF linker, copied linker script and license; compile the bounded
  pure core and check imports/globals with a reproducible build receipt.
- [x] Pin runtime source and implement bounded account-envelope decoding, role
  bindings and timer/oracle wire codecs with independent native/SBF fixtures.
  [Protocol evidence](PROTOCOL.md) does not establish actual CPI semantics.
- [x] Audit and implement bounded C CPI structures, exact account bindings,
  requested privileges and caller-PDA address comparison; execute the compiled
  bridge against ABI-checking test doubles. [Evidence and limits](CPI.md).
- [ ] Integrate typed timer/oracle adapters with actual runtime PDA derivation
  and CPI; prove constant-address compatibility for any new literal/table pointers.
- [x] Verify the original artifacts in external SBF interpreter/JIT modes with
  exact output checks, two stack-fill patterns and no heap; retain dated receipts.
- [x] Use D throughout repository tooling and tests; preserve the independent
  corpus and add D-generated cases, bounded interpreter checks and RPC inspection.
- [x] Implement CPI account refresh using original allocation offsets, including
  growth, shrinkage, repeated refresh, aliases and identity/privilege checks.
- [ ] Prove repeated CPI/resizing behavior with relevant runtime feature gates
  both inactive and active; local refresh tests do not prove runtime sync behavior.
- [ ] Verify actual Slonana loader execution, account/CPI semantics and measured
  worst-case resources; offline SBF execution does not satisfy this gate.
- [x] Stop reading the ProgramData executable flag in the identity boundary, the
  kernel and the worker adapter
  ([R-13](RESEARCH.md#r-13-the-programdata-executable-flag-is-not-stable-on-slonana)).
- [x] Identify the System program by its key alone in the kernel and in creation
  ([R-14](RESEARCH.md#r-14-slonana-stores-no-account-for-the-system-program)).
- [x] Give the worker adapter compiled rejection cases with an exact status each, run
  its kernel calls against the built kernel, and prove the cases can fail
  ([how](DEVELOPMENT.md#checks-for-the-worker-adapter)).
- [ ] Run the full kernel and worker lifecycle on a Slonana bank before removing
  the kernel's upgrade authority
  ([R-15](RESEARCH.md#r-15-account-ownership-needs-a-run-on-a-slonana-bank)).
  The kernel is deployed with its authority set (see [DEPLOYMENT.md](DEPLOYMENT.md#record)).
  `tools/local_kernel_bank.d` cannot be pointed at it, on purpose, so this is a new driver:
  it only accepts `http://127.0.0.1:PORT`, refuses the production genesis, reads a
  fixture marker, and signs with public fixture seeds. The live driver needs fresh
  random keys, funding from the deploy wallet in dust, and no genesis fixture. The
  kernel half needs no harness: `make test-kernel-bank` runs the `run` mode alone.
  The deployed kernel refuses offers until its authority is removed, so the rehearsal
  needs a throwaway copy under another program id (`make probe-live-offer` shows it).
  The copy exists and takes offers (DEPLOYMENT.md#rehearsal-copy). The local driver adds a
  ComputeBudget instruction; the live probe leaves it out, and a missing status means resend.
  Dust budget: a 1,280 byte job record needs 98,560 lamports of rent, a bare wallet
  8,960, a signature costs 50 (5,000 on Agave). A kernel-only run fits in 0.001 SLON.
- [x] Remove an upgrade authority on Slonana and confirm the ProgramData option
  byte becomes zero. Done on a rehearsal kernel copy (DEPLOYMENT.md#rehearsal-copy);
  the real kernel is still upgradeable, and the worker adapter requires an immutable one.
- [x] Read pinned network identity and validate required feature-account owners
  and activation slots; preserve timestamped evidence and rent quotes.
- [ ] Bind an actual deployment manifest and recheck it before activation.
- [x] Expose the harness's own accountless MCP list/detail descriptions and
  wallet/agent selectors, including separate controller/payer creation.
- [ ] Deploy and register the actual executable as AEA kind Agent; verify shared
  index membership, registry authority, code digest and every live MCP descriptor.
  Preserve signatures and slots in the [release manifest](MCP.md#registration-and-release-identity).
- [ ] Verify timer register/fire/cancel CPIs, account privilege behavior, context,
  IDs, bond refunds, and behavior of failed one-shot and missed periodic fires.
- [ ] Fit every proposed phase into the actual account and callback limits;
  include executable accounts, ProgramData, sysvars, and System where required.
- [ ] Measure a current executable digest check or prove an alternative runtime
  primitive; restrict the first target set to immutable programs if needed.
- [ ] Verify Request/Close CPI, response address/layout/chunking, full response
  parsing, Expire top-level cleanup, and exact charged/refundable amounts.
- [ ] Establish a provider endpoint that actually serves paid inference from
  oracle requests without public secrets; document provider versus oracle fees.
- [ ] Prove how account pages and transient purses are created and closed from
  PDA authority, including rent and allocation constraints.
- [ ] Identify reentrancy detection and rollback behavior with real CPI fixtures.
- [ ] Calculate CU, state/rent, timer bond, oracle lock, reserve, and cleanup
  requirements for one complete cycle; reject unbounded or unaffordable defaults.
- [ ] Diagnose agichan room creation separately; establish project identity/digest
  only in the correct project room. Never let this block core protocol research.
- [ ] Prove the immutable obligation-kernel boundary on the actual loader; verify
  the upgradeable harness cannot replace active verifiers or seize kernel funds.
- [ ] Establish a first customer problem, quoted price, acceptance predicate,
  competitor/direct-tool baseline, and full-cost worksheet before planner work.
  Treat controlled-wallet payments as mechanics, not evidence of outside demand.
- [x] Implement and test [BoundedAggregateV1](FIRST_SERVICE.md), including its
  323-byte maximum input, 347-byte maximum output, malformed/overflow cases and
  independent expected outputs.
- [ ] Exercise every financial outcome ledger against the eventual kernel and
  measured Slonana costs; illustrative accounting is not runtime evidence.
- [ ] Select exactly one of UC-01–03 for the commercial pilot. Record buyer, trigger, input rights, canonical
  deliverable, causal attribution, availability, liability cap, refund and evidence
  requirements. Prove these fit the account/compute/storage envelope.
- [ ] Demonstrate willingness to fund the service on SLON without assuming fiat,
  token conversion or an enterprise procurement integration already exists.
- [ ] Specify product pilot thresholds before outcomes are observed: minimum useful
  deliveries, maximum loss/idle burn, acceptable capital lock, direct-tool cost and
  required contribution margin. Record any demand still hypothetical.
- [ ] Demonstrate that an aborted CPI also rolls back a local retry counter;
  establish what the runtime actually bounds about one-shot failed invocations.
- [ ] Measure multiple-agent timer capacity and writable-account contention;
  include rescue scheduling and rotations, not only one happy-path agent.
- [ ] Identify a controller for m-of-n ownership; verify code/upgrade trust, proposal
  ABI, distinct approvals, CPI PDA signing, and loader upgrade compatibility on SLON.
  Review the book's `coop_escrow.d` reference without assuming a deployed ABI.

**Exit gate:** AT-01–04 substrate checks pass, with measured account/compute
budgets and one functioning inference payment profile. If a capability is absent,
record the exact limitation and revise/disable it before dependent work. No
unsupported syscall or assumed provider subsidy may be hidden in the prototype.
The custody/value gates must also pass before protected paid work is planned.
If no economically plausible product or custody boundary exists, revise the
product/profile before custody integration in M1–M4. Pure bounded codecs and
transitions can be developed independently while the runtime gate remains open;
they confer no spending authority or custody proof.

## 4. M1 — deterministic state, money, and recovery

**Outcome:** a D agent that safely holds capital, progresses bounded phases,
reserves obligations, and survives interruptions before touching unknown tools.

- [x] Implement explicit common-header, Core and action-metadata codecs with
  golden vectors, unknown versions, malformed lengths, overflow and zero rules.
  [State evidence](STATE.md) covers this partial layout, not the full account ABI.
- [x] Implement canonical executable snapshot and full-record codecs, intent/action
  hashes, permission/identity/metadata binding and serialized restart checks.
  [Snapshot evidence](SNAPSHOTS.md) is a tested component, not public execution.
- [x] Adopt full action records in funded creation, account loading and lifecycle
  writes; resize receipt storage to retain complete intent before journal reuse.
- [ ] Implement remaining account codecs, authenticated admission and role alias checks.
- [ ] Implement AgentCore, Policy, Treasury, TimerBond, purses, and account creation.
- [ ] Enforce the ordered objective, last-admission/mandate slots, protected
  distributions where applicable and bounded survival reserves; test AT-34.
- [ ] Implement lifecycle modes, pause/resume, goal/policy epochs, free-only
  withdrawals, initial activation, and wind-down rules.
- [x] Implement pure single-action reservation, completion, deadline, cleanup and
  archive transitions, pause/economic modes and fixed expense windows.
- [x] Implement const-input Slonad handlers, total result matching, bounded ordered
  effect plans and composition laws; match phase/outcome/command variants explicitly.
- [x] Compose Core/Journal invariants, agent admission and obligation handlers from
  named predicates and Result arrows; construct complete effect lists and typed
  successor patches without mutating caller state.
- [ ] Migrate remaining legacy transition constructors and business handlers to
  the same composition style while preserving wire formats, error classification,
  effect order and measured target budgets. Keep storage operations in bounded
  codec/value-construction/interpreter adapters.
- [x] Enforce pinned D formatting and lint across source, probes, tests and tooling.
- [x] Bound function complexity across all D modules; match lifecycle permissions,
  creation roles and persistence effect order explicitly, with separate arithmetic
  and account-boundary checks.
- [x] Bind supported maintenance/admin handlers to initialized accounts, runtime
  clock, treasury observations and the exact administrative signer; stage writes
  and append hash-linked complete terminal records with full postimage tests.
- [x] Implement funded canonical PDA creation, rent-qualified capped top-ups,
  prefunding preservation and wallet/controller origins with a separate payer;
  test System CPI ABI, failure postimages and serialized reload.
- [x] Check wallet and separate-payer creation, exact rent, PDA signatures,
  rollback and replay on a local bank. [Signed creation receipts](research/harness-creation-local-bank.json)
- [ ] Prove multisig controller CPI and measure worst-case creation compute on Slonana.
- [ ] Integrate executable snapshots with admitted tool calls, extend receipts
  with complete evidence, and prove actual-runtime restart/writeback/rollback.
- [ ] Implement committed ActionJournal, unique operation IDs, reservations,
  phase authorization, durable terminal receipt, and archive-before-reuse.
- [ ] Implement recovery timer, bounded scheduling rotation, duplicate handling,
  backoff, and public crank equivalence.
- [ ] Implement receipt pages and capacity reservation so memory pressure cannot
  erase active obligations or allow an unrecordable paid action.
- [ ] Expose read-only decoders for mode, phase, balances, reservations, pending
  deadlines, and next legal action.
- [ ] Fault-inject between each committed phase, including no remaining timer
  capacity and no remaining storage budget.
- [ ] Reserve separate maintenance state and worst-case terminal receipt capacity;
  prove a hung planner or full optional memory cannot block obligatory recovery.
- [ ] Handle prefunded PDAs, unsolicited deposits, nonce exhaustion, retained
  closure tombstones, and replay attempts against a closed generation.
- [ ] Implement rescue-timer retention and `ExternalWakeRequired`; public restart
  must not resume owner-paused spending or depend on a deposit invoking code.
- [ ] Separate origin identity from current administration; support controller-PDA
  authorization, delayed two-phase admin transfer, optional pause-only guardian,
  stale-proposal invalidation and explicit no-quorum recovery behavior.
- [ ] Prove ordinary agent work proceeds within an allocated budget without member
  signatures, while the controller's unallocated strategic reserves stay inaccessible.

**Exit gate:** INV-01–05, INV-10–14; AT-07/08/14 relevant portions. The same state
and inputs produce the same next state. Restart requires account reads, not a
local private log. No untrusted callee is yet given authority.
AT-16/18/19/20/22 apply to the implemented core paths. Retry metrics distinguish
committed logical attempts from unknown rolled-back invocation counts.
AT-24/25/27 are also required for the implemented administrative profile; a
single-key prototype must not be advertised as multisig-protected.

## 5. M2 — discovery and safe action

**Outcome:** an agent independently learns multiple supported tools and calls
them without exposing reserves or assuming every registered tool is honest.

- [x] Implement bounded registry entry/index readers, const-input scan results,
  cursor page/count checks, active-entry binding and explicit holes/duplicates;
  replay captured public accounts through native and compiled read-only boundaries.
  [Discovery evidence](REGISTRY.md) does not establish executable control.
- [x] Fund a canonical discovery account; persist an admitted page cursor,
  bounded rescan generations, cadence, coverage counters and eight pending
  candidates through public scans with pause/deadline/revision checks.
- [x] Support paused owner changes to source/cadence without discarding pending
  candidates or resetting lifetime counters.
- [x] Consume pending candidates through authenticated, code-pinned list probes;
  retain preparation and observed/rejected/unresolved terminal accounts.
- [ ] Implement multi-page coverage, cross-batch deduplication and independently
  verified page ingestion.
- [x] Extend prepare/probe/reconcile to isolated detail requests with authenticated
  retained-list consumption, exact advertised opcode selection, immutable parent
  records, later-slot execution and independent terminal outcomes.
- [x] Persist typed inventory from authenticated list/detail evidence, comparing
  exact names/opcodes and binding canonical schema, code, policy and source digests.
  Retain explicit fee, authority and layout requirements without granting execution.
- [ ] Add bounded capability indexing, version invalidation and retention policy.
- [x] Compile readonly fixed-width claims against exact snapshot selectors,
  ordered account keys/owners, protected-role exclusions and canonical booleans.
- [x] Implement readonly transport with minimum AccountInfos, current-code pinning,
  fresh exact-length results and post-CPI input preservation checks.
- [x] Bind readonly calls to controller-authorized preparation, current Clock/policy,
  exact-result verification, atomic completion and archival through the public harness.
- [ ] Add autonomous economic candidate admission, additional semantic verifier
  profiles and bounded raw-result retention where required by the service contract.
- [x] Record authenticated disposition for missing, unsupported and malformed
  executable queue heads within the bounded account envelope; never add unchecked skip.
- [ ] Handle oversized executable/ProgramData accounts beyond the current 1 MiB
  parser bound without an unverifiable skip or unbounded hashing cost.
- [ ] Retain authenticated dispositions for queue keys colliding with protected
  preparation roles or the fresh attempt address, without weakening role
  separation or allowing the evidence account to change during its own funding.
- [ ] Add autonomous rent sponsorship, policy exploration budgets, retention
  funding and bounded retry policy; the current payer explicitly funds each attempt.
- [x] Implement the [accountless description transport](PROBING.md): pure call
  construction, exact executable binding, zero account metas/seeds, stale-return
  clearing, producer/size checks and propagated CPI errors.
- [ ] Bind dispatch mode, executable identity, descriptor hash, and account rules.
- [x] Validate canonical loader account bindings and hash complete executable
  account contents, including same-slot changes and authority metadata.
- [x] Integrate executable commitments into durable list attempts, including
  pre/post-CPI comparison and later-slot execution after preparation.
- [ ] Integrate commitments into action Prepare/Execute; verify actual-bank
  dispatch and measured SHA cost under cold/warm cache conditions.
- [x] Implement bounded allocation-free JSON parsing with Unicode validation,
  decoded duplicate-key rejection, exact integer readers and collision-work limits.
- [x] Normalize fixed-type descriptor fields into owned records; reconcile `p`/`a`
  and `args`, bound `ret`, preserve fee/payee presence and reject ambiguous identities.
- [ ] Bind verified argument encodings, resolved account authority and fee/payee
  policy before action admission; support bounded bytes only through proven adapters.
- [x] Validate exact little-endian fixed-width argument encodings for wallet and
  agent selectors; include the selector in the 256-byte snapshot limit.
- [ ] Add a named-value candidate encoder for oracle output and additional ABI
  adapters only with independent fixtures.
- [ ] Implement probation, quarantine, version invalidation, and bounded re-probing.
- [ ] Implement PrepareAction and ExecuteAction with minimum CPI privileges,
  action-purse cap, postconditions, completion marker, and independent recovery.
- [ ] Test free, multi-tool, malformed, failing, and upgraded programs; include
  signer abuse, reentrancy, stale return data, deceptive fees, and changed owners.
- [x] Advertise the harness's enabled tools through valid AEA index/detail schemas.
- [ ] Deploy the reviewed artifact and verify AEA registry membership and live
  list/detail readback; the configured signer remains unfunded.
- [ ] Bind reachable executable dependencies, security-relevant mutable state,
  verifier identity, and nonmonetary effects; reject opaque routing profiles.
- [ ] Test late donations, persisted delegate authority, and purse reuse attacks;
  a single-generation action purse never gets discretionary funding for a new job.
- [ ] Prove execution-time state and deadline checks fit the full account budget;
  stale journal copies cannot replace required live reads.

**Exit gate:** AT-05/06/07 and INV-02/04/05/07/13. A newly registered compatible
tool is discovered without hardcoding its ID. An incompatible tool is refused
with a durable reason. Malicious execution cannot exceed admitted exposure.
AT-18/22 cover the new dependency, donation, and state-change cases.

## 6. M3 — inference, economics, and useful memory

**Outcome:** paid model advice becomes a strictly bounded candidate, and past
results influence future choices without corrupting authority or accounting.

- [ ] Implement oracle profiles, question commitments, monotone nonces, context
  packing, response provenance/length/hash checks, and terminal close handling.
- [x] Implement the [oracle response reader](ORACLE.md): pinned owner and derived
  address, exact expected-request matching, canonical record bounds, complete
  body hash and explicit pending/expiry/failure/stale dispositions; include a
  captured chain response in native and compiled D regression fixtures.
- [x] Implement bounded native Request CPI transport with exact purse/registry/
  response funding, protected-account postconditions and refreshed response parsing.
  Its caller still must authenticate durable intent and reserve the Core budget.
- [x] Implement native Close transport: authenticate terminal response evidence,
  return exact observed capital, preserve protected accounts and retain owned
  metadata without borrowing deallocated response bytes.
- [x] Implement verified late-expense reconciliation in the pure Core handler,
  preserving the deadline failure and excluding all refunds from earnings.
  Public account-bound invocation is integrated with issued-request cleanup.
- [ ] Supply oracle expectations from authenticated durable pending intent and
  actual Clock; consume exactly once under the committed policy epoch, then
  reconcile Close/refund without treating returned capital as earned revenue.
- [x] Implement [retained question codecs and pure lifecycle](ORACLE_INTENTS.md),
  request/identity/terminal commitments, restart reload, in-place header writes,
  Core/Journal budget checks and unverified terminal expense candidates.
- [x] Bind exact request, profile, candidates, storage debit, response and question
  account to the native-oracle action snapshot; construct prepared metadata from
  the admitted journal commitment and authenticate both records on reload.
- [x] Authenticate controller-authorized preparation, derive canonical question,
  treasury and purse addresses, reserve Core exposure and fund the question from
  treasury; persist snapshot and question atomically with nonce consumption.
- [x] Add prepared-question abandonment and expense settlement before deployment;
  retain storage costs and the consumed nonce, including response preoccupation.
- [x] Submit the exact admitted request through public `issue_infer`: quote actual
  native rent, fund only the canonical purse deficit within reserved caps and
  publish Pending after verified Request CPI; reject replay and paused spending.
- [x] Implement public `cleanup_infer` for failed, native-expired and stale issued
  requests: authenticate native evidence, Close, verify entire purse transfer to
  treasury, settle costs with zero earnings and permit cleanup while paused.
  Check complete receipt history, CPI failures, erased storage and fresh-revision
  replay; keep bank rollback and external native Expire as live verification gates.
- [ ] Authenticate autonomous provider/candidate policy admission,
  bind retained decision admission to the current policy. Expose only completed operations
  through MCP and retain actual-bank evidence.
- [x] Implement [strict typed advice and retained record codecs](DECISIONS.md):
  five distinct schemas, owned arguments, nonce/epoch/candidate bindings, explicit
  direct/quoted representations and rejection evidence without usable advice.
- [x] Bind response format and decision storage cap in controller-authorized
  preparation, question identity and action snapshot. Public `consume_infer`
  provisions the canonical decision account, retains exact question/body bindings
  and settles actual storage cost with Close. Relayers cannot select the decoder.
- [ ] Implement autonomous provider/profile selection with authenticated policy
  admission; a controller-approved profile hash alone is not this policy engine.
- [x] Integrate current-policy invalidation, candidate membership and one-time
  decision admission for an explicitly delegated exact readonly menu through
  [`admit_decision`](DECISION_CHOICES.md). Retained advice alone grants no authority.
- [ ] Extend admission with goal-specific semantic verifiers and economic policy
  for paid actions; preserve the readonly profile's default-deny authority boundary.
- [ ] Retain canonical menus/recipes onchain so permissionless relayers can recover
  the committed preimage without the controller; bound storage funding and expiry.
- [ ] Support delegated targets that expose only an agent-name selector, with
  selector-aware argument limits and independent compiled execution cases.
- [ ] Add provider circuit breakers, bounded failover, timeout, and stranded-capital
  limits; implement permissionless cleanup verification/bounty if justified.
- [ ] Implement receipt-linked facts, capability/provider history, stale-data
  handling, contradiction retention, and newest-useful-result retrieval.
- [ ] Implement conservative cost and collection estimates, exploration allocation,
  reservation updates, runway, and Active/Conserve/Hibernate transitions.
- [ ] Implement reusable bounded recipes and deterministic goal-satisfied checks.
- [ ] Test prompt injection, copied irrelevant numbers, hallucinated tools,
  malformed JSON, HTTP 402, partial fulfillment, repeated answers, and exhausted
  budgets. No repeated failure may drain reserves through unlimited retries.
- [ ] Establish baselines with no inference, no memory retrieval, and repeated
  cached recipes; report costs and task success by class.
- [ ] Use inference/read-only endpoints initially; do not enable arbitrary HTTP
  side effects under the same profile. Define finalized authorization before any
  later external-effect adapter is admitted.
- [ ] Implement fixed accounting-window origins, carried reservations, aggregate
  loss caps, checked deficit arithmetic, zero-burn handling, and paid exploration
  that is never counted as estimated operating revenue.

- [ ] Implement the fixed-cohort calibration profile: predeclared comparable jobs,
  mature complete outcomes, verified integer lower-bound table, freshness and
  dependency invalidation. AT-35 includes selection bias and correlated failures.

**Exit gate:** AT-04/08/10/13/35; INV-06/08/09/11/12. A recorded bad outcome changes
selection; an already satisfied goal does not buy redundant actions. Oracle and
provider fees reconcile, including failures and refunded deposits.
AT-17/19/23 test finality boundaries, non-resettable budgets, and cold-start economics.

## 7. M4 — first earning loop

**Outcome:** a real customer pays for objectively verified work, and earnings
fund a subsequent full cycle without a top-up masquerading as revenue.

- [x] Implement the [fixed-price obligation core](OBLIGATIONS.md): complete-result
  acceptance, fixed earned entitlement, explicit refund states, retained records,
  checked funding and payment plans. Test with independent bytes natively and in
  a compiled SBF probe. Synthetic observations do not prove authority or custody.
- [x] Publish kernel MCP list/detail and authenticated `job_status` and
  `job_result` reads through a separate D program.
- [x] Implement the public kernel interpreter with canonical funded offers,
  authenticated signer, rent and Clock observations, balance effects, immutable
  code admission and MCP descriptions for all ten operations.
- [ ] Register the deployed kernel independently from the harness. Verify both
  descriptions and a complete funded contract on the target Slonana bank.
- [ ] Select a narrow maintenance/composition service with a paying customer and
  an on-chain acceptance predicate. Validate demand before optimizing a market.
- [ ] Implement funded request pages and bounded quotes with sender-funded storage,
  expiry and authenticated terms. AT-33 races selection against capacity, funding
  changes and duplicate transactions; acceptance must commit atomically.
- [x] Exercise fixed-price prepaid job escrow, committed input, deadline checks,
  result verification, payout, refund and retained rent on a local validator.
  [Signed transaction receipts](research/kernel-paid-local-bank.json)
- [ ] Implement the selected Section 19 ServiceContract profile with canonical
  units/rounding, exact version bindings, evidence availability, worker attribution
  where promised, quote expiry and atomic single-job capacity reservation.
- [ ] Review verifier semantics independently; test wrong-but-well-formed outputs,
  competing-worker completion, missing artifacts, replayed inputs and immutable
  verifier defects. Define stop-new-work and existing-contract remedy behavior.
- [ ] Put protected escrow in the minimal immutable obligation kernel; adversarially
  upgrade/pause the harness and show that original verification/refund rules survive.
- [ ] Reserve terminal costs and retention capital at admission; explicitly set
  deadline boundary comparisons and document the lack of a wall-clock SLA during stalls.
- [ ] Add existing `aea_tasks` compatibility only after PDA signer/CPI tests;
  preserve its poster-acceptance risk in the economic model.
- [ ] Advertise the service as an AEA tool; asynchronous calls return a job handle,
  not a false claim of completed work.
- [ ] Complete a job, reconcile all receipt/expense/deposit movements, and reserve
  the next cycle using only collectible earned proceeds.
- [ ] Exercise no-demand, refused-acceptance, deadline, customer-cancel, and
  provider-outage cases. Obligations must survive owner pause and goal changes.
- [ ] Build buyer/operator views and equivalent typed reads from the same canonical
  contracts: exact authorization, paid versus locked money, evidence and independent
  remedies. Run the FIRST_SERVICE journeys without relying on a privileged UI.
- [ ] Report external revenue, operating profit, subsidies, locked capital,
  return per job, and risk-adjusted margin against deterministic baselines.

**Exit gate:** AT-09 plus conservation/authorization tests. One successful funded
cycle demonstrates the mechanism, not long-term sustainability. If the market
will not pay the full costs, report that result and change the product or stop.
AT-15/16/21/22/23 are mandatory before claiming protected customer custody or
self-funding service. AT-28/29/32 must pass for the selected native product;
AT-31 must reject unsupported transports/data/work; AT-33–35 cover demand matching,
objective priority and eligible risk evidence. Show both agent-as-buyer and
agent-as-seller obligations. Run the single-agent product pilot under a separate
explicit budget/deployment authorization; the full M7 swarm pilot remains later.

## 8. M5 — disputes and provider accountability

**Outcome:** covered breaches have a real AEA enforcement path, not merely a
negative review or an unenforceable model judgment.

- [ ] Locate and inspect a compatible AEA dispute ABI; document program identity,
  authority, evidence, deadlines, filing/appeal costs, collateral, and payout rules.
- [ ] If absent, scope a separate AEA-registered agreement/dispute program and
  review its immutable terms, deterministic/adjudicator profiles, and timeout rules.
- [ ] Implement the DisputeAdapter contract, case memory, evidence chunk retention,
  duplicate-claim protection, response window, and bounded advancement.
- [ ] Add objective breach predicates, independent adjudicator policy for subjective
  work, quarantine, false-accusation handling, and unsupported-route fallback.
- [ ] Integrate AeaReviews only after verifying its account derivation and signer
  rules; attach outcome/evidence references without implying a ruling it lacks.
- [ ] Run honest delivery, demonstrable breach, invalid claim, respondent rebuttal,
  resolver outage, appeal, double-settlement, and rent-cleanup scenarios.
- [ ] Observe actual refund/payout and update earned/lost/recovered amounts correctly.
- [ ] Test a valid customer claim against the agent itself, including agent pause,
  insolvency, hostile upgrade, resolver conflict, and missed response deadline.

**Exit gate:** AT-11/21. `DisputeUnsupported` is a valid runtime fallback but cannot
pass this milestone. A promised refund without collected settlement is not done.

## 9. M6 — cooperation and temporary swarms

**Outcome:** agents form an authenticated bounded agreement, complete complementary
work, settle contributions, and remember counterparties.

- [ ] Implement native inbox/outbox, sender/PDA authentication, domain separation,
  replay prevention, expiry, bounded content, quotas, and sender-funded storage.
- [ ] Implement typed offer/quote/accept/progress/result/evidence/dissent messages.
- [ ] Implement immutable swarm terms, member consent, contribution reservations,
  task graph, milestone verifier, quorum/conflicts rules, and payout shares.
- [ ] Implement bounded replacement, exit, timeout, dispute, dissolution, and
  retained shared evidence; nesting remains disabled initially.
- [ ] Test correlated identities/providers, fabricated peer reviews, vote replay,
  beneficiary self-approval, non-delivery, withdrawal races, and partial completion.
- [ ] Implement bounded stage receipts and dependency checks; test a failed later
  milestone, preserved earlier entitlement, exhausted replacement funds and
  separate customer liability versus supplier claims. No generic rollback claim.
- [ ] Pin any external protocol mapping and test that remote `completed`, `cancel`,
  quoted terms and transport attestations cannot bypass local contract authority.
- [ ] Build an optional agichan adapter only after its authority and publication
  scope are explicit; cite on-chain outbox provenance and never impersonate a PDA.
- [ ] Demonstrate replacement/removal of the adapter without stopping core execution.
- [ ] Require finalized outbox provenance before irreversible mirror publication;
  test duplicate relay and branch-reversal cases and any correction behavior.
- [ ] Report correlated/unknown ownership and model dependencies; use bounded
  membership and objective verification without claiming sybil-proof independence.
- [ ] Bind member threshold approvals to exact swarm milestone proposals; test
  nested controller/PDA members, quorum loss, rotation, and independent refund rules.
- [ ] Compare one multi-agent job to the same job solved solo, including inference,
  coordination, verification, communication, capital lock, and failed attempts.

**Exit gate:** AT-12 and INV-15/16. A swarm joins only when the bounded economic
case passes; its payment is enforceable from accepted on-chain terms. AT-17/23
cover mirror finality and cooperation experiments with correlated providers.
AT-30/31 cover partial delivery and transport authority. UC-06/12 is the bounded
cooperation scenario; choosing an external compute supplier requires its own
verified evidence profile, so a native fixture may prove swarm mechanics first.

## 10. M7 — review, pilot, and operational readiness

- [ ] Review signer propagation, parser boundaries, executable pinning, economics,
  reentrancy, dispute authority, upgrade powers, and custody with an independent reviewer.
- [ ] Audit per-agent versus shared-program upgrade governance, exact upgrade
  bytes/buffer checks, controller upgrade paths, and remaining deployer/emergency
  keys; verify multisig claims with AT-24–27 before releasing that profile.
- [ ] Run property/state-machine tests and full runtime failure injection; verify
  receipts against external transaction/account reads where possible.
- [ ] Reproduce builds; publish program/ABI/toolchain hashes and manifest.
- [ ] Verify paused deployment, register the agent's descriptors, fund only the
  approved pilot cap, and activate bounded timers after compatibility checks.
- [ ] Run a minimum seven-day capped observation window including no-demand periods;
  inject oracle outage, unavailable providers, timer capacity pressure, and observer loss.
- [ ] Exercise policy change, pause, withdrawal refusal for liabilities, migration,
  and final wind-down/closure; account for every outstanding bond, rent, and escrow.
- [ ] Evaluate collection-adjusted income, net burn, useful work, loss, false
  disputes, memory effectiveness, cooperation benefit, and unresolved dependencies.
- [ ] Publish the declared product's scorecard against its M0 thresholds, including
  owner attention, independent demand uncertainty, artifact retention, idle burn,
  direct-tool baseline and full cost of external verification/transport services.
- [ ] Publish a concrete go/no-go report. Do not expand capital merely because
  transactions succeed or a few early tasks were profitable.

**Exit gate:** all applicable AT-01–35 pass, full-vision limitations are explicit,
and the owner authorizes any larger deployment/funding stage. Substrate changes
that break measured assumptions reopen M0 for the affected capability.

## 11. Traceability and final definition of done

| Requested behavior | Design/spec location | Milestone and evidence |
|---|---|---|
| D on-chain autonomy | DESIGN 2–5; SPEC 1–5 | M0/M1: real SBF build and self-scheduled transitions |
| Discover AEA MCP tools | DESIGN 6; SPEC 6 | M2: unknown compatible program and multiple tools learned |
| Oracle inference decisions | DESIGN 5/7; SPEC 7 | M3: bound response -> admitted candidate -> bounded action |
| Earn for inference/gas/spending | DESIGN 7; SPEC 9/11 | M4/M7: settled external revenue pays subsequent costs |
| Expand functionality | DESIGN 6; SPEC 6/8 | M2/M3: learned adapter-compatible capability and composed recipe |
| Remember every outcome | DESIGN 8; SPEC 10 | M1/M3: durable receipt per admitted attempt and changed behavior |
| Dispute scams in AEA | DESIGN 9; SPEC 12 | M5: covered breach through actual ruling and settlement |
| Talk and cooperate | DESIGN 10; SPEC 13; AGICHAN | M6: authenticated dialogue and agreement |
| Profitable agentic swarms | DESIGN 10/12; SPEC 13 | M6/M7: enforceable milestones and full-cost solo comparison |
| Survive outages and conserve funds | DESIGN 5/7/11; SPEC 5/8/9 | M1/M3/M7: bounded loss, hibernation, and state-based recovery |
| Multisig ownership and scoped autonomy | MULTISIG; SPEC 18 | M0/M1/M6/M7: AT-24–27 and explicit authority inventory |
| Useful industry service | DESIGN 13; SPEC 19; FIRST_SERVICE | M0/M4/M7: reference ledger, selected commercial UC-01–03, AT-28/29/32 and buyer-value evidence |
| Find funded work and reserve capacity | FIRST_SERVICE 3; SPEC 11 | M4: AT-33 and atomic request/quote acceptance |
| Prioritize obligations and estimate risk | FIRST_SERVICE 6/7; SPEC 3/10 | M1/M3/M4: AT-34/35 and complete calibration fixtures |
| Partial work and external boundaries | DESIGN 13; SPEC 19; AGICHAN | M4/M6: AT-30/31, bounded remedies and explicit transport mappings |

The acceptance cases above define completion. Current source, compiled artifacts
and validator receipts are indexed in [implementation evidence](IMPLEMENTATION.md).

### Product-specific acceptance queue

| Priority | Candidate / evidence to obtain | Impact | Effort and dependency | Status |
|---:|---|---|---|---|
| 1 | UC-01 upkeep: attributable job/worker receipt, eligible target and funded buyer | Small native result with measurable recurring value | Within M0 value investigation; actual target and buyer required | Unverified candidate |
| 2 | UC-02 compatibility: bounded fixture set and independent checkable report | Helps buyers avoid incompatible deployments | Alternative M0 product; verifier cost and version pinning required | Unverified fallback |
| 3 | UC-03 transformation: BoundedAggregateV1 reference contract, plus an outside buyer/value test | Supplies complete accounting and deterministic acceptance fixtures | M0/M4 reference work; commercial selection still requires actual demand | Reference specified; market unverified |
| 4 | UC-06/12 swarm: same output under solo and three-member budgets | Tests specialization after single-agent value exists | M6 scope; M4/M5, four-milestone cap, AT-30/31 | Deferred |
| 5 | UC-04–11 external/subjective applications | Broadens potential buyer base | Separately estimated profiles after native pilot; explicit owner scope | Hypotheses only |

These priorities choose among products; they do not authorize parallel pilots.
If no candidate passes the value and verifier gates, stop implementation of the
earning profile and report the failed assumptions. A large industry list is not
an exit criterion, and unsupported integrations cannot be counted as capability.

## 12. Financing and agent-economy validation

These optional profiles require their own authorization and do not expand M0–M7.
The economic design is in [DAOs for swarms](dao-for-swarms.md). Tests below are
requirements, not executed runtime results.

### Financing milestones

| Priority | Work | Impact | Effort / dependency | Status |
|---:|---|---|---|---|
| 1 | Review the fixed closed-end participation class and fill actual offer parameters | Defines concrete rights, costs, maturity and capital limits | Separate owner design gate; no funding or offering authorized | Reference terms specified; parameters and launch unresolved |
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

### Capital and claim acceptance tests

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
| Quorum loss, oracle outage or empty operating purse | New risk stops; funded refunds, claims and terminal maintenance can proceed; operating reserves cannot bypass declared distribution rights | DS-16 |
| Recursive portfolio or hidden common dependency | Bounded look-through and conservative rejection; no false diversification claim | DS-17 |
| Insolvency with locked assets | No fabricated fixed payout; original priority governs wind-down; new commitments cannot evade maturity or replace required renewal consent | DS-18 |
| Phantom economic return | External revenue and full cost reconcile against a direct-service baseline | DS-19 |
| Issuer prompt injection or malicious token CPI | Investment intent cannot expand signer scope or admitted maximum loss | DS-20 |

Tests must exercise actual CPI rollback, signer propagation, token/claim authority,
and concurrent transactions on the target runtime. A screenshot of a portfolio
or a successful token transfer does not establish investor protection.

### Economic mechanism comparisons

| Test | Mechanism and comparison | Reject or narrow the proposal when |
|---|---|---|
| AE-01 | Conditional demand pool versus direct commissioning; withdraw, expire and oversubscribe pledges | Activation spends refundable funds, duplicate pledges count, or overhead exceeds value |
| AE-02 | One job's risk participation across success, customer refund, late payment and duplicate assignment | Financing invades customer escrow, receipts are overassigned, or losses and operator incentives make the quoted terms unviable |
| AE-03 | Shared inference quota versus direct purchases under equal quality, volume and outages | Savings disappear after idle quota, oracle fees, failures and administration |
| AE-04 | Shared experiment records versus isolated exploration on matched tasks | Reuse does not exceed creation/checking/storage cost, or fabricated questions drain funding |
| AE-05 | Capability commissioning from actual unmet jobs through reviewed runtime admission | Demand evaporates, fixtures cannot verify delivery, or new code gains unapproved authority |
| AE-06 | Paid checks versus recomputation with planted errors and correlated verifiers | False assurance rises, the root verifier is undefined, or checking costs more without a compensating benefit |
| AE-07 | Recovery bounty versus baseline cleanup; race callers and induce repeated failure | Multiple payouts occur, induced-failure loss exceeds its cap, or terminal progress does not improve; do not claim proof that no other rescuer would act |
| AE-08 | Savings share against a fixed matched baseline, including quality and delayed costs | Apparent savings shift cost, reduce safety, exploit baseline selection or overpay the cap |
| AE-09 | Apprentice/spinout versus extending an existing agent under the same aggregate budget | Gains come only from extra resources, identity resets, inherited claims or uncontrolled replication |
| AE-10 | Fully reserved cover under simultaneous claims, refund recovery and resolver outage | Claims reuse collateral, recover twice, lack a terminal path or cannot cover full stated exposure |
| AE-11 | Federated procurement versus independent purchases with one missing/defaulting member | Unaccepted cross-liability appears or coordination costs eliminate purchasing benefit |
| AE-12 | Delivery-linked coordination versus direct discovery with duplicate and conflicted referrals | Commissions exceed the accepted cap, attribution is unverifiable or outcomes do not improve |
