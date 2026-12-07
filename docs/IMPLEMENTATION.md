# Implementation and evidence

The repository uses D for its on-chain code, native tests, fixture generation,
ELF inspection, offline interpreter, build orchestration and read-only RPC client.
Make only invokes the D compiler and command runner. No JavaScript, Node, Rust or
Cargo dependency is required by the current build or tests.

The bounded service core, account decoder, timer/oracle wire codecs, CPI adapter
and serialized lifecycle/action transitions execute in local tests. Business
handlers use const state, total result matching and bounded Slonad effect plans.
The account interpreter authenticates initialized records and persists maintenance,
administrative changes, durable registry scans/probes and chained terminal receipts. The autonomous harness is
not complete. Canonical PDA creation and capped rent-qualified funding are implemented
with wallet or controller origins. A local Agave bank exercised wallet funding,
separate admin and payer signatures, rollback and rejection of repeated
creation. [Signed creation evidence](research/harness-creation-local-bank.json)

The separate kernel provisions jobs and
settles fixed-price payments through its public entrypoint on a local Agave
bank. Harness job admission, scheduling, autonomous inference selection,
disputes, Slonana deployment and registry readback remain open.

## What exists

| Component | Behavior | Boundary |
|---|---|---|
| [Aggregate core](../source/aea/aggregate.d) | Exact BoundedAggregateV1 parsing, checked arithmetic, canonical output and acceptance predicate | Pure D, no allocation or authority |
| [Fixed-price obligation core](OBLIGATIONS.md) | Canonical 1,280-byte records, complete-result verification, earned entitlement, exact price/refund/surplus plans, rent preservation and checked prefunding | Pure Slonad plans shared by the verification probe and funded kernel |
| [Kernel entrypoint](../programs/kernel.d) | Accountless MCP discovery, System-funded job PDA creation, authenticated lifecycle transitions, fixed-destination payouts and refunds, status and result reads | Slonana deployment, registry inclusion and harness admission remain open |
| [Account and wire modules](PROTOCOL.md) | Bounded account parsing, aliases, bindings and timer/oracle encodings | Wire validity does not authorize spending |
| [Oracle response authentication](ORACLE.md) | Pinned owner, payer/nonce address, exact expected request, canonical record shape, complete body hash, deadline and transport disposition | Autonomous provider policy and actual-bank proof pending |
| [Retained oracle questions](ORACLE_INTENTS.md) | Canonical 6,144-byte record, native-oracle action snapshot, cross-record commitment checks, restart reload, pure issue/close/abandon plans and expense candidates | Autonomous provider admission pending |
| [Public oracle preparation](ORACLE_INTENTS.md#public-preparation) | Wallet/controller authorization, receipt reconciliation, canonical PDAs, Clock/rent observations, Core reservation, capped treasury funding and atomic question/snapshot publication | Controller admission; no autonomous provider admission or actual-bank proof |
| [Never-issued oracle recovery](ORACLE_INTENTS.md#never-issued-question-recovery) | Permissionless deadline-qualified abandonment, authenticated question/snapshot binding, pure expiry and exact storage-expense reconciliation, reservation release and subsequent receipt archival | No CPI; rejects issued questions; actual-bank execution remains unverified |
| [Public oracle submission](ORACLE_INTENTS.md#native-request-submission) | Permissionless execution of an exact admitted question, current rent quote, capped treasury-to-purse transfer, native Request and verified Pending publication | Controller admission still required; actual-bank proof pending |
| [Issued-request cleanup](ORACLE_INTENTS.md#issued-request-cleanup) | Permissionless Close for failed, native-expired or stale responses, exact purse drain to treasury, paused-safe expense settlement and archival | Usable advice is retained; external native Expire and actual-bank rollback require live proof |
| [Owned advice and retained evidence](DECISIONS.md) | Five strict schemas; public `consume_infer` provisions canonical advice/rejection storage, closes the response and settles exact costs under controller-committed format and cap | Autonomous profile selection, paid admission and actual-bank verification pending |
| [Delegated model choices](DECISION_CHOICES.md) | Permissionless `admit_decision` authenticates a retained call against an explicitly delegated menu, current policy/code and immediately preceding inference sequence; prepares one exact readonly action | No paid effects, general semantic verification, autonomous provider selection or actual-bank proof |
| [Native oracle Request transport](ORACLE.md#native-request-transport) | Capped purse debit, shared-registry top-up, exact response funding, protected-account preservation and fresh pending-response authentication after CPI | Standalone synthetic-permit tests plus public admitted submission; actual-bank proof pending |
| [Native oracle Close transport](ORACLE.md#native-close-transport) | Authenticated terminal response, exact capital refund, zero response length/balance and preservation of protected accounts; owned evidence survives deallocation | Pending requires external Expire; actual-bank proof pending |
| [CPI adapter and account refresh](CPI.md) | C ABI marshalling, requested privileges, PDA address comparison and original-allocation refresh | Syscall test doubles; actual runtime authorization remains unverified |
| [Persistent core and action metadata](STATE.md) | Explicit codecs, reservations, completion, expiry, verified expense reconciliation, archive transitions, modes and policy windows; oracle cleanup integrated | Paid-service settlement and full economic ledger pending |
| [Executable snapshots and full records](SNAPSHOTS.md) | Canonical account/argument/identity bindings, commitments, pure admission checks, authenticated reload and complete-record archival | Used by readonly actions; paid profiles and actual-bank proof pending |
| [Registry discovery](REGISTRY.md) | Bounded scans and listing reader; funded discovery PDA; public cursor/queue persistence, cadence, replay guards and paused admin source selection | Multi-page coverage pending; no actual-bank proof |
| [AEA description transport and durable probes](PROBING.md) | Public list/detail preparation, parent-list authentication, exact code pinning, later-slot execution and retained replies/rejections/timeouts; bounded incompatible heads receive authenticated terminal observations without target CPI | External rent payer; oversized accounts and protected-role/address collisions remain unresolved; no actual-bank proof |
| [Typed capability inventory](CAPABILITIES.md) | Authenticated list/detail consumption, exact name/opcode matching, canonical typed claims, content commitments and immutable externally funded records | Inventory alone confers no execution authority |
| [Typed readonly calls](TOOL_CALLS.md) | Owned fixed-width call compilation, snapshot role resolution, minimum CPI infos, pre/post code pins, preserved readonly inputs and typed return checks | Transport checks are separate from semantic and economic admission |
| [Durable readonly actions](READ_ACTIONS.md) | Controller-authorized preparation, canonical inventory authentication, later permissionless execution, protected-state checks, exact-result completion and archival | Zero debit; delegated menu selection implemented; general verifiers and paid settlement pending |
| [Harness MCP interface](MCP.md) | Accountless list/detail, thirty implemented tool descriptors, wallet opcodes and agent-name selectors, explicit controller/payer roles | Compiled local checks; deployment, live gateway and AEA registration readback pending |
| [Bounded JSON parser](JSON.md) | Strict Unicode, decoded duplicate-key rejection, checked integer readers, ordered token tape and collision-work limits | Syntax and accessor boundary; executable trust remains separate |
| [Typed MCP claims](DESCRIPTORS.md) | Owned fixed-type records, `p`/`a`/`args` consistency, return layouts, explicit presence flags and exact fee/payee parsing | Unsupported layouts reject explicitly; claims grant no authority |
| [Executable identity](EXECUTABLES.md) | Loader/ProgramData bindings, authority observations and complete-content commitment; pre/post-CPI checks for durable probes and readonly actions | Actual-bank dispatch equivalence pending |
| [Slonad handler and algebra](DEVELOPMENT.md) | Const-input handlers, exhaustive variant matching, total errors and bounded ordered effect composition | Effects interpreted only by supported authenticated account boundaries |
| [Account interpreter](PERSISTENCE.md) | Exact account roles, administrative signer, observed cash/clock, revision checks, staged writes and hash-linked receipt history | Paid execution and actual bank verification pending |
| [Funded creation](CREATION.md) | Canonical PDA checks, dynamic rent rate, capped prefunding-aware transfers, System allocation/assignment and paused initialization | Signed local Agave transactions with shared and separate payer; multisig CPI and Slonana execution pending |
| [Aggregate probe](../probes/aggregate_entry.d) | Canonical result through the zero-account loader envelope | Test ABI, not autonomous agent execution |
| [Protocol probe](../probes/protocol_entry.d) | Account descriptors and owned scratch-buffer encoding | No CPI or lamport writes |
| [D command runner](../tools/aea.d) | Pinned compiler/linker build, native tests, fixtures and receipts | Host tooling may allocate; on-chain code uses betterC |
| [ELF checks](../tools/host/elf.d) | Architecture, entrypoint, imports, sections and supported relocations | A restricted artifact profile, not Slonana's verifier |
| [D interpreter](../tools/host/vm.d) | Execute supported SBF v0 instructions with bounded memory, instruction count and explicit ABI test hooks | Test interpreter; no JIT, chain account rules or real CPI |
| [RPC inspector](../tools/host/network.d) | Genesis, feature-account owners/activation, rent and the [loader survey](../tools/host/loader_survey.d) | Read-only observations, not execution evidence |

```mermaid
flowchart TB
    Source["D source"] --> Native["Native tests with bounds checks"]
    Source --> Build["Pinned SBF build and ELF checks"]
    Fixtures["Independent expected bytes"] --> Native
    Fixtures --> VM["D interpreter and full postimage checks"]
    Build --> VM
    Native --> Evidence["Versioned evidence receipts"]
    VM --> Evidence
    Evidence --> Live["Pending: actual Slonana runtime proof"]
```

## Build and run

Requirements: GNU Make, LDC 1.41.0, the Solana platform-tools v1.52 linker, and
dfmt/D-Scanner 0.15.2. See [style-tool installation](DEVELOPMENT.md#formatting-and-lint).
The read-only network command uses D's `std.net.curl`, which requires a usable
system libcurl. Native tooling uses D's standard library; on-chain artifacts do
not link the D runtime. The pinned tool executables currently target Linux x86-64.

```sh
make format           # apply dfmt, then run D-Scanner
make lint             # check formatting and lint without edits
make check            # style, native tests, SBF build, D VM and fixture execution
make test             # native aggregate, protocol, layout, CPI, state and Slonad checks
make build-sbf        # aggregate, protocol, CPI/state probes and harness program
make test-sbf         # D VM controls, byte corpora, CPI and state checks
make test-protocol    # complete current check suite
make fixtures         # expand pinned reference data and generate new D cases
make check-docs       # Markdown fences, local file links and JSON
make inspect-network  # read-only genesis, feature, rent and loader checks
```

Make compiles [tools/aea.d](../tools/aea.d) into `build/aea-tool`. `LDC` selects the
compiler; `SBF_LINKER` selects `ld.lld`, defaulting to
`~/.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld`. The D tool checks both
executable digests and the linker script against
[toolchain/lock.json](../toolchain/lock.json). A mismatch stops the build. Changing
that lock requires an explicit provenance and compatibility review; normal
commands never rewrite it. These pins do not attest every host dependency.

The [vendored linker script](../vendor/slonana/README.md) retains its source
revision and license. The build checks the compiler's EM_BPF relocatable output
before applying Slonana's ELF machine bridge, then checks the linked SBF v0 image.
The project-owned [export map](../toolchain/entrypoint.exports) exposes only
`entrypoint`; section garbage collection removes unreachable code. Build receipts
bind the export map and exact linker arguments. The ELF inspection requires that
the sole defined dynamic symbol is a global, default-visible function in `.text`,
with a bounded extent and the same address as the ELF header entry.
Unsupported imports, indirect calls, writable globals and unsupported relocation
forms fail explicitly. Target bounds checks are disabled to avoid D assertion
imports; explicit guards and executable tests are therefore required. The frame
ceiling is 4,096 bytes.

All generated files go under ignored `build/`. These commands do not read a
wallet, sign, submit a transaction or buy inference. `SLON_RPC` can select a read
endpoint, but the pinned genesis check remains mandatory.

## Current D checks

| Check | Result |
|---|---|
| Formatting and lint | All D files pass pinned dfmt and D-Scanner checks, including the complexity limit of 30 without module exclusions; regressions preserve malformed source and verify the exact 30/31 boundary |
| Bounded byte operations | 69,180 native checks for unaligned slices, group boundaries, tails, mutations, short destinations and account-sized inputs |
| Aggregate native fixtures | 536 preserved independent cases and 128 additional cases generated in D |
| Aggregate mutations | 494 changed output bytes rejected; all shorter output capacities and overlapping buffers checked |
| Protocol native fixtures | 309 cases, field checks, bindings, alias rejection and 5,549 short-output capacities |
| Account layout and CPI native tests | 39 refresh and 24 invocation cases, including two PDA signers and attenuated privileges |
| State native tests | 33,522 cases covering wire layouts, restart, lifecycle, reservation, malformed enum tags, complete control-transition successors, error precedence and counter boundaries |
| Slonad native tests | 71,089 checks covering composition laws, error propagation, all 65,536 effect-count pairs, lazy pipelines, invalid validation witnesses, typed patches, immutable inputs, authority rejection and unknown commands |
| Account persistence native tests | 304 cases covering authority, revisions, unsupported maintenance commands, full-record retention, rehashed corrupt history, cumulative accounting and failed syscalls without writes; discovery and controller variants have separate suites |
| Pure creation tests | 294 checks covering prefunding, five account roles, debit caps, payer remainders, rent arithmetic and reset rejection |
| Snapshot native tests | 5,905 checks covering canonical encoding, truncation, full-record byte corruption, output overlap, hash failure, mutable backing bounds and terminal retention |
| Registry native tests | 873 envelope cases plus cleared-output checks, including captured shared-index/listing accounts |
| Durable discovery native tests | 1,045 codec and pure-handler checks, including canonical padding, truncation, unknown operations and pending-queue protection |
| AEA description native tests | 1,144 checks covering pure call construction, default-call rejection, exact accountless ABI, fresh producer-bound replies and unchanged output on failure |
| Harness MCP native tests | 112 checks covering zero-copy agent/wallet selection, exact selector lengths, accountless discovery and failed return-data publication |
| JSON native tests | 1,011 checks covering syntax, Unicode, decoded-key collisions, exact integer ranges, nested lookup, output preservation and all thirty harness MCP documents |
| Descriptor native tests | 733 checks covering owned-buffer lifetime, cleared failure results, golden layouts, all opcode bytes, escaped identifiers, truncation, fee boundaries, conflicting declarations and all thirty harness tools |
| Executable identity native tests | 2,136 checks covering loader/ProgramData roles, malformed states/options, same-slot content mutation, maximum account sizes, exact independent commitments and failed-result replacement |
| Durable probe native tests | 4,647 state/record checks across all supported loaders, canonical record truncation/padding and execution/timeout slot boundaries |
| Incompatible executable native tests | 37,107 checks for account-bound observations, independent commitment bytes, immutable plans, canonical terminal records, queue advancement, replay prevention and exclusion from capability detail |
| Oracle response native tests | 21,581 checks for owner/address/request bindings, full body hashes, all state tags, partial/failure/expiry/stale outcomes, maximum-record truncations and a captured chain response |
| Capability native tests | 2,943 checks covering canonical claim round trips, legacy unnamed account roles, record truncation/corruption, independent schema/identity hashes and pure admission plans |
| Typed call native tests | 617 checks covering readonly policy binding, both selectors, all fixed-width types, all boolean input/output bytes, literal/dynamic schemas, owned lifetimes and failure replacement |
| Decision native tests | 3,296 checks for five strict schemas, direct/quoted formats, nonce/epoch/candidate binding, typed integer ranges, owned lifetime, exact advice/rejection records, every error-kind tag, truncation and failure preservation |
| Delegated-choice native tests | 4,530 checks for canonical menus, every truncation and byte mutation, explicit permission, typed selection, policy/sequence invalidation, input preservation and failed hashes |
| Obligation native tests | 15,868 checks for fixed price and refund rights, complete retained results, owned plans, canonical records, independent arbitrary-precision funding arithmetic, prefunding/debit/rent boundaries and failed-result preservation |
| Aggregate SBF execution | 1,330 runs in the D interpreter: 664 cases plus account-count rejection, each with zero and `0xa5` stack fill |
| Protocol SBF execution | 486 runs: 243 cases with both stack-fill patterns |
| CPI SBF execution | 32 runs with both stack-fill patterns; exact C structures and postimages against syscall test doubles |
| State SBF execution | 2,626 runs including independently constructed poststates, serialized reload, completion permissions for all 256 mode bytes and every unknown phase/outcome byte |
| Account-backed harness SBF execution | 1,216 maintenance runs across wallet and agent selectors against independently built full postimages; six complete-record receipts, maximum account/argument bounds and SHA/Clock ABI hooks |
| Creation SBF execution | 316 runs across wallet and agent selectors, controller/payer variants, prefunding, all thirteen CPI failure positions, discovery initialization, full C ABI, malformed postimages, replay and serialized reload/resume |
| Snapshot SBF execution | 3,872 runs covering canonical snapshots, pure admission, full-record scratch serialization, restart, byte corruption, program binding and no execution from terminal state |
| Registry SBF execution | 1,746 runs with readonly input, exact return data, cursor bounds and captured account bytes; maximum 14,327 VM instructions |
| Durable discovery SBF execution | 4,744 public instruction runs across wallet and agent selectors with Clock/PDA ABI hooks; exact full postimages, cadence, source binding, replay, queue protection, rescans, malformed states and mode bytes; maximum 62,372 VM instructions |
| AEA description SBF execution | 1,770 runs covering list/detail transport, zero metas/seeds, every opcode, stale/empty/oversized/wrong-producer replies and CPI failures; maximum 32,401 VM instructions |
| Harness MCP SBF execution | 568 accountless discovery, exact schema/type/order, unsupported-detail, trailing-byte, wrong-role and publication-failure checks; maximum 15,441 VM instructions |
| JSON SBF execution | 1,944 runs with readonly input and both stack fills; maximum 158,356 VM instructions under the unchanged 200,000 ceiling, including escaped/raw collision keys and controlled rejection of excessive comparison work |
| Descriptor SBF execution | 1,500 executions including 56 round trips from the compiled harness MCP publisher; byte-exact records and readonly inputs under both stack fills; maximum 147,508 VM instructions under the unchanged 200,000 ceiling |
| Executable identity SBF execution | 4,266 readonly executions under both stack fills, exact three-slice SHA ABI and independent expected hashes; maximum 12,148 VM instructions, excluding host SHA work and actual chain syscall cost |
| Durable probe and inventory SBF execution | 1,944 full-postimage runs, including 348 capability and 192 incompatible-observation runs, plus 108 list, 144 list-to-detail, 36 detail-to-inventory and 54 incompatible-head-to-next-target restart executions across three loaders, wallet/generic/agent forms and both stack fills; funding/hash failures, identity substitution and immutable replay; maximum 222,903 VM instructions; probe ceiling 250,000, inventory ceiling 500,000 |
| Typed readonly tool SBF execution | 134 runs across three loaders and both selector forms, four-account and instruction-size boundaries, literal substitutions, minimum AccountInfos, producer/type failures and malicious readonly mutations; maximum 150,516 VM instructions under a 200,000 ceiling |
| Public readonly action SBF execution | 326 runs including 48 restarted prepare/execute/archive lifecycles, inclusive-deadline expiry and archival, controller/role/PDA checks, replay, every observed SHA failure position and malicious protected-state mutations; maximum 292,778 VM instructions under a 500,000 ceiling |
| Oracle response SBF execution | 682 executions with both stack fills, complete output/input checks, exact SHA ABI, timer-compatible writable inputs and a captured chain response; maximum 53,883 VM instructions under a 300,000 ceiling; expected intent is synthetic, with no production consumption or live-bank claim |
| Native oracle Request SBF execution | 124 executions with both stack fills, exact CPI metas/seeds, complete postimages, exact-cap funding, 1,023 existing registry entries, 10,240-byte response growth and corrupted post-CPI state; maximum 98,450 VM instructions under a 500,000 ceiling; internal synthetic permission, without public admission or actual-bank rollback proof |
| Native oracle Close SBF execution | 110 executions with both stack fills, complete postimages, all terminal dispositions, pending/overdue refusal, full-size records, exact refund/overflow, erased backing storage, malicious post-CPI mutations and every commitment failure; maximum 85,077 VM instructions under a 500,000 ceiling; synthetic expected intent, without durable lifecycle or actual-bank proof |
| Retained oracle questions | 49,610 native checks; 288 SBF executions including 32 restart steps using saved account bytes, both stack fills, complete postimages, immutable commitments, request funding and terminal expense checks; maximum 219,410 VM instructions under a 500,000 ceiling; synthetic Core/Journal, no public admission or actual CPI |
| Public oracle preparation | 676 compiled-harness executions including 64 restart/replay checks, both selectors, wallet/multisig controllers, prefunding, maximum requests, malformed admission and every observed SHA failure; exact System CPI structures and full postimages; maximum 486,580 VM instructions and 21 hashes under a 500,000 ceiling; no native Request or bank rollback proof |
| Never-issued oracle recovery | 792 public recovery/expiry/archive executions from 16 actual preparation outputs, including 32 complete preparation-to-archive lifecycles, 160 archives and 160 fresh-revision replay rejections; wallet/agent selectors, five modes, full postimages, donations and failed hashes/PDAs; maximum 337,420 VM instructions and seven hashes under a 500,000 ceiling; no CPI or live-bank claim |
| Public oracle submission | 1,936 executions from eight actual preparation outputs, including 72 fresh-revision replay rejections, maximum requests, 1,023-entry registries, the exact scan-work boundary, prefunded purses, all 44 observed hash-failure positions and corrupted CPI postimages; maximum 477,104 VM instructions under the unchanged 500,000 ceiling; exact System/native ABI hooks, without actual-bank rollback proof |
| Issued-request cleanup | 3,792 executions from eight actual public preparation/submission chains, 408 archives, 400 replay rejections and eight synthetic full-history cases; five modes, both selectors/stack fills, erased storage, separate expiry, all 48 hash-failure positions, corrupt CPI effects and late revision exhaustion; maximum 648,495 VM instructions under a separate 750,000 ceiling; native fulfillment/expiry are fixture states, bank rollback unverified |
| Decision SBF execution | 4,728 readonly executions with both stack fills and exact canonical advice/retained records; rejection evidence exposes no proposal; maximum 235,400 VM instructions under a 500,000 ceiling; synthetic context, no public consumption, policy admission or live persistence claim |
| Public decision consumption | 7,888 compiled-harness checks from 20 actual preparation/submission pairs; 1,776 archives and fresh-revision replay rejections; five modes, both formats/selectors/stack fills, exact funding caps, full postimages, 68 hash-failure positions and five CPI positions; 16 maximum-answer/full-history cases; maximum 1,070,456 VM instructions under a separate 1,250,000 ceiling; native fulfillment is modeled and bank rollback remains unverified |
| Delegated choice admission | 618 admission/execution runs including 562 rejections; 28 complete inference-to-call lifecycles add 140 upstream preparation, submission, consumption and archive invocations; three loaders, both selectors/stack fills, four-entry menus, four readonly accounts and sixteen typed arguments; complete postimages, hash/PDA/Clock failures and replay rejection after the next action archives; maximum admission/execution work 305,485 VM instructions under a 750,000 ceiling |
| Obligation SBF execution | 4,306 runs including 4,234 rejections, both stack fills, complete independent record/payment expectations, one/eight-record bounds, strict deadlines, unlimited-late earned collection, shared principals, replay, surplus overflow and every SHA failure position; maximum 94,388 VM instructions under a 100,000 ceiling; synthetic observations, no real lamport transfers or custody proof |
| Return and state checks | Exact status, return bytes, return call count and full serialized input postimage |
| Interpreter controls | SBF v0 arithmetic semantics, signed/unsigned register and immediate branches, endian widths, internal calls, saved registers, readonly memory, stack gaps, illegal targets and instruction exhaustion |
| ELF controls | Wrong architecture, changed syscall import, writable executable section, extra exports, invalid entrypoint binding/visibility/extent and symbol/header disagreement rejected |
| Heap | No heap mapped in the D test VM |
| Largest observed executions | 22,705 aggregate, 25,057 protocol, 26,928 CPI and 36,883 state VM instructions; not chain CU or cost quotes |
| Account interpreter execution | Maximum 195,912 VM instructions and twelve SHA calls, including full history with the largest account set; below the unchanged 200,000 test ceiling; actual syscall CU and bank behavior remain unmeasured |
| Creation execution | Maximum 394,077 VM instructions and thirteen System CPIs; one-time creation uses a separate 1,000,000-instruction test ceiling, not a timer or chain CU budget |

[Current aggregate execution](research/d-aggregate-execution.json) and
[current protocol execution](research/d-protocol-execution.json) identify the D
runner, fixture digests, artifact digests and measured results. The corresponding
[aggregate build](research/d-aggregate-build.json) and
[protocol build](research/d-protocol-build.json) bind compiler flags and source
hashes. The [CPI build](research/cpi-build.json) and [CPI execution](research/cpi-execution.json)
receipts cover the invocation probe. [State build](research/state-build.json) and
[state execution](research/state-execution.json) cover the persistent-state probe.
[Harness build](research/harness-build.json) and
[harness execution](research/harness-execution.json) cover account-backed writes
with Clock/SHA ABI hooks and exact expected account postimages.
[Creation execution](research/creation-execution.json) covers the same harness
artifact with rent/PDA/System ABI hooks and [independent CLI vectors](research/creation-pdas.json).
[MCP execution](research/mcp-execution.json) covers the same executable's own
accountless descriptions, fixed role variants and publication failures. Registration
and live gateway discovery require separate chain evidence.
[Snapshot build](research/snapshot-build.json) and [snapshot execution](research/snapshot-execution.json)
cover the full-record probe. Its scratch storage is a test output buffer, not an
authenticated bank account or public Prepare/Execute endpoint.
[Registry build](research/registry-build.json) and [registry execution](research/registry-execution.json)
cover the read-only discovery boundary, including source-bound RPC captures.
[Durable discovery execution](research/discovery-execution.json) covers opcode 03
in the harness artifact and binds its [offline PDA vector](research/discovery-pda.json).
[Description build](research/description-build.json) and
[description execution](research/description-execution.json) cover the
[accountless adapter](PROBING.md) using fixed synthetic target bindings and ABI
hooks. [Durable probe execution](research/probe-lifecycle-execution.json) checks
the public lifecycle in the harness artifact, with independent PDA vectors for
the [first attempt](research/probe-pda.json) and [next nonce](research/probe-next-pda.json).
The incompatibility corpus verifies complete retained records and queue postimages,
zero target calls, capped funding, failed-hash preservation, canonical ProgramData
binding and reobservation after funding. Restart cases load the committed queue,
prepare its next target at a fresh PDA and execute the resulting probe.
Detail observations use authenticated retained-list parents and independently
derived child PDAs, checked against the [detail CLI vector](research/detail-pda.json).
The same receipt covers [capability admission](CAPABILITIES.md), including
independently encoded records and the [capability CLI vector](research/capability-pda.json).
Restart checks consume actual committed detail outcomes and reject inventory replay.
[Public readonly actions](READ_ACTIONS.md) authenticate inventory PDAs, require
controller authorization for preparation, pin current code, execute committed
calls permissionlessly and persist exact-result completion. Their
[execution receipt](research/read-action-execution.json) covers complete restarted
lifecycles through archival and adversarial failures.
[Delegated model choices](DECISION_CHOICES.md) use the same readonly execution path
after current-policy, exact-menu and sequence authentication. Their
[execution receipt](research/decision-choice-execution.json) links the full
inference-to-call chain and its independent input/postimage fixtures. Capability
inventory and native fulfillment are modeled; this is not live-bank evidence.
[Obligation build](research/job-build.json) and
[execution evidence](research/job-execution.json) bind the separate contract-core
probe and its independent byte oracle. Its input observations and output payment
plans are synthetic. The public kernel read suite exercises two selectors, account
authentication and the result bytes of a maximum-size job. Its PDA syscall is
modeled against an independently derived address. For the read-only artifact at
commit `69f818d`, a local Agave 3.0.8 validator
executed the public discovery, status and result instructions with a
preloaded Earned job. Status used 39,599 compute units and returned the expected
74 bytes. Result used 39,290 and returned all 347 expected bytes. The receipt
includes the ELF hash, genesis fixture and unsigned simulation requests and
responses. This read-only fixture predates the signed settlement run below.
[Local validator evidence](research/kernel-local-bank.json)

Run `make test-kernel-bank` to create a temporary local validator, finalize its
kernel and execute signed job transactions. This requires Agave 3.0.8 command
line tools, LDC and `libsodium.so.23`. The driver uses public test identities
and a fresh local deployment authority. Reports in `build/kernel-bank-runs/`
contain the finalized ProgramData digest, ELF comparison, transaction signatures,
fees, compute use and terminal account data. Across 13 signed transactions,
one job paid 2,000,000 lamports to its beneficiary and another refunded the same
price to a program-owned account, preserving its owner and data. Six replays
were rejected with no second transfer. In the rollback case the bank executed
the offer, rejected the following instruction, discarded the new job and
charged the payer only the 5,000-lamport transaction fee.
[Funded kernel evidence](research/kernel-paid-local-bank.json)

[Typed-call build](research/tool-build.json) and [execution](research/tool-execution.json)
cover the separate readonly transport probe, including exact CPI infos/metas and
pre/post executable and input-account commitments. The probe authenticates the
synthetic record's hashes but does not prove its on-chain owner/PDA or authorize a
candidate. It cannot be substituted for a public action endpoint.
[Descriptor build](research/descriptor-build.json) and
[execution evidence](research/descriptor-execution.json) bind the owned typed
normalizer, independent expected layouts and the harness artifact used in the
publication/consumption round trips. They prove no executable or spending authority.
[Executable build](research/executable-build.json) and
[execution](research/executable-execution.json) bind the loader-account identity
boundary and independent SHA fixtures. The [source manifest](research/executable-sources.json)
records the inspected runtime paths; actual-bank dispatch remains unverified.
Rerun after source or toolchain changes.

The [reference archive](../tests/fixtures/README.md) preserves the exact expected
bytes from commit `3feabac`. D expands it only after verifying the archive and
individual-file SHA-256 hashes. [Additional fixture generation](../tools/host/corpus.d)
uses an independent D reference model with arbitrary-precision sum arithmetic.
Neither source of expected results imports the production aggregate or protocol
codecs.

The D interpreter supports the tested SBF v0 subset, bounds every memory access,
preserves callee-saved registers and rejects unsupported instructions. It does not
implement JIT, real PDA derivation or CPI, bank account writeback, transaction rollback,
timer firing or oracle settlement. A passing run checks our compiled bytecode in
this test model; it does not close the actual-runtime gate. New instruction or
relocation support needs independent semantic tests before use.

## Historical external-engine evidence

Commit `3feabac` used a Rust runner around `solana-sbpf 0.11.1` and JavaScript host
tooling. Those sources have been removed from the current tree. The dated
[aggregate](research/m0-execution.json) and [protocol](research/m0-protocol-execution.json)
receipts remain evidence for the artifacts and sources identified there, including
2,148 and 972 interpreter/JIT runs. Source paths in those historical JSON receipts
refer to that Git revision. Current commands do not rerun that JIT proof.

The current artifacts differ from those historical binaries, including after
export localization and section garbage collection; their current evidence is the
D test-model receipts. An old green receipt cannot establish compatibility of a
different artifact. Both the historical runner and current D
interpreter remain separate from Slonana's actual loader and bank.

The earlier Agave ledger CLI experiment produced inconsistent access violations.
Its backing-memory lifetime was suspect, but the exact cause was not established
by rebuilding that CLI. It is not used as an acceptance gate. The historical
standalone runner retained its backing buffers and checked outputs explicitly.

## Next gates

1. Exercise the compiled D artifacts through Slonana's actual loader and CPI
   path, including frame privileges, PDA signing, account resizing and rollback.
2. Implement the timer/oracle adapters and prove register/fire/cancel,
   Request/Close, response validation and terminal-state recovery.
3. Implement registry/tool admission, verified settlement/cleanup, inference policy
   and memory; add funded receipt-page rotation and bounded outcome evidence.
4. Prove the protected settlement kernel with the first paid service, including
   timeout/refund paths and complete-cycle costs; measure outside demand separately.
5. Add enforceable disputes and bounded swarm cooperation against verified ABIs.

Repository implementation remains authorized. Deployment, funded operations and
financial issuance retain their separate release and budget gates.
