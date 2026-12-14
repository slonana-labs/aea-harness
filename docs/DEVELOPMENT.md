# D development and Slonad structure

Business handlers take a read-only state and a typed instruction and produce
`Result!(Plan!State)`. A successful plan owns its proposed next state and an
ordered, bounded list of effects. Constructing a plan performs no account writes,
CPI, clock reads or other external work. Errors expose no partially built plan.

Express business validation as named pure predicates composed with `allOf`,
`require` and `pipeline`. Match command/state variants explicitly. Construct
successors through typed record patches and complete effect values; do not thread
a mutable business state through a sequence of guard statements and assignments.
Byte codecs, bounded value constructors and the account interpreter contain the
necessary storage operations.

Account interpreters follow the same shape one level down. Each check or
observation is a named step that returns a status, and
[steps.d](../source/aea/steps.d) composes them: `inOrder` yields the first
nonzero status, `check` lifts a predicate to a step with a fixed status, and
`allIndices` and `eachIndex` are the bounded traversals. A step may fill an
observation destination passed by reference, because the SBF ABI has no
aggregate returns. A function that only publishes returns nothing; `whenOk` and
`whenTrue` run it after a zero status or a true answer, so a publisher is never
written as a check that always passes. A step that needs more than five argument
registers becomes a nested function that closes over its caller's locals. The
[maintenance interpreter](../source/aea/persistence.d), the
[worker adapter](../source/aea/worker_job_accounts.d) and its
[kernel transport](../source/aea/worker_job_transport.d) are written this way.

Older modules still use guard statements. [statement-ratchet.txt](../statement-ratchet.txt)
records how many `if`, `else if` and loop statements each module under
`source/aea` and `programs` may contain. A module without an entry must have
none, so new modules start in this style. `make lint` fails when a count rises
and when the file is stale; `make format` lowers it and never raises it.
`static if`, `static foreach` and `switch` are not counted.

This follows the handler, `Result`, `Plan`, effect-data and Kleisli composition
pattern in the [Slonana D book](https://slonana.com/book), especially chapters 1,
3 and 5. The [book text](https://slonana.com/d-book.md) is identified by the
[research source manifest](research/source-manifest.json). Its allocating examples
and historical syscall examples are not the deployment ABI for this repository.

## Pure decisions and effect interpretation

```mermaid
flowchart TB
    Input["Instruction bytes and account snapshot"] --> Boundary["Decode and authenticate initialized accounts"]
    Boundary --> Typed["Const AgentState and typed Instruction"]
    Typed --> Handler["Pure handler: validate, match command, construct plan"]
    Handler --> Result{"Result.match"}
    Result -- Error --> Reject["Return error; expose no plan"]
    Result -- Success --> Plan["Owned next state and ordered Fx values"]
    Plan --> Audit["Check effect authority and expected revisions"]
    Audit --> Interpreter["Authenticated account and CPI interpreters"]
    Interpreter --> Commit["Atomic effects and account persistence"]
    Interpreter -- Abort --> Rollback["Runtime rolls back transaction"]
```

[slonad.d](../source/aea/slonad.d) implements total error/value matching, `bind`,
`fmap`, `pure_`, `emit`, ordered concatenation, plan binding and Kleisli composition.
`pipeline` composes ordered validation/transformation arrows; `require` lifts a
predicate, `validated` preserves a detailed validator status, and `allOf` combines
named predicates with lazy short-circuit evaluation. Validation-only stages retain
the original const value without copying a whole account state at every step.
`updated` constructs a record from its predecessor and a typed field patch.
[handler.d](../source/aea/handler.d) implements lifecycle command handling without
mutating the caller's state. All business code is `pure @safe nothrow @nogc`.
[state.d](../source/aea/state.d) retains package-private transition primitives for
constructing the local next state. The public handler is the business interface;
direct primitive calls are reserved for internal construction and regression tests.
Pause, configuration and economic-mode maintenance compose admission predicates
and typed Core patches internally; their compatibility wrappers publish a new
Core only after success. Other legacy lifecycle constructors still need migration.

The pinned SBF backend rejects aggregate return values. Result destinations are
therefore explicit inside the composition and construction adapters. This ABI
constraint does not authorize mutable caller state or external effects in a
handler. `const` borrowing also does not imply global immutability: backing bytes
must remain unchanged for the duration of the pure call, and no borrowed view may
escape into a persisted plan. The default result remains an error, including when
an earlier successful output variable is reused for a rejected operation.

The [account interpreter](PERSISTENCE.md) derives authority, cash and time from
initialized runtime accounts, interprets supported maintenance/admin plans and
appends complete terminal action records, retaining their executable snapshots.
The [creation handler](CREATION.md) produces
five bounded `provisionAccount` effects from authenticated rent, address and balance
observations. Its interpreter stages records, executes System CPIs and checks each
postimage before committing headers. Maintenance rejects provisioning effects.
[Readonly actions](READ_ACTIONS.md) bind an owned `Result!ReadCall`, execute its
bounded CPI and derive trusted completion observations only after transport,
source-preservation and exact-result checks. The pure handler then produces the
completion persistence plan. The internal `reconcileExpired` instruction requires
both verified settlement and recovery observations; its plan records actual costs,
preserves deadline failure and rejects refund-as-revenue accounting. The
[oracle Close interpreter](ORACLE.md#native-close-transport) returns owned
terminal evidence and exact refund facts. The
[retained question handlers](ORACLE_INTENTS.md) consume owned observations through
pure issue/close/abandon plans and rehydrate exact requests after reload. Their
settlement candidates retain false authority flags. The native-oracle adapter
constructs a question from the admitted snapshot and checks both commitments on
reload. Public preparation authenticates controller authority, reserves Core
budget and provisions the canonical question. Public never-issued recovery
authenticates Prepared state and its absence of committed funding before
supplying settlement/recovery proofs. It computes expiry and reconciliation
locally, then stages all writes; pure handlers never perform these IO checks.
Public Request submission authenticates the retained question, admits a pure
issue plan from current rent quotes, funds the exact purse deficit and verifies
native CPI before publishing Pending. Public Close orchestration, autonomous policy admission and purse
accounting remain pending.
The separate [state probe](../probes/state_entry.d)
only encodes a proposed state for testing; its trusted observation flags are test
inputs. Clients cannot submit `adminAuthorized`, `settlementVerified` or
`recoveryVerified` as public capabilities. `Result.match` infers its arms'
attributes: pure business arms remain pure, while the interpreter can perform IO
after selecting a successful plan.

The [obligation core](OBLIGATIONS.md) uses a separate `Result!JobPlan`: an owned
next state, optional complete result, and at most one typed price/refund/surplus
payment. The pure handler matches explicit lifecycle variants and validates
small named invariants. `JobObservation` is an interpreter-only input; the
synthetic test probe cannot establish signer authority, custody or balances.
Kernel effects are deliberately not accepted by the harness maintenance interpreter.

[Executable snapshot views](SNAPSHOTS.md) borrow canonical bytes and revalidate
them at binding boundaries. Their accessors retain explicit bounds even if backing
bytes change. Durable-record encoding stages source bytes before writing, including
when input and output overlap. Slice getters use output parameters, and grouped
load results keep SBF calls within the backend's register limit. Maintenance
reuses validated observations only within one invocation, with unchanged backing
bytes and no intervening external CPI. The receipt append borrows the terminal
record until commit, where it must be copied before the journal is overwritten.
Public codec boundaries still validate their inputs independently.

| Value | Meaning | Enforced boundary |
|---|---|---|
| `Result!T` | Error or value, with a private active tag | Callers must supply both match arms; default initialization is an error |
| `Plan!S` | Owned next state plus at most five effect descriptions | Composition fails on capacity overflow |
| `Fx` | An inert tag, revision/sequence and expected predecessor | No borrowed byte pointers, closures or ambient authority |
| `Instruction` | Internal command plus verified observations | Authentication precedes handler invocation |
| `Handler` | Const state and instruction to an explicit result destination | No syscall or account mutation |

Effects preserve their original order. Archive emits `appendReceipt`, then
`persistJournal`, then `persistCore`. The append references the exact terminal
journal in the authenticated prestate, before the journal is cleared in the new
state. The interpreter must atomically append that record and persist both new
records, rejecting mismatched revisions or duplicate sequences. A pure plan alone
does not establish atomicity: that property depends on runtime rollback and the
interpreter's complete account and postcondition checks.

The [registry scanner](REGISTRY.md) is another pure mapping: const cursor and
account observation to `Result!RegistryBatch`. Its returned cursor describes
proposed progress and grants no persistent authority. The [discovery handler](../source/aea/discovery.d)
combines that result with the authenticated core and discovery state, producing
`Result!(Plan!DiscoveryState)`. The [public interpreter](../source/aea/discovery_input.d)
checks exact source/PDA binding, both expected revisions and runtime Clock before
committing one `persistDiscovery` effect. Maintenance rejects that effect type.

The [description adapter](PROBING.md) uses a pure `Result!ProbeCall` constructor
for owned list/detail wire data. Its interpreter authenticates the exact target
account, clears return data, performs an accountless CPI and checks the producer
and bounds before publishing reply bytes. This transport primitive grants no
capability authority. The [durable probe handler](../source/aea/probe_state.d)
maps const Core/discovery/attempt observations to `Result!(Plan!ProbeAttempt)`.
Preparation emits exact provision, attempt and discovery effects; completion emits
attempt and discovery effects. Its interpreter validates their order, funds only
the capped deficit, and verifies protected account postimages before persistence.
Descriptor normalization and inventory admission remain separate boundaries.

The [detail handler](../source/aea/detail_state.d) consumes a const observed list
and emits child-attempt effects only. Its interpreter authenticates the retained
parent and selects an advertised ordinal before funding. The parent is readonly;
its original response digest and header are verified again before child persistence.
List/detail response commitments include their method and opcode. The pending
child survives failed transactions and supports independent deadline cleanup.

The [capability handler](../source/aea/capability.d) maps const Core, list, detail
and authenticated admission observations to `Result!(Plan!CapabilityMeta)`.
Its assessment retains authority/payment requirements instead of converting claims
into grants. The interpreter verifies exact list/detail identities and hashes,
then interprets a capped `provisionAccount` followed by `persistCapability`.
All three source accounts are hashed before funding and checked again afterward.
The owned claim has a canonical codec; structural decoding and commitment
verification are separate operations. No advertised tool is called during admission.

The [typed call compiler](../source/aea/tool_call.d) maps const inventory, claim
and snapshot/Core observations to `Result!ReadCall`. The value owns bounded wire
bytes, keys, owners and return types. Its default is invalid. The
[readonly interpreter](../source/aea/tool_invoke.d) resolves those bindings against
the refreshed frame, pins code, constructs minimum CPI infos, and verifies input
preservation and typed results. It cannot settle a job or persist completion;
the enclosing action must supply authorization and its semantic postcondition.

The [harness MCP interface](MCP.md) separates pure instruction selection from
return-data publication. Compile-time descriptions emit bounded literal bytes;
they do not assemble JSON at runtime. Agent-name selectors borrow the original
payload through a read-only view and pass through the same authenticated
interpreters as wallet instructions. The compiled corpus checks both dispatch
forms against independent expected account postimages.

The [JSON parser](JSON.md) maps constant bytes to `Result!JsonView` with an explicit
container-state machine. Its owned token tape and temporary hash scratch use
separate bounded storage; the returned view borrows only the caller's input.
Decoded-key hashes filter exact comparisons, whose shared work allowance is also
bounded. Typed admission must consume this view before buffer reuse or external IO
and produce owned approved fields. Parsing itself emits no effects.

The [descriptor normalizer](DESCRIPTORS.md) consumes a const view and returns
`Result!ToolClaim`. Its private bounded record owns field names and account/price
claims; it preserves missing-layout flags and never emits a CPI or persistence
effect. A successful normalization is evidence for later policy admission.
It is not an executable action. Keep literal schema selection at compile time;
ordinary D string comparisons can emit unsupported runtime array helpers in SBF.

The [executable identity boundary](EXECUTABLES.md) separates pure account-shape
inspection from the runtime hash syscall. `Result!ExecutableView` borrows the
validated account slices; `Result!CodeIdentity` owns the resulting commitment.
Hash failures clear the result and never publish a partially written digest.

```mermaid
sequenceDiagram
    participant C as Caller
    participant F as Handler f
    participant G as Handler g
    participant R as Result
    C->>F: Const state, instruction
    alt f fails
        F->>R: Error; g is not evaluated
    else f produces a plan
        F->>G: Proposed state, same instruction
        alt g fails or effects exceed capacity
            G->>R: Error; no partial plan
        else both succeed
            G->>R: g state, f effects followed by g effects
        end
    end
```

Composition obeys the tested identity and associativity laws when the combined
effect sequence fits the fixed capacity. Overflow is a total error; this bounded
implementation does not claim an unrestricted allocating free monad. `pure` permits
local construction and output destinations. Loops over bounded bytes and local
copies remain appropriate; external mutation belongs exclusively to the interpreter.

## Matching and validation rules

- Match known command, phase, outcome and effect variants explicitly. Use
  `final switch` for closed enums so adding a variant requires handling it.
- Reject arbitrary wire tags before a closed match. Each matching helper checks
  its own tag bounds; its callers' checks are insufficient for separate compilation.
  Raw wire opcodes use `switch` with an error-producing `default`.
- Give shared invariants meaningful names. Validate identity, counters, policy,
  budgets and phase-specific shape separately. Keep arithmetic and access bounds
  before subtraction, indexing or slicing; splitting a guard must preserve that order.
- Keep predicates short. Do not hide a large mixed `&&`/`||` expression behind a
  new function name. Prefer separate rejection rules and exhaustive variant matches.
- Match lifecycle permissions, creation roles and persistence ordering as closed
  variants. A receipt append must precede journal persistence; core persistence
  terminates the effect sequence. Keep arithmetic admission rules separate from
  mode permissions and from effect execution.
- Errors must preserve input state. A default result must fail closed, and no
  error arm may expose an inactive value or a partially constructed effect list.
- Keep unsafe pointer operations inside reviewed loader/CPI boundaries. Host
  tools may allocate; on-chain modules must remain bounded and independent of Phobos.

The pinned SBF backend requires explicit result destinations for aggregate values.
An attempted `std.sumtype` implementation reached unsupported aggregate-return
helpers and stack limits with the tested flags. This repository therefore uses a
private stack-backed tagged result and compile-time composition. This is a measured
constraint of this implementation/toolchain, not a claim that every use of
`std.sumtype` is impossible. Do not increase the 4,096-byte frame limit to conceal
an oversized handler; split phases or reduce owned data.

## Limits you will hit

| Limit | What to do |
|---|---|
| No new `if` or loop statements in on-chain code | Compose predicates and steps. Lint enforces it through [statement-ratchet.txt](../statement-ratchet.txt) |
| At most five argument registers per function; a slice uses two | The error is `stack arguments are not supported`. Use a nested function that closes over locals |
| No struct return values | Write the result to a `ref` destination |
| Stack frame at most 4,096 bytes | Put large locals in their own `pragma(inline, false)` function |
| Complexity at most 30 per function | Split the function |
| Any change to code the kernel compiles changes its hash | Update the pin in [worker_kernel_id.d](../source/aea/worker_kernel_id.d); the build fails until it matches |
| Test oracles in `tools/host/` do not import production modules | They are a second, independent implementation of the byte layouts |

## Checks for the worker adapter

The worker adapter is the code that earns money, so it has two extra checks.

`make check` runs [over a hundred cases](../tools/host/worker_fixtures.d) against the built
harness. Each case is one preparation or one execution. A rejected case names
the exact status it must return and must leave every account byte unchanged.
When the harness calls the kernel, the [check](../tools/host/worker_checks.d)
runs the built kernel, so accept, submit and pay run for real. It can also change
an account after a kernel call returns, the way a misbehaving callee would, and
the harness must refuse.

`make test-worker-mutants` proves those cases can fail. It copies the source
into `build/mutants/`, breaks one rule in the copy, builds the harness from it
and requires the case written for that rule to fail. The
[list of breaks](../tools/host/worker_mutations.d) is plain text replacement.
It takes about twelve minutes, so it is not part of `make check`. Run it after
changing the adapter or its cases. When you add a rule, add a case and a break.

`make test-kernel-mutants` does the same for the kernel's money rules. It writes
only the one broken file into `build/kernel-mutants/`, puts it first on the
import path and requires a native test to fail. The
[list of breaks](../tools/host/kernel_mutations.d) breaks rules that back each other in pairs and names the one
check it leaves out, `knownOperation`. `make check` runs it,
about a minute on sixteen cores, so a change to `job.d`, `job_transition.d`, `job_offer.d`, `job_state.d` or `worker_job.d` cannot skip it.

Neither check runs on a validator. Address derivation is a lookup table, and
nothing enforces account privileges or rolls back a failed transaction. Those
need `make test-worker-bank`.

## Formatting and lint

Install the pinned D tools once:

```sh
dub run --compiler=ldc2 --build=release dfmt@0.15.2 -- --version
dub run --compiler=ldc2 --build=release dscanner@0.15.2 -- --version
make format
make lint
make check
make check-docs
```

[`tools/host/style.d`](../tools/host/style.d) discovers tools through `DFMT` and
`DSCANNER`, then `PATH`, then their DUB package cache. Both versions must be
`0.15.2`. The [EditorConfig](../.editorconfig) specifies four spaces, Allman braces,
LF endings and a 100-column formatting target. The [D-Scanner configuration](../dscanner.ini)
sets a 120-column hard limit. All files under `source`, `probes`, `tests` and
`programs` and `tools` participate. `make lint` checks without editing; `make format` applies
formatting and then runs lint. `make check` requires both before testing.
The wrapper also rejects dfmt's filename-prefixed parser diagnostics when that
tool returns status zero. A subprocess regression verifies that malformed source
is reported and remains byte-for-byte unchanged.

D-Scanner enforces a maximum cyclomatic complexity of 30 for every function,
including host tools, probes and tests, with no module exclusions. Its metric
counts branching constructs and logical operators; it is a ceiling, not a target
or a substitute for reviewing short predicates. Split functions by responsibility:
envelope placement, account refresh, CPI target authentication, receipt accounting
and lifecycle effect validation each have their own boundary.

The loader decodes one account at a time into a local frame and publishes it only
after validating the trailer. CPI preflight checks the target, derived signer
roles and account privileges in order. Creation separates account roles, command
decoding, runtime observations and System effects; every record is staged before
provisioning starts. Persistence matches each effect only after checking its
position in the receipt/journal/core sequence. These boundaries preserve rejection
order and keep each bounds check ahead of the access it protects.

A subprocess regression accepts a function at exactly 30, then adds one ternary
to reach 31. Both `format` and `lint` must reject it, and `lint` must preserve
the source bytes. The pinned metric also counts early returns, so focused guard
functions remain appropriate even when they have no nested branches.

Two noisy lint heuristics are disabled explicitly: undocumented declarations
(field contracts are documented with their schemas) and could-be-immutable
(values populated through `ref` output parameters are misclassified). Logical
precedence, unused results and the remaining enabled checks stay active.

Tests cover malformed tags in native and compiled code, financial and lifecycle
boundaries, result laws, effect ordering, short-circuit errors, overflow and input
preservation. Compiled fixtures use independently assembled expected bytes.
[Implementation evidence](IMPLEMENTATION.md) distinguishes this D test model from
actual Slonana execution, authentication, custody and autonomous economic behavior.
