# AEA Harness

An on-chain autonomous agent runtime for Slonana, written entirely in D.

An agent built on it holds its own treasury, discovers tools through the AEA
registry, buys inference through the oracle when it helps, does paid work for
customers, and keeps a hash-chained record of what it did and what it cost. The
model advises. Deterministic code decides what is authorized.

There are two programs:

| Program | Source | Role |
|---|---|---|
| Harness | [programs/harness.d](programs/harness.d) | The agent: state, treasury, journal, discovery, inference, worker adapter |
| Kernel | [programs/kernel.d](programs/kernel.d) | Customer escrow for fixed-price jobs. Pays or refunds on its own terms, even if the agent stops |

## Status

| Area | State |
|---|---|
| Agent state, budgets, journal, receipts | Works. Native and compiled tests |
| Funded creation, wallet or multisig control | Works. Signed transactions on a local validator |
| Registry scan, tool probing, typed readonly calls | Works. Tests use captured network data |
| Oracle inference: prepare, issue, consume, clean up | Works in tests. Not yet verified on the target bank |
| Kernel escrow: offer, accept, submit, pay, refund | Works. Signed transactions on a local validator |
| Agent earns from a kernel job into its treasury | Works. Signed transactions on a local validator |
| Deployment on Slonana, AEA registry listing | Not done. One loader rule disagrees with the live chain, see [R-13](docs/RESEARCH.md#r-13-the-programdata-executable-flag-is-not-stable-on-slonana) |
| Agent picks its own jobs and providers | Not done |
| A paying customer | Not done |

Details and evidence: [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md).
Ordered open work: [docs/TODO.md](docs/TODO.md).

## Quick start

You need Linux x86-64 and:

- GNU Make
- [LDC](https://github.com/ldc-developers/ldc/releases) 1.41.0, as `ldc2` on `PATH` or in `LDC`
- Solana platform-tools v1.52, for its `ld.lld`. Default location:
  `~/.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld`, or set `SBF_LINKER`
- dfmt and D-Scanner 0.15.2

Install the two style tools once:

```sh
dub run --compiler=ldc2 --build=release dfmt@0.15.2 -- --version
dub run --compiler=ldc2 --build=release dscanner@0.15.2 -- --version
```

Then:

```sh
git clone https://github.com/slonana-labs/aea-harness.git
cd aea-harness
make check
```

`make check` formats-checks and lints every D file, runs the native tests, builds
every SBF program, and executes the compiled programs in a D virtual machine. It
takes a few minutes. Each test group prints a `PASS` line, each program prints
its size and hash, and the command exits 0. It reads no wallet and sends no
transaction.

The build verifies the compiler and linker digests against
[toolchain/lock.json](toolchain/lock.json) and stops on a mismatch. If it stops
there, you have a different tool version than the pinned one.

## See an agent get paid

This runs both programs on a real local validator with signed transactions. It
needs Agave 3.0.8 (`solana`, `solana-keygen`, `solana-test-validator`) on `PATH`.

```sh
make test-worker-bank
```

It creates an agent, has a customer fund a job in the kernel, lets the agent
prepare and execute it, and checks that the treasury received exactly the price,
once. It then replays the transaction, cancels a second job, and checks that
neither changes the books. A report with every transaction and its compute cost
lands in `build/kernel-bank-runs/`.

Two narrower runs exist: `make test-kernel-bank` for escrow alone and
`make test-harness-bank` for agent creation.

## Repository map

| Path | Contents |
|---|---|
| `source/aea/` | All on-chain logic, one module per concern |
| `programs/` | The two deployable entrypoints. Thin dispatch only |
| `probes/` | Small test-only entrypoints that expose one module to the VM |
| `tests/` | Native unit tests, one `*_test.d` per module |
| `tools/aea.d` | The build tool behind every `make` target |
| `tools/host/` | Host-side test oracles, fixtures, the D VM and ELF checks |
| `tools/local_kernel_bank.d` | The local-validator scenarios |
| `toolchain/`, `vendor/` | Pinned tool digests, export map, linker script |
| `docs/` | Design, specification and one document per boundary |

There is no Node, Rust, Cargo or Python anywhere. Build, fixtures and test
drivers are D.

## How the code is organized

Every feature is split in two.

**Pure handlers** take a read-only state and a typed instruction and return a
plan: the next state plus a short list of effects. They do no IO. They are built
by composing named predicates, so a handler reads as a list of rules. Shortened
from [source/aea/worker_job.d](source/aea/worker_job.d):

```d
void planWorkerJob(ref const JobState offered, ref const WorkerPolicy policy,
        ref const WorkerObservation observed, ref Result!WorkerAdmission output)
{
    const input = AdmissionInput(offered, policy, observed);
    pipeline!(
            require!(validOffer, WorkerStatus.state),
            require!(boundOffer, WorkerStatus.identity),
            require!(futureWindow, WorkerStatus.deadline),
            require!(positiveMargin, WorkerStatus.margin),
            require!(priceCovered, WorkerStatus.funding),
            admissionValue
    )(input, output);
}
```

**Interpreters** sit at the account boundary. They authenticate accounts, read
the clock, call the pure handler, and write the result. They are composed the
same way, from status-returning steps. From
[source/aea/worker_job_accounts.d](source/aea/worker_job_accounts.d):

```d
private ulong load(ubyte[] bytes, ref WorkerContext context) @system nothrow @nogc
{
    return inOrder!(capturedLayout, workerCommand, roles, loadRecords, boundWire, observedLedger,
            check!(trustedParties, WorkerStatus.identity),
            check!(treasuryFunded, WorkerStatus.funding), admissionGate)(bytes, context);
}
```

The combinators live in [source/aea/slonad.d](source/aea/slonad.d) (`Result`,
`pipeline`, `require`, `allOf`, `match`) and
[source/aea/steps.d](source/aea/steps.d) (`inOrder`, `check`, `allIndices`, `whenOk`).
The full rules are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

```mermaid
flowchart LR
    Bytes["Account bytes"] --> Interp["Interpreter: authenticate, observe"]
    Interp --> Handler["Pure handler: validate, plan"]
    Handler --> Plan["Plan: next state and effects"]
    Plan --> Write["Interpreter: verify plan, write accounts"]
```

## Making a change

1. Find the module in `source/aea/` and its test in `tests/`.
2. Write the rule as a named predicate and add it to the pipeline. Add the test.
3. `make format`, then `make check`.
4. If you touched account handling or a CPI, run the matching `make test-*-bank`.

Things that will stop you, and why:

| Rule | Reason |
|---|---|
| No new `if` or loop statements in on-chain code | Lint enforces it through [statement-ratchet.txt](statement-ratchet.txt). A new module must have none; an old one may only lose them. Use predicates, `pipeline`, `inOrder` and a `switch` to match variants |
| A function takes at most five argument registers; a slice uses two | SBF backend limit. The error is `stack arguments are not supported`. Close over locals with a nested function instead |
| No struct return values | SBF backend limit. Results go to a `ref` destination |
| Stack frame at most 4,096 bytes | SBF limit. Large locals go in their own `pragma(inline, false)` function |
| Complexity at most 30 per function | Enforced by lint, no exclusions |
| Changing anything the kernel compiles changes its hash | The harness pins the exact kernel image in [source/aea/worker_kernel_id.d](source/aea/worker_kernel_id.d). The build fails until the pin matches |
| Test oracles in `tools/host/` do not import production modules | They are an independent second implementation of the byte layout |

## Make targets

| Target | What it does |
|---|---|
| `make check` | Everything below except the validator runs. Run before every commit |
| `make format` | Apply dfmt, then lint |
| `make lint` | Check formatting and lint without editing |
| `make test` | Native tests only |
| `make build-sbf` | Build all on-chain programs into `build/sbf/` |
| `make test-sbf` | Run compiled programs in the D VM |
| `make check-docs` | Markdown fences, local links, JSON |
| `make test-kernel-bank` | Escrow on a local validator |
| `make test-harness-bank` | Agent creation on a local validator |
| `make test-worker-bank` | Agent earning from the kernel on a local validator |
| `make inspect-network` | Read-only checks against Slonana RPC, including whether deployed programs match what the harness requires. Fails today, see R-13. `SLON_RPC` overrides the endpoint |

All output goes under the ignored `build/` directory.

## How an agent works

```mermaid
flowchart TB
    Buyer["Buyer funds a defined result"] --> Job["Job in kernel escrow"]
    Job --> Agent["Agent: policy and state"]
    Registry["AEA registry and admitted tools"] --> Agent
    Agent --> Think{"Need new information?"}
    Think -- "Yes" --> Oracle["Inference through the oracle"]
    Think -- "No" --> Act["Bounded tool execution"]
    Oracle --> Check["Validate advice against policy"]
    Check --> Act
    Act --> Verify["Verify delivery and settle"]
    Verify --> Memory["Receipts, costs and memory"]
    Memory --> Agent
    Verify --> Earn["Earned revenue"]
    Earn --> Agent
```

Who controls what:

```mermaid
flowchart TB
    Owner["Owner or multisig"] --> Rules["Goals, limits, operating allocation"]
    Rules --> Agent["Agent"]
    Agent --> Purse["One-operation purse"]
    Purse --> Tool["Admitted provider"]
    Customer["Customer"] --> Kernel["Immutable kernel"]
    Agent -- "Result" --> Kernel
    Kernel --> Payout["Payout or refund by the original terms"]
```

Routine work spends an existing allocation without new signatures. Changing
goals or limits needs the controller. Customer money in the kernel follows the
terms fixed when the job was funded, whatever happens to the agent.

## Documentation

Start here:

| Question | Document |
|---|---|
| What exists and how was it verified? | [IMPLEMENTATION.md](docs/IMPLEMENTATION.md) |
| How do I write D the way this repo does? | [DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| What is the overall design? | [DESIGN.md](docs/DESIGN.md) |
| What must the code enforce? | [SPEC.md](docs/SPEC.md) |
| What is next? | [TODO.md](docs/TODO.md) |

Agent runtime:

| Topic | Document |
|---|---|
| State, budgets, deadlines | [STATE.md](docs/STATE.md) |
| Account interpreter and receipt chain | [PERSISTENCE.md](docs/PERSISTENCE.md) |
| Creating and funding an agent | [CREATION.md](docs/CREATION.md) |
| Frozen tool calls that survive restart | [SNAPSHOTS.md](docs/SNAPSHOTS.md) |
| Account decoding and wire formats | [PROTOCOL.md](docs/PROTOCOL.md) |
| Cross-program calls and signer limits | [CPI.md](docs/CPI.md) |
| The harness's own on-chain tool interface | [MCP.md](docs/MCP.md) |
| Owner, multisig and authority | [MULTISIG.md](docs/MULTISIG.md) |

Tools and inference:

| Topic | Document |
|---|---|
| Registry scanning | [REGISTRY.md](docs/REGISTRY.md) |
| Asking a program to describe itself | [PROBING.md](docs/PROBING.md) |
| JSON parsing without allocation | [JSON.md](docs/JSON.md) |
| Turning descriptions into typed claims | [DESCRIPTORS.md](docs/DESCRIPTORS.md) |
| Admitting a capability | [CAPABILITIES.md](docs/CAPABILITIES.md) |
| Detecting program upgrades | [EXECUTABLES.md](docs/EXECUTABLES.md) |
| Typed readonly calls | [TOOL_CALLS.md](docs/TOOL_CALLS.md), [READ_ACTIONS.md](docs/READ_ACTIONS.md) |
| Oracle requests and responses | [ORACLE.md](docs/ORACLE.md), [ORACLE_INTENTS.md](docs/ORACLE_INTENTS.md) |
| Using model output safely | [DECISIONS.md](docs/DECISIONS.md), [DECISION_CHOICES.md](docs/DECISION_CHOICES.md) |

Paid work and economics:

| Topic | Document |
|---|---|
| Escrow, payout, refund | [OBLIGATIONS.md](docs/OBLIGATIONS.md) |
| The first service and where every unit goes | [FIRST_SERVICE.md](docs/FIRST_SERVICE.md) |
| Shared treasuries and financing | [dao-for-swarms.md](docs/dao-for-swarms.md) |
| Messaging between people and agents | [AGICHAN.md](docs/AGICHAN.md) |
| Threat model | [SELF_REVIEW.md](docs/SELF_REVIEW.md) |
| What is observed versus assumed | [RESEARCH.md](docs/RESEARCH.md) |

## Scope notes

The public Slonana `aea_harness` is a separate reference implementation and is
not the code in this repository. This harness has its own deployment identity
and versioned ABI. Research baseline: 5 December 2026. Recorded evidence:
[live observations](docs/research/live-observations.json),
[source manifest](docs/research/source-manifest.json).
