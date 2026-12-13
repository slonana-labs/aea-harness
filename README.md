# AEA Harness

An on-chain agent runtime for Slonana, written in D.

An agent has its own treasury. It finds tools in the AEA registry, can pay for
model inference, does paid jobs for customers, and keeps a record of what it did
and what it cost.

There are two programs:

- **Harness** ([programs/harness.d](programs/harness.d)) is the agent.
- **Kernel** ([programs/kernel.d](programs/kernel.d)) holds a customer's payment
  for a job and pays the agent or refunds the customer.

## Requirements

Linux x86-64 with:

- GNU Make
- [LDC](https://github.com/ldc-developers/ldc/releases) 1.41.0 (`ldc2` on `PATH`)
- Solana platform-tools v1.52, for its linker
  (`~/.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld`, or set `SBF_LINKER`)
- dfmt and D-Scanner 0.15.2:

```sh
dub run --compiler=ldc2 --build=release dfmt@0.15.2 -- --version
dub run --compiler=ldc2 --build=release dscanner@0.15.2 -- --version
```

## Build and test

```sh
git clone https://github.com/slonana-labs/aea-harness.git
cd aea-harness
make check
```

This lints the code, runs the unit tests, builds both programs and runs the
compiled programs in a test VM. It takes a few minutes and should end with exit
code 0. It needs no wallet and sends no transaction.

## Run it on a local validator

With Agave 3.0.8 installed (`solana`, `solana-keygen`, `solana-test-validator`):

```sh
make test-worker-bank
```

This starts a local validator, creates an agent, has a customer fund a job, lets
the agent do the job, and checks that the agent was paid exactly once. The
report is written to `build/kernel-bank-runs/`.

## Layout

| Path | Contents |
|---|---|
| `source/aea/` | On-chain logic, one module per concern |
| `programs/` | The two program entrypoints |
| `tests/` | Unit tests, one `*_test.d` per module |
| `tools/` | The build tool and the test fixtures |
| `docs/` | Design and one document per subsystem |

Everything is D, including the build tool and the tests.

## Writing code here

On-chain code is written as small named rules that are composed, without `if`
chains or loops:

```d
pipeline!(
        require!(validOffer, WorkerStatus.state),
        require!(boundOffer, WorkerStatus.identity),
        require!(futureWindow, WorkerStatus.deadline),
        require!(positiveMargin, WorkerStatus.margin),
        require!(priceCovered, WorkerStatus.funding),
        admissionValue
)(input, output);
```

To make a change:

1. Find the module in `source/aea/` and its test in `tests/`.
2. Add the rule and a test for it.
3. Run `make format`, then `make check`.
4. If you changed account handling, also run `make test-worker-bank`.

[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) has the full style rules and the
compiler limits you are likely to hit.

## Make targets

| Target | What it does |
|---|---|
| `make check` | Lint, unit tests, build, VM tests. Run before every commit |
| `make format` | Format the code, then lint |
| `make test` | Unit tests only |
| `make build-sbf` | Build the programs into `build/sbf/` |
| `make check-docs` | Check links and code fences in the docs |
| `make test-worker-mutants` | Break the paid-work rules one by one and require a failing test |
| `make test-kernel-mutants` | Break the kernel's money rules one by one and require a native test to fail; `make check` runs it |
| `make test-worker-bank` | Agent earns from a job on a local validator |
| `make test-kernel-bank` | Escrow only, on a local validator |
| `make test-harness-bank` | Agent creation only, on a local validator |
| `make inspect-network` | Read-only checks against the live Slonana RPC |
| `make probe-live-offer KERNEL=<id> PAYER=<address>` | Simulates one unsigned offer on a deployed kernel; sends nothing |
| `build/live-kernel-probe lifecycle RPC KERNEL PAYER_SEED WORKER_SEED NONCE` | Sends offer, accept, submit and pay with throwaway keys (`make build/live-kernel-probe` first) |
| `REHEARSE_SPEND=yes make rehearse-kernel` | Deploys a copy of the pinned kernel, freezes it and runs the good and cancel paths. About 0.17 SLON |

## Status

Everything above works locally. The kernel is on Slonana with its upgrade authority
still set; the harness is not deployed and rejects this kernel until the authority is
gone. See [DEPLOYMENT.md](docs/DEPLOYMENT.md#record).
[docs/TODO.md](docs/TODO.md) lists what is left.

## Documentation

- [DESIGN.md](docs/DESIGN.md): what the system is and why
- [IMPLEMENTATION.md](docs/IMPLEMENTATION.md): what exists and how it was tested
- [DEVELOPMENT.md](docs/DEVELOPMENT.md): how to write code here
- [SPEC.md](docs/SPEC.md): the rules the code must enforce
- [OBLIGATIONS.md](docs/OBLIGATIONS.md): how job escrow, payout and refund work
- [DEPLOYMENT.md](docs/DEPLOYMENT.md): how to put the programs on Slonana

The rest of [docs/](docs/) has one document per subsystem.
