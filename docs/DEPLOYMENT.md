# Deployment

How the two programs go onto Slonana and into the AEA registry. These steps
have not been run yet, for two reasons:

- The deploying wallet has no SLON, and SLON has no faucet.
- The programs have only ever run on a local Agave validator. Three
  differences between Agave and Slonana were found by reading
  ([R-13 to R-15](RESEARCH.md#r-13-the-programdata-executable-flag-is-not-stable-on-slonana)).
  Run the full lifecycle on a Slonana bank before the step below that cannot be
  undone.

## What it costs

`make deploy-preflight` reads the built programs, live rent, the fee per
signature and the wallet's balance, and prints what is missing. It reads an
address, never a key:

```sh
make build-sbf
SLON_DEPLOYER=<wallet address> make deploy-preflight
```

On 7 December 2026 it asked for about 1.21 SLON:

| Program | Size | Capacity | Lamports |
|---|---|---|---|
| Kernel | 1.19 MB | Exact | 167,154,120 |
| Harness | 4.98 MB | Double, to leave room for upgrades | 1,046,661,550 |

About 432 million of that is rent for the two upload buffers. The preflight
counts it because the wallet must hold it during the upload.

## Order

```mermaid
flowchart TB
    Pre["make deploy-preflight passes"] --> K["Deploy kernel at exact capacity"]
    K --> Fix["Remove the kernel's upgrade authority"]
    Fix --> Check["Read back: code hash, capacity, no authority"]
    Check --> H["Deploy harness"]
    H --> Reg["Read back both registry entries"]
```

The kernel goes first because the harness only works with a kernel that has
exactly the reviewed code, no spare capacity and no upgrade authority. All three
are checked on chain by [worker_job_trust.d](../source/aea/worker_job_trust.d).

## Commands

The Slonana CLI registers a program in the AEA registry as part of
`program deploy`. `--aea-kind` is required.

Kernel:

```sh
slonana program deploy build/sbf/kernel.so \
    --program-keypair <kernel keypair> \
    --max-len 1193040 \
    --aea-kind escrow --aea-name aea-job-kernel
```

Remove its upgrade authority. This cannot be undone:

```sh
slonana program invoke BPFLoaderUpgradeab1e11111111111111111111111 \
    --data 04000000 \
    --account <kernel ProgramData>:w \
    --account <wallet address>:s
```

Check it:

```sh
slonana program show <kernel program id>
```

`Upgrade Authority` must read `none: immutable`, and the ProgramData account must be
1,193,085 bytes. The SHA-256 of its bytes after the first 45 must equal the pin
in [worker_kernel_id.d](../source/aea/worker_kernel_id.d).

Harness:

```sh
slonana program deploy build/sbf/harness.so \
    --program-keypair <harness keypair> \
    --aea-kind agent --aea-name aea-harness
```

## Before you start

- `make check` and the three `make test-*-bank` runs pass on the commit you deploy.
- `make deploy-preflight` passes. It fails while a rule in the code disagrees
  with the live network or the wallet is short.
- Keep both program keypairs. A lost program keypair cannot be recreated, and a
  half-finished deploy needs it to resume.

## After

Record both program ids, both ProgramData addresses, the deploy slots, the
transaction signatures and the two code hashes in
[docs/research](research/), and update the status line in the
[README](../README.md).
