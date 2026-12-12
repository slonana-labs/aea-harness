# Deployment

How the two programs go onto Slonana and into the AEA registry. The kernel is
deployed (see [Record](#record)). The steps after it have not been run, for two
reasons:

- The harness needs about 1.05 SLON and the wallet holds about 1.08 SLON.
- The programs have only run on a local Agave validator. Three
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

## Record

Kernel, deployed 9 December 2026 on `rpc.slonana.com`, upgrade authority still set:

| Item | Value |
|---|---|
| Program | `HRekqNnwj9v9kjn2GjGJtpUNNAfgXymaQvYv2HbKUUPa` |
| ProgramData | `BQxygRdTGFrNSjayMCKyLLapkqmGkuAL6XsFgMA72UpV` |
| Authority | `7UxuQ3YDkuPZRTcEZzkZXbDGCnVgNCMtDUZ995QgTt52` |
| Slot | 125583287 |
| Deploy tx | `49JT8bpbYZrZb73tm2tFjBLofE2fbCbc38gdAqN2pZQZMbijrihTQie8sqVHYC9S7dxJASU7SgyQwep79i1Kj2un` |
| Registry tx | `3rkZFkqvHCKtQR3HpMyjyXvFC5xSGfkFpPmHTAei6Q9UapuuXiDDazcfEAyiqk6BNdkCd76NZasCoWsHCErAiKKH` |
| Registry entry | `GZiGMYp4kwiAgTKWFjVCneGXumr5SR2NGV8wW4Z6ZJkL`, kind Escrow, name `aea-job-kernel` |
| ProgramData length | 1,193,085 bytes |
| SHA-256 after byte 45 | `db0e398d4f03cdaf775010fa6c0ee42cc6512518e7f7968e36933e02afa94342`, equal to the pin |

A read-only simulation of the kernel's version query ran against it on 11 December:
it executed and returned the 10-tool descriptor ([record](research/kernel-live-read.json)).
Simulation commits nothing, so it does not cover ownership or writes.

The kernel refuses every offer while its upgrade authority is set. `make probe-live-offer`
simulates an unsigned offer and fails with 1105 (`authority`), because the offer path
requires an immutable deployment
([record](research/kernel-live-read.json)). So the lifecycle cannot be rehearsed on this
program id before the authority is removed. It needs a throwaway copy of the kernel under
another program id, made immutable, which costs about 0.167 SLON that cannot be recovered.

Still to do: run the lifecycle on a Slonana bank, remove the kernel's upgrade
authority, read it back, then deploy the harness. The harness rejects this kernel
until the authority is gone.

The first upload attempt was killed by a shell timeout after its buffer was
created. The buffer `CxJYg5D6b4ke8Up8ASpFpTpH3WoWdCRdf3uitKnD8ffa` was closed with
`CloseBuffer` (tx `5brgTcFiYFGqfTiVnk84kXu3DTgyuPU9aMeks2TvJcL26cGAxETht8eBY3ToS4gBBntqp1HZzEWepvcGXG9XHyY4`)
and its rent came back. Run the deploy in the background, never under a timeout:
the CLI keeps the buffer key in memory and cannot resume.

## Rehearsal copy

The offer path needs an immutable kernel, so the real kernel cannot be rehearsed first. A
copy of the same bytes sits under its own program id and was made immutable on 12 December
2026 ([record](research/kernel-rehearsal-live.json)):

| Item | Value |
|---|---|
| Program | `AFDnAhk4QVczvZ9jKZvsAkei66gA2MQwYuDUepSzjszG` |
| ProgramData | `6d5CaNDaq4aG6FPJSf8syDMqRPC4hFYyPMQ6NsYMKk6H` |
| Registry entry | `BJgPKCx41kcF2A5wkKZ7J87Kh2tSqnEcmPsfMWnGci78`, name `aea-job-kernel-rehearsal` |
| Length and hash | 1,193,085 bytes, same SHA-256 as the real kernel |
| Remove-authority tx | `26GPCu5UnUbHeG1Fup5NNf7GAUb2anNVG1hcDTSseGdbgXkmZqjNe8LEgwuHLvg6EmSmQutvWvc1P9bGAFZ2PArr` |

Removing the authority zeroed the ProgramData option byte, as the loader source says. An unsigned
offer simulated against the copy succeeds (three System calls, 151,049 units); the same offer
fails on the real kernel with 1105. Simulation commits nothing, so ownership checks on commit
are still unobserved.

Two offers were then committed on the copy, signed by a throwaway payer funded with 0.0101
SLON, not the deploy key. Both finalized. The job account ends up owned by the copy, with
1,280 bytes and 2,098,560 lamports (98,560 rent plus the 2,000,000 price). An offer used
175,678 of the default 200,000 compute units.

Some signed transactions never land on Slonana: `sendTransaction` returns a signature,
simulation passes, and nothing executes or gets a status. Four carried a ComputeBudget
`SetComputeUnitLimit` instruction; two more, without one, were lost the same way, and the
identical message landed on a later try. The cause is not established ([report](research/slonana-dropped-transactions.md)). Treat a missing
status as a dropped transaction, resend with a fresh blockhash, and do not assume the budget
instruction is to blame.

The whole good path then ran on the copy in one go, each step finalizing with no error:
offer, accept (customer and worker sign), submit, pay. The job account went to 2,098,560
lamports on offer and back to its 98,560 rent after pay, so the price left the escrow and the
payer, who was also the beneficiary, got it back. Signatures are in
[the record](research/kernel-rehearsal-live.json).

The cancel path also ran: a fresh offer then cancel (phase 5) returned the job to its 98,560
rent and the price to the payer, minus the 50-lamport fee. A job stranded by an earlier test
(nonce 7102) was cancelled the same way, after its deadline. Two test offers (7005 and 7006)
named public addresses with no key as their refund, so cancelling them would burn the
escrow; they stay open.

A second offer for an existing job is refused with 1105 in simulation. The CLI will not send
it, and a probe send with preflight skipped produced no status and no fee. So the kernel's
refusals are visible on Slonana, but a transaction the bank itself would reject on commit
cannot be observed this way.

### Repeating the rehearsal

`REHEARSE_SPEND=yes make rehearse-kernel` runs the whole rehearsal on a new copy of the pinned
kernel: it makes keys, deploys the copy under a new program id, reads the bytes back against the
pin, removes the copy's upgrade authority, then runs the good path and the cancel path on it.
It spends about 0.17 SLON, takes around ten minutes and never touches the real kernel. It refuses
to run without `REHEARSE_SPEND=yes`, and `make check` never runs it. Keys and the report go to
`~/.config/aea-harness/rehearsals/<time>/` and are kept. Each run leaves one more
`aea-job-kernel-rehearsal` entry on the shared registry. Run it again whenever the kernel pin
changes, before removing the real kernel's authority.

Status of this target: the probe's good path and cancel path are proven on the existing copy.
The full `make rehearse-kernel` run has not completed yet. Three runs on 12 December stopped
in the deploy step, where `rpc.slonana.com` timed out on chunk uploads and returned "no
blockhash". The tool now closes the stranded buffer after each failed attempt and retries up
to four times, and the failed runs left no buffers behind. Treat the later steps (read back,
freeze, good path, cancel) as untested through this tool until a run finishes.
