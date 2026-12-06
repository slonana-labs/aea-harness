# M0 implementation and evidence

Implementation is authorized. Executable components include the bounded D service
predicate, account decoder and timer/oracle wire codecs with SBF probes. M0 remains
open: no autonomous harness,
customer escrow, timer/oracle integration or financed vehicle is deployed.

## What exists

| Component | Implemented behavior | Boundary |
|---|---|---|
| [D core](../source/aea/aggregate.d) | Exact BoundedAggregateV1 parsing, checked aggregation, byte ordering and acceptance predicate | `pure @safe nothrow @nogc`; no accounts, syscalls, allocation or floating point |
| [SBF entrypoint](../probes/aggregate_entry.d) | Read the real zero-account loader envelope and return the canonical output | A compatibility probe, not the harness ABI; rejects nonzero account count |
| [Account and wire modules](PROTOCOL.md) | Bounded account decoding, canonical aliases, key/owner/privilege bindings and current timer/oracle encodings | Explicit profile caps; encoding alone grants no authority |
| [Protocol probe](../probes/protocol_entry.d) | Account descriptors and scratch-buffer encoding with exact postimage checks | Test-only ABI; no CPI or lamport writes |
| [Build](../scripts/build-sbf.mjs) | Pinned LDC/compiler and SBF linker, verified ELF bridge, symbol/section checks, build report | Structural validation cannot establish runtime semantics |
| [Native tests](../tests/aggregate_test.d) | Independently generated expected bytes, every shorter output capacity, aliasing, error atomicity and changed-output rejection | Host execution with bounds checks enabled |
| [SBF runner](../tests/sbf-runner/src/main.rs) | Verify and execute the actual ELF in interpreter and JIT; compare every return byte, status and serialized input postimage | An isolated test context with one capture syscall; no live Slonana syscalls or account/custody model |
| [Network inspection](../scripts/inspect-network.mjs) | Check genesis, feature-account owners/activation bytes and rent quotes | Read-only endpoint observations, not a deployment manifest or execution proof |

The [service contract](FIRST_SERVICE.md) defines the wire semantics. Runtime errors
are explicit: `0` success, `1` invalid length, `2` unsupported version, `3` unknown
unit, `4` invalid count, `5` duplicate identifier, `6` sum overflow, `7` insufficient
output capacity. The probe reserves `100` for a null loader pointer and `101` for
nonzero account count. Invalid-input precedence follows the implementation;
multiple simultaneous defects need not have different error codes.

On core failure, the caller receives zero written bytes and an unchanged output
buffer. Successful transformation permits overlapping input/output because all
records are consumed before output writes. The verifier compares complete bytes,
not merely the sum or a provider's status.

```mermaid
flowchart TB
    Source["Bounded D source"] --> Native["Native tests with bounds checks"]
    Source --> Build["Pinned SBF build and ELF checks"]
    Fixtures["Independent expected bytes"] --> Native
    Fixtures --> VM["Interpreter and JIT output checks"]
    Build --> VM
    Native --> Evidence["Versioned evidence receipts"]
    VM --> Evidence
    Evidence --> Live["Pending: actual Slonana runtime proof"]
```

## Build and run

Requirements: Node.js 22 or later, GNU Make, LDC 1.41.0, the Solana platform-tools
v1.52 linker and Rust/Cargo for the offline test runner. The measured host used
Rust 1.91.1 on Linux x86-64. JIT coverage currently requires a supported x86-64 host.
The on-chain program is D; Rust is only the external bytecode test harness.

```sh
make test          # native D fixtures and acceptance/error checks
make build-sbf     # aggregate_entry.so and protocol_entry.so with build reports
make test-sbf      # rebuild and execute the aggregate ELF offline
make test-protocol # native account/wire checks and protocol ELF execution
make check         # native and SBF checks together
make inspect-network  # read-only Slonana metadata and feature observations
```

`LDC` selects the compiler executable. `SBF_LINKER` selects `ld.lld`; by default it
uses `~/.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld`. Both executable digests
must match [toolchain/lock.json](../toolchain/lock.json). Builds refuse mismatches.
These file pins do not attest the whole host or every dynamic dependency. A
maintainer changing tools must inspect provenance and licensing, then explicitly
regenerate/review the lock with `node scripts/pin-toolchain.mjs`. Builds never
change the lock themselves. Cargo uses its checked-in lockfile with `--locked`.
First execution may download its pinned test-only dependencies from crates.io.

The linker script is copied from the recorded Slonana source commit; its license
and provenance are retained in [vendor/slonana](../vendor/slonana/README.md).
No SDK implementation is copied into the D core. The build uses a scalar-return
ABI with bounded output parameters. It disables target compiler bounds checks to
avoid unsupported assertion imports; explicit guards and the native/binary test
matrix are therefore part of the gate. It retains the documented 4,096-byte stack
frame ceiling and rejects unexpected imports, writable globals and indirect calls.

Generated binaries, fixtures and reports go to ignored `build/`. There are no
wallet files, signing operations, transactions or network writes in these commands.
`SLON_RPC` can select a read endpoint, but the genesis check remains mandatory.
A connector that returned a Solana genesis during discovery was rejected; the
recorded observation uses the explicit Slonana endpoint.

## Measured results

Aggregate evidence captured on 5 December 2026, with execution receipts refreshed
on 6 December UTC (5 December in the workspace timezone):

| Check | Result |
|---|---|
| Native reference corpus | 536 cases: 206 valid, 323 truncated and seven other invalid cases |
| Native output mutations | 494 one-byte changes rejected; short/extra output also rejected |
| SBF execution | 2,148 runs: all fixtures plus account-count rejection, in interpreter/JIT with both zero and `0xa5` stack fill |
| Return data | Exact status, bytes and number of return-data calls checked for every SBF run |
| Heap | Zero bytes mapped in the offline runner |
| Largest observed VM execution | 22,705 instructions in this corpus; not a proof of the global maximum or a Slonana CU/fee quote |
| Artifact | 6,544 bytes; 4,144 text bytes; only `sol_set_return_data` imported |
| Structural rejection controls | Wrong machine type, changed syscall import and writable text rejected |

The [build receipt](research/m0-build.json), [execution receipt](research/m0-execution.json)
and [network observation](research/m0-network.json) identify the sources, tools,
artifact, corpus and endpoint evidence. They are dated measurements; rerun the
commands after code/toolchain changes. The [protocol boundary](PROTOCOL.md) adds
309 native cases, 5,549 short-output
checks and 972 SBF executions with exact input postimages. Its separate
[build](research/m0-protocol-build.json) and [execution](research/m0-protocol-execution.json)
receipts pin the artifact and corpus. A green result does not satisfy every
AT-01–04 requirement: account creation, CPI privileges, rollback, timer/oracle
execution and live loader behavior remain outside these probes.

The feature read observed the pinned Slonana genesis and active oracle, timer-CPI,
oracle-CPI and 4 KiB POST feature accounts. Rent quotes were 13,440 lamports for
64 bytes, 31,570 for 323 bytes, 33,250 for 347 bytes, 295,680 for 4,096 bytes and
582,400 for 8,192 bytes. Payload lengths are not complete account allocations;
these quotes cannot be substituted for a full-cycle funding worksheet. All requests
used finalized commitment where supported, but the calls are not one atomic snapshot.

## Runner validity matters

The installed Agave 2.3.8 ledger CLI produced varying access violations for the
same multi-record input while a one-record case passed. That result did not justify
changing the service semantics or declaring the compiler broken. Its source
unpacks the VM tuple while discarding the returned stack/heap owners before
execution; the construction macro returns those owners alongside the VM. This is
consistent with the observed unstable memory. The exact cause has not been
confirmed by patching and rebuilding that CLI.
[CLI runner](https://github.com/anza-xyz/agave/blob/v2.3.8/ledger-tool/src/program.rs#L532),
[VM construction](https://github.com/anza-xyz/agave/blob/v2.3.8/programs/bpf_loader/src/lib.rs#L258).

The repository runner keeps executable, stack, input and heap backing storage
alive throughout execution and inspects returned bytes. Both engines pass the
unchanged D artifact. The CLI's successful exit status was also insufficient:
its JSON could contain a VM error. Test success depends on semantic results, not
process exit alone. Neither test runner substitutes for Slonana runtime evidence.

## Next gates

1. Prove the artifact and supported account envelope against the actual Slonana
   loader; measure account privileges, rollback and resource use.
2. Execute the source-pinned timer/oracle encodings through actual CPI and
   establish inference payment terms; test
   recovery, expiry and complete-cycle cost within an explicitly bounded pilot.
3. Prove immutable kernel/controller boundaries and find one outside buyer before
   treating the service fixture as an earning product.
4. Start M1 against those measured interfaces; preserve failures as release gates
   instead of substituting the host test context for chain behavior.

The current implementation authorization covers repository work. Deployment,
spending, paid oracle requests and financial issuance retain their separate gates.
