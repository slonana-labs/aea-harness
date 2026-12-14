# Money path audit against a list of common Solana program bugs

Read on 2026-12-13 against commit `8af2817`. This is a self review, not an independent audit.

## Covered

The kernel money path: `source/aea/job.d`, `job_transition.d`, `job_offer.d`, `job_state.d`, and the harness worker
transport in `source/aea/worker_job_transport.d`.

## Result

No hit in the kernel money path. These classes do not exist in the code: pausing, swaps, shares, token accounts,
Token-2022 and price oracles.

Two real risks remain, neither of them a code defect in a rule that is meant to hold:

| Finding | State | Evidence |
| --- | --- | --- |
| The real kernel `HRekqNnw...` still has an upgrade authority | Open, removal is one-way and waits on the operator | `live_kernel_probe verify` reports `authorityRemoved false`; the rehearsal copy reports `true` for identical bytes |
| An earned job whose beneficiary cannot receive the payout has no other exit | Open, pinned by `earnedLock()` in `tests/job_transition_test.d` | Earned phase has no expiry or refund; fixing it changes the kernel hash and the harness pin |

## Harness worker transport, checked by reading

- The call target is the kernel account the frame carries. `authenticateWorkerKernel` checks the loader metadata,
  the exact ELF hash at preparation and a saved deployment commitment at execution. It runs inside `load`
  (`trustedParties`, status `identity`), and `runWorkerJobInstruction` reaches no CPI unless `load` returned 0.
- The harness refuses a kernel that still has an upgrade authority. `make test-worker-mutants` breaks that rule,
  the kernel image hash, the deploy slot and the post-call comparisons, and requires a failing case for each.
- The worker signs only `accept`, and only with a program derived address that is re-derived and compared with the
  worker account before the call.
- After the calls, the job and treasury balances are compared with a separate prediction from `planJob`, the
  destination must equal the stored treasury, and every other account is hashed before and after.

## Worker admission rules, measured 2026-12-14

`make test-worker-mutants` passes: 19 deliberate defects, each caught. The worker admission pipeline in
`source/aea/worker_job.d` has 25 `require!` rules (margin, price and cost coverage, windows, phases, payment) and
none of their names appears in `tools/host/worker_mutations.d`. Some are probably caught through the body rows
that do exist, but that is unchecked. The kernel gate fails on an unnamed rule; the worker gate does not.

## Not covered

The rest of the harness is not read line by line: creation, persistence, the MCP server, the oracle and the decision
code. The mutation gate in `make test-kernel-mutants` measures the kernel's tests, not the harness's.
