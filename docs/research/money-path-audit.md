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
- `verifyJobHashes` runs in the kernel's transition, in the worker when it loads the job (`boundJob`), after every
  kernel call (`reloadedJob`) and on the read path. The load-time check had no case; the corpus case "job input
  differs from its recorded hash" and its mutant now pin it. Settlement and admission rely on this, not on their
  own payload rules, which is why a flipped `inputHash` or `outputHash` is not refused by `planWorkerJob`.
- The harness refuses a kernel that still has an upgrade authority. `make test-worker-mutants` breaks that rule,
  the kernel image hash, the deploy slot and the post-call comparisons, and requires a failing case for each.
- The worker signs only `accept`, and only with a program derived address that is re-derived and compared with the
  worker account before the call.
- After the calls, the job and treasury balances are compared with a separate prediction from `planJob`, the
  destination must equal the stored treasury, and every other account is hashed before and after.

## Worker admission rules, measured 2026-12-14

`make test-worker-mutants` passes: 20 deliberate defects, each caught, but its table named none of the 25 `require!`
rules in `source/aea/worker_job.d` (margin, price and cost coverage, windows, phases, payment).

Closed the same day through the fast native gate: `make test-kernel-mutants` now removes each of those rules in
turn and requires `tests/worker_job_test.d` to fail, and refuses any rule with no row or waiver. 23 were caught
singly, some after new tests for the offered phase, the prepared window, the kernel deadline limits and an offer
whose recorded input length disagrees with its payload. Two are backed by each other, `validPaidState` and
`paidPhase`, so their pair is broken together and caught. I first waived `validOffer` as redundant with the
aggregate step in `admissionValue`; that was wrong, and the length test shows only `validOffer` refuses it. The
worker gate itself still has no unnamed-rule check.

## How the native mutants fail

The gate records how each mutant went red. 70 of 71 are caught by an assertion. One, skipping `validAdmission`, is
caught by an `ArraySliceError` at `exactResult` (`worker_job.d`), which slices `expectedResult[0 .. resultLength]`
and relies on `validAdmission` having bounded `resultLength` first. The harness builds with bounds checks off, so
without that rule the slice would read past the buffer. The rule is present and enforced in order, but
`exactResult` is not safe on its own.

## Not covered

The rest of the harness is not read line by line: creation, persistence, the MCP server, the oracle and the decision
code. The mutation gate in `make test-kernel-mutants` measures the kernel's tests, not the harness's.
