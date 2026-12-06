# Bounded invocation and account refresh

The D [CPI adapter](../source/aea/cpi.d) binds an admitted request to supplied
accounts, validates requested permissions, verifies PDA signer addresses through
the runtime syscall, builds the C invocation structures and refreshes account views
after a successful return. It is a low-level execution boundary. The caller must
supply trusted policy, deployment identities, seeds and business postconditions.

The [source manifest](research/cpi-sources.json) pins the audited Slonana ABI.
Native and compiled SBF tests use explicit syscall test doubles. They prove our
marshalling and rejection paths; actual PDA cryptography, CPI execution and bank
rollback remain separate runtime gates.

## Invocation sequence

```mermaid
sequenceDiagram
    participant Policy as Harness policy
    participant Adapter as D CPI adapter
    participant Runtime as Slonana runtime
    Policy->>Adapter: Trusted target, bindings, payload and seed recipe
    Adapter->>Adapter: Refresh layout and reject privilege escalation or aliases
    Adapter->>Runtime: Derive each requested PDA under caller program
    Runtime-->>Adapter: Address or failure
    Adapter->>Adapter: Compare full address with bound signer account
    Adapter->>Runtime: sol_invoke_signed_c with bounded C structures
    Runtime-->>Adapter: Success, error, or transaction abort
    Adapter->>Adapter: Refresh using original account positions
    Adapter-->>Policy: Fresh views or nonzero status
    Policy->>Policy: Verify economic postconditions before accepting result
```

An inference response or MCP descriptor must never populate the trusted bindings
or seeds directly. Admission resolves the executable identity and allowed effects;
the eventual policy layer authorizes the operation and its reserved exposure. The
adapter checks those inputs against the actual frame, rather than deriving its
expectations from whichever account happened to be supplied.

## Limits and account bindings

| Item | Supported profile |
|---|---|
| Target | Exact key; external programs require an exact owner and a readonly executable account |
| Native target without a program account | Only pinned System, timer-registry and HTTP-oracle program IDs |
| Named CPI accounts | At most nine, with exact key/owner/executable bindings |
| Requested privileges | Writable requires caller writable; signer requires caller signer or verified caller PDA |
| Aliasing | Duplicate canonical accounts among CPI roles or PDA signer recipes rejected |
| Instruction data | At most 8,192 bytes; typed adapter must validate the instruction ABI |
| PDA signers | At most two |
| Seeds per signer | One to four, each at most 32 bytes; recipe must identify a requested signer role |
| Account infos | One per unique caller account, at most nine; duplicates share canonical storage |

The native-program allowlist is not an instruction allowlist or a spending policy.
A typed timer/oracle/System adapter must still validate the actual instruction,
required account roles, feature gates and economic limits. External executable
ownership alone does not prove immutable code or an approved code version.

Seed recipes are constructed by trusted harness logic. The runtime derives them
under the **caller** program ID captured from the entry envelope. The adapter
compares all 32 returned bytes with the expected signer account before invoking
anything. Bad seeds, a derivation failure or a mismatched address stop the call.
Only the chosen operation's purse should be delegated to an untrusted provider;
the strategic treasury is not a general-purpose tool signer.

The C structures have compile-time size and offset checks:

| Structure | Size | Fields |
|---|---:|---|
| Instruction | 40 | Program pointer, metas pointer/count, data pointer/length |
| Account meta | 16 | Key pointer, writable byte, signer byte, zero padding |
| Account info | 56 | Key/lamports/data/owner pointers, data length, rent epoch, flags and padding |
| Seed descriptor | 16 | Byte pointer and length |
| Signer descriptor | 16 | Seed-descriptor pointer and count |

All descriptors live on the invocation's stack. No pointer escapes the call.
`preflight` is pure, safe and allocation-free. The syscall wrapper is explicitly
`@system nothrow @nogc`; it only constructs pointers from a validated frame and
bounded descriptor arrays. The compiled probe imports only
`sol_create_program_address`, `sol_invoke_signed_c` and `sol_set_return_data`.

## Original allocation versus current length

An account's current data length can change during CPI. Its original allocation
still determines where the next account, rent field and instruction bytes live.

[AccountLayout](../source/aea/account_layout.d) captures the decoded frame, full
account keys, program ID, envelope profile and extent once at entry. After CPI,
`refreshFrame` reads new lengths from those original positions. It validates
unchanged keys, flags, canonical aliases, instruction length, program identity,
padding and any selected pointer tail. Growth must fit both the original length
plus the 10,240-byte reserve and the harness's 1 MiB cap. A readonly account cannot
change length. Invalid output clears the refreshed frame.

The original layout must survive the whole instruction. Do not recapture it from
an already resized envelope and do not treat a previously refreshed length as a
new allocation. Repeated refreshes always use the entry allocation. Duplicates
receive the refreshed canonical view, including its new length.

Owner and balance changes are exposed to application postconditions. This helper
does not authenticate arbitrary data writes, prove conservation, or permit a
callee to violate runtime ownership rules. Even a structurally valid postimage
can represent an unacceptable result.

Slonana's `cpi_caller_account_sync` feature (SLIMD-85) controls whether its own CPI
sync walks by original lengths and updates the caller's account-info lengths.
The RPC inspector checks that feature along with the timer/oracle gates. Our
correct refresh routine cannot repair a runtime that misplaces accounts during
a subsequent CPI; account-resizing integration must verify the deployed feature
profile and exercise repeated calls on the actual runtime.

## Failure behavior

The adapter returns explicit statuses `400`–`409` for invalid bounds, layout,
target, binding, privilege, alias, seed, derivation, callee or refreshed-layout
failures. A returned callee error is also retained as a full `u64`. A runtime abort
may never return to the caller; the harness must not rely on catching it.

Preflight failures invoke no syscalls and change no input bytes. PDA failures may
invoke address derivation, but never CPI. After a CPI attempt, a nonzero result
must propagate out of the enclosing entrypoint. There is no local compensation
that can substitute for transaction rollback. Durable action intent must be
committed in an earlier transaction so that a later tick can reconcile a failed
or interrupted attempt.

`CpiStatus.ok` means successful syscall return and structurally valid fresh views.
It is not proof that a service delivered its promised result or stayed within an
admitted economic effect. Application postconditions and the acceptance verifier
remain mandatory before settlement.

## Evidence

The [native tests](../tests/cpi_test.d) exercise 24 invocation cases;
[layout tests](../tests/account_layout_test.d) cover 39 refresh cases. The compiled
[probe](../probes/cpi_entry.d) runs 32 SBF cases with zero and `0xa5` stack fill.
They cover exact descriptor bytes and pointers, derived-signer comparison, failures
before invocation, callee errors, changed identities/flags, shrinking and growth
through the maximum reserved capacity, including a resized later account.

The [build receipt](research/cpi-build.json) and
[execution receipt](research/cpi-execution.json) bind the artifact and test sources.
The D VM checks the complete serialized postimage. Its hook deliberately supplies
PDA outputs and callee effects; it does not claim to perform real derivation,
permission enforcement or rollback. No funds, transactions or live deployment are
involved in these tests.
