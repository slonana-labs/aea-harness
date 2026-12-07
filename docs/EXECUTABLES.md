# Executable identity

A registry entry identifies a program address. A descriptor advertises a call
shape. Neither identifies the code that will execute later. The
[D executable boundary](../source/aea/executable.d) validates loader-account
bindings and hashes their complete contents into a version commitment.

The [durable list lifecycle](PROBING.md) records this commitment at preparation
and compares it before and after execution. Action admission still needs the same
boundary. A hash does not establish that code is safe or authorized
to spend the agent's money.

## Supported account layouts

| Loader | Executable account | Additional account | Authority observation |
|---|---|---|---|
| BPF Loader v1 | Complete ELF-shaped account data | None | No upgrade-authority field in this layout |
| BPF Loader v2 | Complete ELF-shaped account data | None | No upgrade-authority field in this layout |
| Upgradeable loader | Exactly 36 bytes: LE32 tag `2`, ProgramData key | Exact referenced, loader-owned ProgramData | LE32 tag `3`, LE64 slot, option byte, 32-byte authority area; ELF begins at offset 45 |

Program accounts must be executable, readonly, nonsigner and canonical account
roles. ProgramData must be readonly, nonsigner and a different
canonical role; its executable flag is not read, because Slonana sets it on every
loader-owned account. Both keys must be nonzero and the ProgramData key must match the
program's pointer exactly. Owners are compared against the three fixed loader IDs.
Native programs, unknown loaders, buffers and uninitialized accounts are rejected.

The account decoder's 1 MiB data limit applies independently to each account.
The code payload must have at least 64 bytes and the ELF magic. This is a shape
check, not a second ELF verifier: section validity, instruction validity and actual
execution remain runtime checks. A malformed executable can have a fingerprint
without becoming callable or admitted.

Some runtime compatibility paths accept raw ELF under the upgradeable loader.
This profile rejects those paths because they do not provide the canonical
Program/ProgramData authority binding. It also rejects an extended Program header
until an explicit compatible profile exists.

An authority option of `0` means absent. The identity's authority key is then zero,
but all 32 bytes of the authority area still enter the hash, including dirty
reserved bytes. Option `1` remains present even if its key bytes are all zero.
Other option values are invalid. An absent authority observation is not a claim
that arbitrary runtime or chain upgrades are impossible.

## Commitment

One runtime SHA-256 invocation computes:

```text
SHA256(
    "AEA-H2-CODEPIN1" padded with zero to 16 bytes
    || program_key[32]
    || loader_key[32]
    || programdata_key[32]                 # zero for legacy layouts
    || LE64(program_account_data_length)
    || LE64(programdata_account_data_length)
    || complete_program_account_data
    || complete_programdata_account_data  # empty for legacy layouts
)
```

The hash includes headers, authority metadata, upgrade slot, ELF bytes and trailing
allocated capacity. It never hashes only an advertised version or upgrade slot.
A byte change in the same slot changes the commitment, subject to SHA-256's
collision resistance. Lengths and identities prevent ambiguous concatenation or
reuse for another program/loader/account binding. Lamports and rent epoch are not
code identity; financial checks must inspect balances separately.

`CodeIdentity` owns the program, loader, ProgramData and observed authority keys,
upgrade slot, account lengths, loader kind, authority-presence flag and digest.
The explicit 192-byte evidence encoding includes no pointers or compiler padding.
It is an observation format, not a public instruction or an authorization token.

```mermaid
flowchart TB
    Candidate["Committed candidate program"] --> Accounts["Canonical readonly program<br/>and ProgramData accounts"]
    Accounts --> Shape["Owner, pointer, state and role checks"]
    Shape --> Hash["Hash full account contents<br/>in one invocation"]
    Hash --> Prepare["Persist expected identity<br/>with probe or action intent"]
    Prepare --> Later["Later transaction"]
    Later --> Recheck["Reinspect accounts and recompute"]
    Recheck --> Match{"Matches committed identity?"}
    Match -- No --> Stale["Invalidate attempt or capability<br/>no tool execution"]
    Match -- Yes --> Policy["Apply dispatch, account and budget policy"]
    Policy --> Call["Exact authorized CPI"]
    Call --> Post["Recheck identity and postconditions<br/>before committing outcome"]
```

The diagram describes the integration for authority-bearing actions.
[Public readonly actions](READ_ACTIONS.md) and accountless list probes enforce
preparation and pre/post-CPI commitments. A stored executable digest must come
from authenticated harness state; a caller-supplied code digest is not an
admission decision.

## Functional and runtime boundaries

`inspectExecutable(bytes, programIndex, dataIndex, result)` is pure and returns
`Result!ExecutableView`. Legacy layouts require `dataIndex = 255`; upgradeable
layouts require the actual ProgramData role. Additional parent accounts do not
participate in the hash. The enclosing caller must match the observed program key
to its committed candidate or action target.

The opaque view borrows the account bytes. Consume it immediately without external
CPI or buffer mutation. Reinspect after a CPI; reusing the old view would retain
obsolete shape and metadata assumptions even though its pointers still exist.

`pinExecutable(view, result)` performs the SHA syscall and returns an owned
`Result!CodeIdentity`. Hash output is staged locally. A failed syscall cannot expose
its partial bytes or leave an earlier successful result usable. An empty default
view fails. Neither operation invokes a tool, transfers funds or writes an account.

## Runtime evidence and remaining gates

The [source manifest](research/executable-sources.json) pins the inspected Slonana
loader declarations, loader implementation and bank account resolution. The public
[program documentation](https://slonana.com/docs/programs) describes the runtime and
deployment interface. Local source inspection showed that accounting execution
validates the fork's loader accounts and selects cached executable images using
image and verifier context. Legacy simulation can use a program-ID cache before
those account checks.

The local D VM tests validate the harness's parsing, commitment and SHA C ABI.
They do not establish which dispatch path a public validator uses, prove runtime
upgrade exclusion, or charge real SHA compute units. Actual-bank tests must cover
cold and warm caches, a same-slot code change, ProgramData substitution, authority
rotation, and a target upgrade between preparation and execution. Execution stays
unadmitted until the observed account content is proven to govern the actual CPI.

| Status | Meaning |
|---:|---|
| 800 | Malformed envelope, unsupported query shape or empty view |
| 801 | Invalid account role, key, privilege or ProgramData pointer binding |
| 802 | Unsupported or mismatched loader owner |
| 803 | Unsupported loader state, header length or authority option |
| 804 | Missing or truncated ELF-shaped payload |
| 805 | Runtime SHA-256 failure |
| 806 | Test query's expected commitment does not match |

The [native suite](../tests/executable_test.d) and
[independent fixtures](../tools/host/executable_fixtures.d) exercise all authority
option bytes, account indexes and loader-state tag bytes, header truncations,
privilege escalation, complete content mutation, maximum account sizes and failed
hash output preservation. The [compiled probe](../probes/executable_entry.d) emits
only the canonical identity record. Expected hashes use an independent host SHA
implementation; the VM inspects all three syscall slices and preserves the entire
input envelope under zero and `0xa5` stack fills.

The native suite passes 2,136 checks; compiled execution passes 4,266 cases.
The maximum is 12,148 VM instructions under the unchanged 200,000 ceiling.
Host SHA work is outside that instruction count, so it is not a chain compute-unit
quote. [Build](research/executable-build.json) and
[execution](research/executable-execution.json) receipts bind these results to
the exact source and artifact.
