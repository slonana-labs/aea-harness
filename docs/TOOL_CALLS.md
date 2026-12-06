# Typed readonly tool calls

The [call compiler](../source/aea/tool_call.d) binds a normalized capability claim
to the exact bytes and ordered accounts of an executable snapshot. The
[readonly interpreter](../source/aea/tool_invoke.d) checks current executable
identity, invokes that call with minimum privileges, and accepts only a fresh
result of the declared fixed-width layout.

These transport components serve the [durable readonly action path](READ_ACTIONS.md),
which authenticates inventory, authorizes controller proposals, verifies exact
result commitments and persists completion. A separate
[compiled test probe](../probes/tool_entry.d) exercises synthetic inventory and
snapshots without granting public action authority. Autonomous economic selection,
general semantic predicates and paid settlement remain separate integrations.

```mermaid
flowchart TD
    Evidence["Authenticated capability record<br/>Canonical snapshot and current Core"] --> Bind["Match agent, target, code, capability and policy"]
    Bind --> Compile["Exact selector, fixed-width arguments<br/>Ordered readonly account bindings"]
    Compile --> Owned["Owned ReadCall; no borrowed pointers or signer seeds"]
    Owned --> Pin["Resolve runtime keys and owners<br/>Hash current executable and input accounts"]
    Pin --> Clear["Clear stale return data"]
    Clear --> CPI["Invoke with callee accounts plus target only"]
    CPI --> Recheck["Refresh account layout<br/>Recheck code, owners, balances and input bytes"]
    Recheck --> Result["Exact result length and producer<br/>Canonical returned booleans"]
    Result --> Verify["Public readonly action: match expected digest<br/>Persist terminal evidence atomically"]
```

## Compilation contract

`prepareReadCall(meta, claim, context)` maps immutable inputs to an owned
`Result!ReadCall`. The context contains Core and a borrowed validated snapshot;
neither is retained in the successful result. The call owns its instruction bytes,
target and loader identity, executable commitment, account keys/owners, and return
types. Default initialization produces an invalid call.

The compiler requires:

- Matching agent, journal, target, executable commitment and capability ID.
- Matching current policy epoch/hash, preparation no earlier than inventory
  admission, and a deadline no later than inventory expiry.
- A readonly snapshot and a recomputed claim assessment equal to the inventory's
  stored assessment. Missing fees or layouts, nonzero fees, authority requests,
  symbolic payer/treasury bindings and excessive layout sizes reject.
- Exact ordered account count, with dynamic keys frozen by the snapshot and
  literal keys equal to their advertised bindings. Snapshot validation rejects
  repeated roles, writable/signing metas, harness-owned data and protected keys;
  Core additionally excludes its admin, treasury and receipts.

The current snapshot profile excludes zero account keys, so System-address
bindings cannot yet be compiled into an action. Inventory may retain that claim;
readonly eligibility alone does not guarantee an executable call. Supporting it
requires an explicit snapshot rule binding the native System program's identity.

## Instruction and result bytes

The difference between instruction length and total argument width must be either
one byte or eight bytes. A one-byte prefix must equal the advertised wallet
opcode. An eight-byte prefix must equal the little-endian FNV-1a selector of the
exact tool name. No mode is guessed from a partial prefix; extra or missing bytes
reject. Account fields consume account slots, not instruction bytes.

| Type | Bytes | Validation |
|---|---:|---|
| `bool` | 1 | Only `0` or `1` |
| `u8` | 1 | Exact width |
| `u16` | 2 | Little-endian fixed width |
| `u32` | 4 | Little-endian fixed width |
| `u64`, `i64` | 8 | Little-endian fixed width; all bit patterns retained exactly |
| `pubkey` | 32 | Exact key bytes; this is an argument, not account authority |

The entire instruction, including its selector, must fit the snapshot's 256-byte
limit. Wallet dispatch therefore permits at most 255 argument bytes; agent-name
dispatch permits at most 248. A schema fitting the inventory's argument limit may
still exceed the executable instruction limit after dispatch framing.

Return fields follow their declared order and must total exactly the snapshot's
expected return length. Returned booleans use the same canonical rule. An explicitly
empty return layout accepts zero bytes after a successful call and stale-data
clear; there are no returned bytes whose producer can be checked in that case.
Any nonempty reply must identify the invoked target as its producer.

Length, type and provenance establish transport validity. They do not prove an
honest quote, correct calculation, useful answer, earned revenue or satisfaction
of a job contract.

## Runtime account boundary

The interpreter resolves each committed key against the refreshed loader frame.
Target, ProgramData and callee roles must have the expected identity and readonly
nonsigner privileges. An account supplied with ambient signing or writable
privileges is rejected even if the requested meta would attenuate those privileges.
ProgramData cannot also be passed as a callee data role.

Only the ordered callee accounts and the executable target appear in the CPI's
AccountInfo array. Core, journal, inventory, authority and other ambient accounts
are omitted. Metas are readonly nonsigner; no PDA seeds are passed. Both legacy
loaders and the canonical upgradeable loader use complete executable commitments
before and after CPI.

Each callee input's balance and data are hashed before invocation and compared
after refresh. Owner, key and privilege checks repeat; the target balance must
also remain unchanged. A successful CPI followed by a failed check returns an
outer error. Actual rollback depends on the bank and remains unverified locally.
The enclosing action must separately protect its own state before committing.

`ReadOutput.length` is reset on entry and remains zero on failure. Its data buffer
is copied only after all transport checks succeed; invocation and callee status
are observations for the caller, not independently durable evidence of a failed
transaction. Failed CPI must propagate rather than commit a fabricated outcome.

## Integration gates

The public readonly boundary authenticates the inventory owner/PDA and
schema/identity hashes, requires a controller signature for preparation, verifies
Core/Journal phase and revisions, binds Clock and admission/mandate limits, and
authenticates the snapshot commitment. Permissionless execution consumes only an
already committed action. Arbitrary callers cannot allocate the agent's finite
journal/receipt capacity by proposing readonly jobs.

The exact-result verifier retains the expected digest and completion commitment.
Other semantic verifiers and raw result retention need dedicated profiles. Paid
tools additionally need a bounded purse, independently verified asset rules,
settlement checks and recovery.

The [native tests](../tests/tool_call_test.d) check owned lifetimes, fixed-width
layouts, every boolean byte and failed-result replacement. The
[compiled checks](../tools/host/tool_checks.d) use independently encoded
[fixtures](../tools/host/tool_fixtures.d), exact C ABI assertions, both stack-fill
patterns, full postimages and malicious syscall mutations. Build/execution
receipts record the measured artifact; interpreter instruction counts exclude
chain syscall cost and are not gas quotes.

The current suite covers 617 native checks and 134 compiled executions. The largest
observed execution uses 150,018 VM instructions under the 200,000 test ceiling.
[Build](research/tool-build.json) and [execution](research/tool-execution.json)
receipts bind the sources, compiler flags and artifact.
