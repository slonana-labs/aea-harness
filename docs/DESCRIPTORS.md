# Typed MCP claims

The [D normalizer](../source/aea/descriptor.d) turns a validated MCP description
into an owned `ToolClaim`. The result records what a program advertises. It grants
no spending, signing or execution authority. [Public probing](PROBING.md) retains
list/detail evidence; [capability admission](CAPABILITIES.md) authenticates that
evidence and stores its normalized claim. Execution policy and account resolution
remain separate gates.

The accepted profile follows the [AEA document protocol](https://slonana.com/docs/aea).
It supports ordered wallet fields and compact agent declarations, including legacy
compact documents without a gateway version or wallet opcode. A present version
must be `2024-11-05`. Missing fee, opcode and version each have explicit presence
flags; none is silently inferred.

```mermaid
flowchart LR
    Reply["Fresh bounded return data<br/>exact producer verified"] --> JSON["Strict JSON<br/>Unicode and duplicate keys"]
    JSON --> Claims["Owned ToolClaim<br/>types, roles, fee, payee"]
    Claims --> Evidence["Bind raw reply digest<br/>program and executable version"]
    Evidence --> Policy["Verify dispatch and encoding<br/>resolve accounts and privileges<br/>admit cost and postconditions"]
    Policy --> Plan["Executable action snapshot"]
    Claims -. "No authority by itself" .-> Stop["Cannot spend or invoke"]
```

## Representation and bounds

`normalizeTool(view, ordinal, result)` is pure, allocation-free and uses the
Slonad `Result!ToolClaim` sum type. Match both arms to consume it. Failure replaces
any previous result and exposes no partial record. The view borrows the original
JSON bytes; consume it before reusing the buffer or calling another program.
The resulting claim owns every retained byte and may outlive that buffer.

`selectDetail(view, ordinal, result)` extracts an owned index reference for the
[durable detail lifecycle](PROBING.md#detail-observations). It requires explicit
`tools/detail` support and a wallet opcode, validates the selected structure and
rejects ambiguous identities across the index. Its name/opcode selects only an
accountless description request. It does not grant permission to execute the tool.

| Limit | Bound |
|---|---:|
| JSON input / token / nesting limits | 1,024 bytes / 160 tokens / 8 containers |
| Tool identities checked in one document | 27 |
| Account claims per selected tool | 8 |
| Data arguments | 16 |
| Return fields | 8 |
| Tool name | 1–16 ASCII bytes |
| Parameter / return name | 1–32 ASCII bytes |
| Shared owned name storage | 352 bytes |
| One decoded compact declaration | 768 bytes |
| Decimal string fee | 1–20 digits |

The syntax and record bounds apply together. Reaching one bound can reject a
record before another limit is reached. These normalization limits do not expand
the execution snapshot's four-account or 256-byte argument limits.

Tool and field names use lowercase ASCII letters, digits, underscore, dot, slash and hyphen.
Escapes decode before validation and equality checks. Unicode or embedded NUL in
identifiers fails this profile even when it is valid JSON. Optional program names
are display strings, validated by the JSON boundary and discarded. Human descriptions are discarded; their
contents cannot supply account addresses, cost limits or instructions to the agent.

The root accepts `v`, `name`, `detail`, `fee`, `pay` and `tools`. Tool objects accept
`n`, `d`, `desc`, `a`, `args`, `ret` and `p`; typed field objects accept `t` and `d`.
Unknown structural properties fail closed so an unrecognized constraint cannot
be silently dropped. A future schema version needs an explicit adapter.

## Types, ordering and account claims

Supported fixed types are `bool`, `u8`, `u16`, `u32`, `u64`, `i64` and `pubkey`.
`bytes` and other variable-width types are rejected until a verified encoding
profile specifies their lengths and wire format. A type claim alone does not prove
that an executable uses little-endian integers, a particular boolean encoding or
raw 32-byte public keys; execution must bind a verified adapter.

The normalizer preserves `p` field order, including interleaved accounts and data.
An account is identified by `_s`, `_w`, `_sw` or `_r`, and must have type `pubkey`.
Other names are data arguments. The signer/writable bits remain requested
privileges. The interpreter must derive actual privileges from admitted bindings.

Compact `a` declarations retain ordered `payer`, `treasury`, `system` or literal
32-byte hex key claims. Both `:ws` and `:w:s` spellings are accepted; duplicate or
unknown privilege flags fail. Compact-only accounts remain positional and have
empty field names. No names or keys are invented for them.

```mermaid
flowchart TB
    Forms{"Which declarations are present?"}
    Forms -->|"p only"| Dynamic["Keep ordered account names<br/>bindings remain unresolved"]
    Forms -->|"a / args only"| Compact["Keep positional accounts<br/>ordered typed arguments"]
    Forms -->|"p plus a / args"| Compare["Compare account count and flags<br/>canonical role names<br/>argument names, types and order"]
    Compare -->|"Mismatch"| Reject["Reject selected tool"]
    Compare -->|"Agreement"| Owned["Owned claims"]
    Dynamic --> Owned
    Compact --> Owned
    Owned --> Resolve["Separate trusted account resolution<br/>and policy admission"]
```

When both forms appear, account count and privilege flags must agree. Canonical
`payer_*`, `treasury_*` and `system_*` names must agree with compact roles. Generic
names do not establish an address; literal addresses in prose are never parsed.
`args` must exactly match the data fields' names, types and order in `p`.
`ret` is separately typed and ordered. Duplicate names within each field category
fail. Input and return names may coincide.

A tool must have `p` or an explicit `a` declaration; `{}` and `"a":""` explicitly
claim an empty layout. An index entry containing only a name/opcode is incomplete
and needs a detail probe. This distinction prevents missing schemas from being
interpreted as permission for an accountless call.

Presence flags also preserve whether `p`, `a`, `args` and `ret` were supplied.
`p` defines the input layout even when its object is empty. A legacy `a` with no
`args` leaves the data argument layout unknown. Missing `ret` leaves the return
layout unknown; it does not assert that the program returns no bytes. Execution
must obtain a verified layout instead of treating either omission as empty.

## Identity and price

All tool identities in a document are checked before selecting an ordinal.
Duplicate names, colliding name selectors and duplicate present wallet opcodes
fail; reserved `tools/list` and `tools/detail` identities fail. Opcodes are one or
two hex digits. A computed FNV selector is only a candidate dispatch
identifier, never a cryptographic identity or proof that a program accepts it.

An invalid selected layout does not require parsing another tool's layout.
Malformed global structure or ambiguous tool identities invalidate selection.
A future list/detail workflow must additionally bind the selected name/opcode,
raw reply hashes and executable identity across both calls. It must not mix a fee
from one version with an account layout from another.

Fees accept an unsigned JSON integer or a decimal digit string through the full
`u64` range. Signs, fractions, exponent spellings, whitespace and overflow fail.
String leading zeros are accepted within the 20-digit bound. Missing `fee` means
unknown, not free. A nonzero fee requires a `pay` claim encoded as 64 lowercase hex
characters. A valid payee spelling does not prove that the destination is trusted,
nonzero, the declared treasury, or the actual recipient of a future debit.

The raw descriptor hash must be retained separately: normalized records omit
prose and may canonicalize multiple spellings. Hashing only the claim would lose
evidence of what the target actually returned. Quoting a fee also does not bound
rent, token transfers, nested calls or other side effects.

## Failure and evidence

| Status | Meaning |
|---:|---|
| 780 | Wrong structural type or malformed declaration |
| 781 | Unsupported version, property or type |
| 782 | Tool, field, name or compact-text capacity exceeded |
| 783 | Ambiguous identity, duplicate field or conflicting layouts |
| 784 | Invalid identifier, role or literal account key |
| 785 | Invalid fee/payee claim or missing payee for a nonzero fee |
| 786 | No selected tool or incomplete index-only schema |

JSON parsing retains its own [syntax errors](JSON.md). A rejected claim cannot
cause an AEA dispute by itself; it is a compatibility or trust observation.

[Native checks](../tests/descriptor_test.d) classify all twenty-eight harness descriptors,
result replacement and independent golden fixtures. The [compiled probe](../probes/descriptor_entry.d)
publishes an explicit test encoding of every retained field, rather than compiler
struct memory. [Independent fixtures](../tools/host/descriptor_fixtures.d) exercise
fees, conflicts, order, field limits and name storage. The VM compares exact status,
return bytes, publication count and complete readonly input under two stack fills.
This probe is a test endpoint, not a public admission instruction.

The native suite passes 733 checks. Compiled verification includes 56 round trips
that obtain each real harness descriptor under both stack fills and compare its
record or explicit unsupported classification. `prepare_read`, `prepare_infer` and `admit_decision`
require variable bytes, and `execute_read` requires nine accounts; the generic
normalizer rejects them with `781` and `782` respectively. Their specialized
[readonly](READ_ACTIONS.md) and [oracle preparation](ORACLE_INTENTS.md#public-preparation)
ABIs remain usable by callers that implement them. Measurements in the execution receipt
use a 200,000 VM instruction ceiling.
These local measurements are not chain compute-unit or gas quotes.
[Build](research/descriptor-build.json) and [execution](research/descriptor-execution.json)
receipts bind the source, toolchain and artifacts.

The [canonical claim codec](CAPABILITIES.md#canonical-record) stores an owned
claim in 1,024 bytes. It preserves omitted layouts, positional unnamed compact
account roles, ordered fields and fee/payee presence. Decoding checks types,
counts, duplicate names and padding, and clears its output on failure.

The public inventory interpreter authenticates persisted probe evidence and
retains that canonical claim. Action preparation must still authenticate current
executable code, resolve dynamic accounts, reject protected-account aliases and
unauthorized signers, and admit the complete economic envelope. A successful
`ToolClaim` result satisfies none of those execution obligations by itself.
