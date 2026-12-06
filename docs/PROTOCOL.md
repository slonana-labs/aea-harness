# Account and protocol boundary

The D modules parse bounded account envelopes and encode Slonana timer and HTTP
oracle instructions. The executable probe proves those byte operations in an
offline SBF VM. It does not invoke a timer, buy inference, authenticate an oracle
response, or authorize a transfer.

The [source manifest](research/m0-protocol-sources.json) pins the runtime revision
reported by the recorded network observation: `7d50430ed`. Wire facts come from
that revision's executable implementation and headers. The sibling source
checkout's newer HEAD is not the ABI reference. Features, program identities and
runtime behavior still require verification at deployment.

## From bytes to authority

```mermaid
flowchart LR
    subgraph Parse["Decode and bind"]
        direction TB
        Input["Loader pointer or<br/>explicit-length bytes"] --> Views["Bounded account views"]
        Views --> Bind["Keys, owners,<br/>privileges and aliases"]
    end
    subgraph Execute["Authorize and execute"]
        direction TB
        Policy["Policy and budget<br/>Pending"] --> Wire["Typed request bytes"]
        Wire --> CPI["CPI adapter tested locally<br/>Runtime integration pending"]
    end
    Parse --> Execute
    Execute -- "Refresh at original offsets" --> Parse
```

Parsing establishes structure. A key/owner binding establishes identity only
against values supplied by trusted caller policy. An oracle or tool descriptor
cannot choose its own expected owner, program, signer or spending account.
Privileges alone do not authorize an action. The future executor must also check
its policy, state machine, reservations, nonce and deployment manifest.

## Account envelope

All integers are unsigned little-endian. The supported aligned prefix is:

| Field | Bytes | Rule |
|---|---:|---|
| Account count | 8 | At most nine for this harness profile |
| Account records | Variable | Full record or backward duplicate reference |
| Instruction length | 8 | At most 8,192 |
| Instruction bytes | Declared length | Exact range required |
| Invoked program ID | 32 | Full key; no shortened identity |

A unique account has the following layout relative to its record start:

| Offset | Field | Bytes |
|---:|---|---:|
| 0 | Unique marker `255` | 1 |
| 1 | Signer flag | 1 |
| 2 | Writable flag | 1 |
| 3 | Executable flag | 1 |
| 4 | Reserved zero padding | 4 |
| 8 | Public key | 32 |
| 40 | Owner | 32 |
| 72 | Lamports | 8 |
| 80 | Data length | 8 |
| 88 | Data | Declared length |
| After data | Reallocation reserve | 10,240 |
| After reserve | Zero alignment padding | `(8 - data_length % 8) % 8` |
| After padding | Rent epoch | 8 |

A duplicate record is an earlier account index followed by seven zero bytes. Its
view resolves to the original account, including its canonical index. A second
full record with the same public key is rejected. `distinctAccounts` rejects two
roles that resolve to that same account, even through different duplicate indices.

The parser caps each account's data at 1 MiB. Nine accounts and 8,192 instruction
bytes are harness limits, not claims about the chain's global limits. A future
instruction needing a larger profile must justify and test it explicitly. The
reallocation reserve is skipped, not exposed as usable account data. Padding and
boolean flags are validated; rent epoch is read as an opaque field. No account
creation, resizing, rent calculation or lamport mutation is implemented here.

Two explicit-length decoding profiles exist:

- `standard` requires the input to end immediately after the program ID.
- `slonanaPointers` requires zero padding to the next eight-byte boundary, followed
  by exactly one `u64` pointer per account. Each pointer must equal input VM base
  `0x400000000` plus the canonical record offset. Duplicate entries must point to
  the original record. Unknown trailing bytes are rejected.

```mermaid
flowchart LR
    Count["Count"] --> Records["Records and duplicate references"]
    Records --> Ix["Instruction length and bytes"]
    Ix --> Program["Program ID"]
    Program --> End["Standard profile ends"]
    Program --> Align["Slonana: zero alignment padding"]
    Align --> Pointers["Canonical account-pointer table"]
```

`decodeFrame` checks slice bounds before every read and clears its output on any
failure. Its views contain offsets, not retained host pointers. Views are valid
only for the exact, unchanged input from which they were decoded. `checkBinding`
requires a decoded frame; it is not a substitute for decoding an arbitrary
caller-constructed frame. The [CPI refresh adapter](CPI.md) retains the original record
offsets and validates new lengths against each original allocation and its reserve.
An account can grow while later records stay at their original positions, so
calling the initial-envelope decoder again on changed length fields is incorrect.
The refresh and requested-privilege checks have native and compiled ABI tests.
Application postconditions and actual-runtime integration remain open gates.

The actual SBF entrypoint receives a pointer without a length. `runtimeExtent` is
an explicit `@system` boundary: it assumes the real loader has mapped its complete
serialization, bounds the account/instruction lengths, and computes the standard
prefix extent. It cannot safely validate an arbitrary truncated host pointer.
The probe passes that prefix to the checked decoder and ignores the optional
pointer tail, as a legacy entrypoint does. Truncation and tail validation tests
use explicit-length slices; SBF entry tests use complete mapped envelopes.

## Timer instructions

The codec supports current registration with counts and payloads:

```text
0:u8 | program:32 | first_slot:u64 | period:u64 | compute_budget:u64
     | account_count:u8 | callback_length:u8
     | account_keys:32*account_count | callback:callback_length
```

The fixed prefix is 59 bytes; total length is exactly `59 + 32*n + c`, at most
379. The limits are eight callback keys, 64 callback bytes and a compute budget
of 1–1,000,000. Period zero and first-slot zero are representable. The codec does
not decide whether a proposed schedule is useful, overdue or affordable.

The runtime also accepts a legacy 57-byte stateless registration. This harness
emits and accepts only the current counted form, avoiding two representations
for its own intent. Legacy input is rejected explicitly. Cancel is exactly
`1:u8 | timer_id:u64`; the harness requires a nonzero ID.

These checks do not establish fireability. Callback account duplication, reserved
context/identity keys, registration capacity, assigned timer ID, authorization,
funding, feature gates and callback execution require the actual registry and
runtime. The source's self-registration CPI path permits the running program to
name callback accounts that are not passed to the registration call; other paths
retain their additional account checks. The old header comment describing all
registration as top-level-only does not describe that gated implementation.

## Oracle instructions

Request is encoded as:

```text
0:u8 | nonce:u64 | method:u8
     | url_length:u16 | url
     | post_length:u16 | post
     | path_length:u16 | path
     | max_response:u32 | expiry_slots:u64 | callback:32 | fee:u64
```

The fixed fields occupy 68 bytes. Total length is exactly
`68 + url_length + post_length + path_length`, at most 4,740 for the selected
4 KiB POST feature profile.

| Parameter | Supported wire constraint |
|---|---|
| Method | `0` GET or `1` POST |
| URL | 1–512 bytes, lowercase `http://` or `https://` prefix; no byte at or below space, or DEL |
| POST body | At most 4,096 bytes; GET requires an empty body |
| JSON path | At most 64 bytes |
| Response bound | 1–16,384 bytes |
| Expiry interval | 20–3,000 slots |
| Oracle fee | At least 100,000 lamports |
| Nonce / callback | Full `u64` / 32-byte values; neither conveys authority by itself |

This is consensus wire validation. It deliberately does not promise that the URL
has a usable host, that a validator's HTTP worker will fetch it, that a provider
accepts the request, or that the fee buys model inference. The production planner
will need stricter endpoint admission and payment-entitlement checks. Feature 82
must be active before using the 4 KiB POST profile.

Close is the single opcode byte `4`. Payer/response identity and settlement state
are separate account checks. Expire (`3`) is not a supported CPI operation and
has no codec here. The [response reader](ORACLE.md) implements exact record parsing,
owner/address/request binding, complete-body hash verification and observation
classification. The [native Request adapter](ORACLE.md#native-request-transport)
implements capped funding and exact post-CPI verification from an internal
permission. The [Close adapter](ORACLE.md#native-close-transport) authenticates
terminal response evidence and verifies exact refund and deallocation.
[Public oracle lifecycle instructions](ORACLE_INTENTS.md) integrate admitted
requests, cleanup of failed, expired or stale responses, and fee/refund accounting.
[Public consumption](DECISIONS.md#public-consumption-and-custody) retains usable
advice or rejection evidence before Close. [Delegated admission](DECISION_CHOICES.md)
can authorize one exact readonly choice from a controller-committed menu.

## Memory and failure contracts

The pure modules use `@safe pure nothrow @nogc`. Encoders take caller-provided
storage, validate before writing, report zero bytes on failure, and leave output
unchanged. They reject overlap between the written output range and borrowed
variable-length input slices. Decoders clear stale output on failure. On success, they borrow variable-length
fields from the input; that storage
must remain valid and unchanged until encoding finishes.

The only `@trusted` helper compares slice addresses to detect overlap; it does not
dereference or construct pointers. The raw entrypoint/extent adapter is separately
`@system`. Explicit byte operations avoid D runtime copying/comparison imports.
The compiled probe imports only `sol_set_return_data`, allocates no heap and uses
no writable globals. These language and ELF properties do not replace execution
or authority checks.

| Status family | Meaning |
|---|---|
| `0` | Success |
| `200` / `201` | Truncated envelope / profile limit exceeded |
| `202` / `203` | Malformed envelope / unrecognized trailing bytes |
| `204` / `205` | Binding failure / forbidden role alias |
| `300` / `301` | Malformed wire shape / invalid field value |
| `302` / `303` | Insufficient output storage / borrowed-slice overlap |

These are harness probe/library statuses, not Slonana's native program errors.
For input with multiple defects, error precedence follows the implementation.

## Executable proof and its limits

The [protocol probe](../probes/protocol_entry.d) has two test-only operations:

1. `[0]` returns complete key/owner/flag/length/lamport descriptors for its decoded
   accounts without modifying input.
2. `[kind:u8, return_offset:u16, wire_bytes...]` decodes and re-encodes a timer
   register/cancel or oracle Request/Close into a single writable, nonexecutable,
   program-owned scratch account. Kinds are `1`, `2`, `3`, `4`, respectively.
   It returns at most 1,024 bytes starting at the selected offset.

The scratch account is public test storage, has no signer requirement and conveys
no custody authority. Metadata, lamports, reallocation reserve and unused data
must remain unchanged. Invalid operations must leave the entire input unchanged.
The maximum oracle fixture is checked over five return offsets, while each run
also checks the full scratch postimage. This avoids mistaking the return-data cap
for the maximum request size. It does not claim that a 4,740-byte instruction fits
inside a normal external transaction; future CPI construction must read bounded
account-backed payloads and prove the actual runtime limits.

The [D execution receipt](research/d-protocol-execution.json) records 486 SBF
interpreter runs across zero/`0xa5` stack fill. Native tests cover 309 cases and all
5,549 shorter output capacities for valid fixtures. The preserved independent
[reference corpus](../tests/fixtures/README.md) defines expected wire bytes and
complete account postimages; D verifies and expands it. Native checks also inspect
every decoded field, binding failures and role aliases. The historical
[external-engine receipt](research/m0-protocol-execution.json) records 972 runs
across interpreter/JIT for the byte-identical artifact at commit `3feabac`.

The [D build receipt](research/d-protocol-build.json) identifies the 52,208-byte ELF.
The observed maximum was 25,057 VM instructions, with zero heap. This is a corpus
measurement, not a worst-case proof, chain CU estimate or fee quote. The 1 MiB
account and 8,192-byte instruction cap fixture is tested natively; its maximum
resource use has not been measured on Slonana.

An initial URL-prefix implementation using literal slices passed natively but
rejected valid URLs in the SBF VM. Explicit fixed-byte comparisons pass both
engines. The underlying literal-address/compiler/linker interaction has not been
isolated; these results do not establish general constant-address compatibility.
Any future constant-table or literal-pointer use needs its own executable proof.

The runner maps synthetic account input and captures one syscall. It does not
emulate Slonana's account writeback enforcement, CPI authorization, rollback,
PDA signing, timer firing or oracle settlement. Those remain the next M0 gates in
the [work queue](TODO.md#3-m0--prove-the-substrate).
