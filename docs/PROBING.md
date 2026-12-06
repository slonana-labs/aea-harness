# Durable AEA probing and accountless transport

The [D adapter](../source/aea/probe.d) constructs and executes bounded
`tools/list` and `tools/detail` calls. It clears ambient return data, authenticates
the executable account, supplies no account metas or signer seeds, and accepts
only a nonempty reply of at most 1,024 bytes whose producer is the target program.
The [public interpreter](../source/aea/probe_input.d) surrounds list probing with
durable preparation, executable commitments and terminal records. Retained list
records also authorize bounded, accountless detail observations. The separate
[compiled adapter probe](../probes/description_entry.d) exercises the transport
in isolation. [Typed inventory admission](CAPABILITIES.md) consumes retained evidence;
retaining a list reply never grants execution or spending authority.

This implements the accountless interface described in the
[AEA documentation](https://slonana.com/docs/aea). The inspected runtime's
return-data behavior is pinned in the [source manifest](research/probe-sources.json).
Source inspection does not establish equivalence with a deployed validator.

## Public lifecycle

Each attempt has its own 1,536-byte PDA, derived from the 16-byte zero-padded
`aea-h2-probe` domain, Core key and LE64 sequence, followed by the canonical bump.
The [CLI vector](research/probe-pda.json) independently checks this derivation.
The sequence is monotone within the discovery account. Terminal accounts are
retained; no close, refund or overwrite instruction exists.

```mermaid
stateDiagram-v2
    [*] --> Queued: Registry scan commits candidate
    Queued --> Prepared: Payer funds PDA; pin code and policy
    Queued --> Incompatible: Prove current account incompatibility; fund retained record
    Incompatible --> Retained: Recheck source; consume queue head without target CPI
    Prepared --> Prepared: Failed transaction; earlier commitment survives
    Prepared --> Observed: Later slot; successful CPI and valid transport
    Prepared --> Rejected: Successful CPI; empty, oversized or foreign reply
    Prepared --> Unresolved: Permissionless timeout after deadline
    Observed --> Retained: Store raw reply and digest; consume queue head
    Rejected --> Retained: Store transport reason; consume queue head
    Unresolved --> Retained: Store unresolved outcome; consume queue head
    Retained --> [*]
```

Preparation requires an active/conserving, idle Core and a nonempty discovery
queue with no outstanding probe. It commits the first candidate, registry page,
position/generation, policy epoch/hash, predecessor revisions and complete
[executable identity](EXECUTABLES.md). A distinct System-owned signing payer funds
only the rent deficit, subject to its explicit debit cap. Existing donations reduce
that debit; excess donations remain in the retained account. This bootstrap path
does not yet provide autonomous treasury funding or lifetime exploration budgets.

Execution must occur in a **strictly later slot** than preparation. Otherwise a
caller could put preparation and a failing CPI in one transaction and erase the
only durable attempt. The deadline is the earlier of preparation plus 10,000 slots
and the Core admission deadline; callers cannot choose a one-slot deadline.
Execution checks current policy, the exact pending queue head and full code
identity before and after the CPI. Changes to protected state or code abort.

Timeout needs only Core, discovery and attempt accounts. After the deadline it
remains available while paused or after policy changes. It records `unresolved`,
not success, fraud or a compensable loss. A transaction failure cannot write its
own failure receipt; the earlier preparation is the evidence of unresolved work.
No path records a number of failed transactions as a durable retry count.

| Operation | Generic opcode/subcommand | Payload bytes after four-byte header | Account roles in order |
|---|---|---:|---|
| Prepare | `04 / 0` | 33 | Core readonly, discovery writable, fresh attempt writable, target readonly, payer signer/writable, optional ProgramData readonly |
| Run | `04 / 1` | 25 | Core readonly, discovery writable, prepared attempt writable, target executable readonly, optional ProgramData readonly |
| Expire | `04 / 2` | 25 | Core readonly, discovery writable, prepared attempt writable |

All forms use version `1`, LE16 payload length, then Core revision (LE64 at 4),
discovery revision (at 12), attempt revision (at 20), and operation (byte 28).
Prepare requires attempt revision zero and appends maximum debit (LE64 at 29).
Run/expire require the prepared revision `1`. Accounts must be distinct canonical
roles, with exact owners, flags and PDA bindings. The [MCP interface](MCP.md)
publishes separate fixed-role aliases for records with and without ProgramData.
Preparation also accepts a nonexecutable target for a retained incompatibility
observation; run still requires an executable. All target roles remain readonly
nonsigners.

```mermaid
flowchart TD
    Envelope["Exact roles, owners, PDA and revisions"] --> Observe["Clock; executable hash; rent on prepare"]
    Observe --> Pure["Const state + observations<br/>Result of Plan of ProbeAttempt"]
    Pure --> Match{"Result.match"}
    Match -- Error --> Abort["No logical persistence"]
    Match -- Prepare --> Fund["Bounded System funding, allocation and assignment"]
    Match -- Terminal --> Check["Check protected accounts and exact effect order"]
    Fund --> Check
    Check --> Commit["Persist attempt and matching discovery transition"]
    Commit --> Bank["Transaction commit or bank rollback"]
```

## Retained record

The canonical codec is [probe_record.d](../source/aea/probe_record.d). Kind `7`
uses a 512-byte header and 1,024-byte reply area. Unknown/reserved bytes and unused
reply tail must be zero. Preparation is revision `1`; run/timeout terminal state
is revision `2`. An incompatible observation is terminal at creation, with revision
`1`, phase `5` and equal preparation/finished slots.

| Offset | Bytes | Content |
|---:|---:|---|
| 0 | 64 | `AEAHARN2`, schema 1, kind 7, payload 1472, revision, agent key |
| 64 | 160 | Program, loader, ProgramData, observed authority and executable digest; phase 5 instead stores the incompatibility commitment defined below |
| 224 | 96 | Policy hash, registry page and response digest |
| 320 | 32 | Parent list response digest for detail; zero for list |
| 352 | 72 | Nine LE64 values: nonce, policy epoch, Core revision, discovery predecessor revision, generation, prepared slot, deadline, finished slot, payer debit |
| 424 | 8 | Observed upgrade slot |
| 432 | 12 | LE32 program length, ProgramData length, registry position |
| 444 | 5 | LE16 response length; loader kind, authority-present boolean, attempt phase |
| 449 | 7 | Reserved zero bytes |
| 456 | 8 | Transport reason: zero or 722–724; phase 5 incompatibility reason: 900–905 |
| 464 | 32 | Preparation payer |
| 496 | 3 | Method (`0` list, `1` detail), detail opcode and parent-list ordinal; last two zero for list |
| 499 | 13 | Reserved zero bytes |
| 512 | 1024 | Original bounded reply followed by zero tail |

The response digest hashes a 128-byte prefix and the exact reply. The prefix is
`AEA-H2-PROBE1` padded to 16 bytes, agent key at 16, LE64 nonce at 48, method at 56,
opcode at 57, zero bytes 58–63, program key at 64 and executable digest at 96.
Decoding validates structure;
future evidence consumers must authenticate the PDA/owner and recompute this hash.
Raw response bytes, including malformed JSON, are retained as observations. They
must pass syntax, typed normalization and policy admission before becoming a tool.

The [compiled lifecycle receipt](research/probe-lifecycle-execution.json) checks
full account postimages, fixed wallet/agent variants, funding failures, fresh return
data, code/state substitution, timeout and restart sequences across all supported
loaders. Fault postimages describe the VM buffer **before bank rollback**, not
committed chain state. The D VM uses a 250,000-instruction ceiling; syscall charging,
real compute limits and actual bank rollback still require live runtime proof.

## Incompatible queue heads

List preparation derives incompatibility from the actual queued account, persists
a terminal record, and consumes exactly that head. There is no caller-selected
skip reason. Core/discovery authority, canonical attempt PDA, revisions, policy,
Clock, idle pipeline and explicit payer/rent limits are checked before funding.
The target is never invoked on this path. Detail preparation cannot use it.

| Reason | Observation |
|---:|---|
| 900 | Target is not executable, including an absent System-owned empty account |
| 901 | Target is this harness program; recursive self-discovery is excluded |
| 902 | Executable owner is outside the supported loader set |
| 903 | Upgradeable program header or ProgramData pointer is malformed |
| 904 | Correctly linked ProgramData has invalid owner, flags, size or state header |
| 905 | Supported program or linked ProgramData lacks the required ELF prefix |

A well-formed upgradeable program requires its exact referenced ProgramData.
Omitting it, substituting another key, or adding writable/signer privileges is an
instruction error and cannot advance the queue. An invalid header, zero/self
ProgramData pointer, unsupported owner or nonexecutable target uses the five-role
`probe_prep_raw` form. Self-discovery can also use that form: the target's equality
to the executing program is sufficient and does not require loading its ProgramData.
Ordinary supported targets still prepare a later executable probe.

Phase 5 records use loader-kind `0`, zero authority/upgrade-slot fields, zero
response length/hash and an empty reply area. The program/loader/ProgramData keys
and observed lengths remain available as evidence. Their commitment is
`SHA256(prefix176 || complete_target_data || complete_linked_ProgramData)`:

| Prefix offset | Content |
|---:|---|
| 0 | `AEA-H2-REJECT1` padded to 16 bytes |
| 16, 48, 80 | Target key, target owner, ProgramData key; 32 bytes each |
| 112 | ProgramData owner, or zero if no ProgramData was observed |
| 144, 152 | Target and ProgramData lengths, LE64 |
| 160, 161 | Their executable flags, each canonical boolean |
| 162–167 | Zero padding |
| 168 | Reason code, LE64 |

After System funding/allocation, the interpreter refreshes the original account
layout and repeats classification and hashing. Changed source bytes, ownership,
identity or flags abort before queue/record persistence. A SHA failure never becomes
an incompatibility record. Retained digests bind observations; they do not preserve
the full program bytes or prove fraud, malice or permanent incompatibility. A
later registry rescan may encounter a repaired executable again.

The pure plan creates three effects: provision the attempt, persist its revision-1
terminal record, then persist the next discovery revision. The probe nonce advances,
the head is removed, and `activeProbe` stays zero. Subsequent preparation uses a new
PDA; [the nonce-2 CLI vector](research/probe-next-pda.json) checks that derivation.
Compiled restart tests reload the actual disposition, prepare the next queued
target, then invoke that target successfully under all three supported loaders.

The loader envelope still caps each supplied account at 1 MiB. An oversized account
can fail before classification and remains an unresolved discovery blocker. This
path does not claim to handle every possible chain account. A queued key that
collides with a protected preparation role or the fresh attempt address also
remains unresolved: role separation and post-funding observation checks must
still pass. Such collisions need a separately authenticated disposition path;
relaxing those checks would allow caller-controlled skips or evidence changed by
its own funding. Permanent record retention also grows storage with attempts;
the explicit payer bears that cost. Autonomous budgets, oversized-account and
role-collision handling, and retention financing remain required for sustained
operation.

## Detail observations

The list and each detail are separate immutable evidence records. Detail preparation
authenticates the list account's owner, canonical PDA, terminal observed phase,
agent, response hash and original JSON. It selects an ordinal only from an explicit
`tools/detail` index, checks unique names/selectors/opcodes and requires the selected
tool's wallet opcode. It does not accept an arbitrary caller-supplied target opcode.
Malformed JSON, ambiguous identities, absent detail support or an absent ordinal
reject before funding. Names remain claims until later admission.

```mermaid
sequenceDiagram
    participant Caller
    participant Harness
    participant List as Retained list PDA
    participant Child as Detail PDA
    participant Target as Same executable version
    Caller->>Harness: Prepare detail for list ordinal; cap rent
    Harness->>List: Authenticate PDA, owner, reply hash and index
    Harness->>Target: Pin full executable identity
    Harness->>Child: Fund and commit opcode, parent digest and deadline
    Note over Caller,Child: A strictly later slot is required
    Caller->>Harness: Run prepared detail
    Harness->>List: Reauthenticate parent record
    Harness->>Target: Accountless tools/detail + committed opcode
    Target-->>Harness: Fresh bounded producer-tagged bytes
    Harness->>Harness: Recheck code and protected accounts
    Harness->>Child: Persist original reply and digest, or transport rejection
    Note over List: Parent remains unchanged
```

The child PDA uses zero-padded 16-byte `aea-h2-detail`, agent key, and a single
nine-byte seed containing parent nonce (LE64) followed by the selected opcode,
then the canonical bump. The [independent CLI vector](research/detail-pda.json)
checks this derivation. There is at most one child per opcode per list attempt;
terminal children cannot be reset. A later retry requires a new list observation.
Separate opcodes can be investigated independently without modifying the
discovery queue or holding a mutable lock on the parent.

Child records reuse kind `7`. Their nonce is the parent list nonce; the source
revision field at 376 is the parent's terminal revision `2`. They retain the
parent page, position/generation, policy and code identity. The parent digest,
ordinal and opcode occupy the fields listed above. Their response commitment
includes method/opcode, so list and detail payloads cannot share the same identity.

| Operation | Generic opcode/subcommand | Payload bytes | Roles in order |
|---|---|---:|---|
| Prepare detail | `04 / 3` | 34 | Core readonly, parent list readonly, child writable, target readonly executable, payer signer/writable, optional ProgramData readonly |
| Run detail | `04 / 4` | 25 | Core readonly, parent list readonly, child writable, target readonly executable, optional ProgramData readonly |
| Expire detail | `04 / 5` | 25 | Core readonly, parent list readonly, child writable |

The version/revision layout matches list operations, except the revision at 12
refers to the parent list. Preparation appends maximum debit at 29 and ordinal at
37; attempt revision must be zero. Run/expire require child revision `1`.
Preparation and execution require current policy and the same code as the list.
Timeout remains available after policy changes or pause, without calling the target.
Parent header/reply integrity is checked before use and again before a child commit.

An observed detail is still raw evidence. Capability inventory admission
normalizes its descriptor and compares the exact tool name and opcode with the
authenticated parent selection. Action admission must subsequently resolve
account authority and enforce economic policy.
Transport success alone does not prove matching semantics, honest fees or safety.

## Construction and interpretation

`prepareProbe` maps a const `ProbeRequest` to `Result!ProbeCall`. The successful
value owns its target binding and instruction bytes; it contains no borrowed
pointer, signer authority or executable closure. Private fields prevent callers
from constructing an alternate wire payload through the normal typed interface.
Default initialization produces an invalid call.

| Request field | Contract |
|---|---|
| `program` | Exact nonzero candidate key supplied by the enclosing admission boundary |
| `owner` | Exact nonzero executable-account owner supplied by that boundary |
| `targetIndex` | Account role below the nine-account envelope bound; runtime binding is checked separately |
| `method` | Closed `list` or `detail` variant; all other byte values reject |
| `opcode` | Zero for list; any byte for detail |

List uses the eight-byte selector `15 b3 a2 38 27 ea 6a f3`. Detail uses
`d8 ba 1d 86 ee b0 ff f3` followed by its opcode. The adapter never accepts
arbitrary instruction bytes. These selectors are the little-endian FNV-1a
values of the corresponding method names.

```mermaid
flowchart TD
    Request["Const candidate binding and list/detail method"] --> Build["Pure prepareProbe"]
    Build --> Match{"Result.match"}
    Match -- Error --> Reject["No external effect"]
    Match -- ProbeCall --> Binding["Refresh original account layout<br/>Check exact key, owner and executable flag"]
    Binding --> Clear["Clear return data"]
    Clear --> Invoke["CPI: zero account metas<br/>zero signers; executable AccountInfo only"]
    Invoke -- Failure --> Abort["Propagate error; enclosing transaction aborts"]
    Invoke -- Success --> Refresh["Refresh layout and recheck target"]
    Refresh --> Read["Read up to 1,024 bytes and producer ID"]
    Read --> Bound{"Nonempty, within limit,<br/>producer equals target?"}
    Bound -- No --> RejectReply["Error; no reply published"]
    Bound -- Yes --> Claims["Owned raw descriptor claims"]
    Claims --> Syntax["Bounded JSON syntax validation"]
    Syntax -. Required next boundary .-> Admission["Typed schema validation<br/>Executable identity and policy admission"]
```

`interpretProbe` performs the external work. It rejects the harness's own program
as a target, duplicate account aliases, signer or writable target accounts,
nonexecutables, missing roles, and key/owner substitutions. It passes only one
`SolAccountInfo`, for the target executable, to the runtime. The CPI instruction
contains zero metas, and its signer descriptor pointer and count are both zero.
Parent authority, treasury and discovery accounts are not included in those
runtime arguments.

The shared [C ABI definitions](../source/aea/cpi_abi.d) retain explicit sizes and
offset assertions. The general [CPI adapter](../source/aea/cpi.d) re-exports
them; the description adapter imports only the ABI and does not acquire the
general adapter's PDA-signing path.

## Freshness and failure semantics

Return data is ambient invocation state. Producer equality alone cannot distinguish
a new reply from an earlier reply by the same program. A successful clear therefore
precedes the CPI. A target that returns successfully without setting data produces
an empty-response error, even when the ambient state previously held that target's
reply. A reply left by a nested program is rejected unless its producer equals the
requested target. This proves the transport source, not the truth of its claims.

The syscall reports the full return length. The adapter rejects a reported length
above 1,024 instead of accepting a truncated prefix. It stages the response and
checks the producer before copying any reply bytes into `ProbeOutput.data`.
On failure, `receipt.length` is zero and the caller's data buffer remains unchanged.
On success, only the prefix identified by `receipt.length` is meaningful; the tail
is unchanged. The caller must keep this output buffer local until its own admission
and persistence checks succeed.

| Result | Meaning |
|---|---|
| `0` | Fresh bounded bytes from the expected producer; still untrusted descriptor content |
| `720` | Invalid method, noncanonical list opcode or default/unconstructed call |
| `721` | Target identity, role, owner or privilege check failed |
| `722` | No return data |
| `723` | Reported return length exceeds 1,024 |
| `724` | Return-data producer differs from the target |
| `725` | Clearing return data failed; no CPI follows |
| `401` | Original account layout cannot be refreshed before invocation |
| `408` | CPI returned an error; `receipt.calleeCode` retains that code |
| `409` | Account layout changed incompatibly after CPI |

`receipt.invoked` records whether this invocation reached the CPI. It and the
callee's numeric error are transport observations, not durable spending receipts,
proofs of fraud, or permission to catch an abort. An enclosing entrypoint must
propagate failure. Actual bank rollback is still an external-runtime verification
gate.

## Capability admission boundary

The transport primitive has no persistence authority. Its public enclosing
lifecycle commits the attempt before untrusted CPI, and terminal list persistence
consumes the [pending discovery queue](REGISTRY.md). Retained list/detail evidence
then becomes the input to [capability inventory admission](CAPABILITIES.md).

```mermaid
stateDiagram-v2
    [*] --> RetainedList: Terminal list record; queue head consumed
    RetainedList --> RetainedDetail: Authenticated ordinal; same code version
    RetainedDetail --> Matched: Exact name/opcode and schema checks
    Matched --> ReadonlyClaim: Explicit zero fee and bounded readonly profile
    Matched --> AdapterRequired: Retained authority, fee or layout requirements
    ReadonlyClaim --> Action: Pending account resolution and policy authorization
    AdapterRequired --> Action: Pending reviewed adapter and authorization
    Action --> [*]
```

List and detail replies are version-bound across calls; a changing target cannot
combine unrelated descriptor versions into one capability. The
[bounded JSON parser](JSON.md) implements syntax,
duplicate-key, UTF-8 and exact integer checks. Its borrowed view must be consumed
before buffer reuse or external CPI. The [descriptor normalizer](DESCRIPTORS.md)
copies owned typed claims and reconciles compact and wallet layouts. Verified
argument encodings, account authority, pricing policy and quarantine remain
action-admission work. A failed probe alone cannot open an AEA dispute
or count as evidence that a counterparty stole funds.

The [executable identity boundary](EXECUTABLES.md) validates canonical loader
bindings and computes a full-content commitment. Public list/detail preparation
stores it, and the interpreter compares it before and after calling the target.
Actual-bank account-to-dispatch equivalence remains unverified.

## Executable checks

The [independent fixtures](../tools/host/description_fixtures.d) include protective
parent accounts that are both writable and signers. Native and compiled ABI hooks
assert that only the readonly executable account reaches the CPI arguments. They
also assert exact selectors, opcode, zero metas/seeds, C padding and runtime
pointer offsets.

[Native tests](../tests/probe_test.d) perform 1,144 checks. The
[compiled checks](../tools/host/description_checks.d) perform 1,770 executions,
each fixture with zero and `0xa5` stack fill. Cases cover all detail opcodes,
all unknown method tags, nonzero list opcodes, return-size boundaries, every
producer/key/owner byte substitution, stale same-producer state, no reply,
failed clear/CPI and changed post-CPI layout. Error paths check reply-buffer
preservation and exact syscall counts. Every case checks the full input postimage.

The maximum observed run is 32,401 D-VM instructions under the existing
200,000-instruction test ceiling. [Build evidence](research/description-build.json)
binds source and toolchain hashes; [execution evidence](research/description-execution.json)
binds the artifact and test sources. The VM's explicit return-data interception
option lets these tests model clear, callee reply and get separately. They remain
ABI test doubles, not actual-chain execution, code-identity verification or a
durable probe lifecycle.
