# Registry discovery and provenance

The [D reader](../source/aea/registry.d) scans AEA index accounts in bounded steps
and binds active listings to exact index positions. Its pure `scanRegistry`
handler accepts const observations and returns `Result!RegistryBatch`. The
[account boundary](../source/aea/registry_input.d) derives keys, owners, flags and
bytes from the loader envelope. It neither writes accounts nor delegates signers.

The reader is compiled and exercised through a [read-only SBF probe](../probes/registry_entry.d).
The public `ScanRegistry` instruction also uses it through a
[pure discovery handler](../source/aea/discovery.d) and an
[authenticated interpreter](../source/aea/discovery_input.d). Creation funds its
durable cursor and candidate queue. Timer scheduling and capability admission
remain integration work. Public PrepareAction and
ExecuteAction remain disabled.
The [accountless description adapter](PROBING.md) implements bounded list/detail
transport, including fresh return-data and producer checks. Public list probing
commits a separate attempt, pins the executable, records its terminal disposition
and consumes the queue head. Detail observations use immutable children of that
retained list, recheck its digest and code identity, and preserve both records.
Typed capability admission remains pending.

## What a listing proves

The [AEA protocol](https://slonana.com/docs/aea) uses a registry entry for discovery
and the advertised program's return data for its tool description. The registry
writer accepts a signing registrant and a program ID; it does not establish that
the signer controls that executable. A listing authority therefore means
**authority over the listing**, not authority over program code or customer funds.

```mermaid
flowchart TB
    Page["Registry-owned index account"] --> Scan["Read at most eight positions"]
    Scan --> Classify{"Position contents"}
    Classify -- "Zero key" --> Advance["Record disposition and advance"]
    Classify -- "Duplicate in this batch" --> Advance
    Classify -- "Candidate" --> Entry["Bind registry-owned entry to exact program ID"]
    Entry -- "Retired or malformed" --> Skip["Retain provenance; skip admission"]
    Entry -- "Active listing" --> Code["Verify current executable identity and control"]
    Code --> Schema["Probe and validate typed MCP descriptor"]
    Schema --> Policy["Authorize verifier, accounts, costs and permissions"]
    Policy --> Prepare["Persist executable intent and reserve exposure"]
```

Only index reading, listing decoding and position binding are implemented here.
[Source observations](research/registry-sources.json) pin the upstream writer and
CLI revisions used for these layouts and address conventions.
The later code, schema and policy checks are mandatory before spending. The URI
is opaque registrant-controlled data; the reader never fetches it or promotes it
to an oracle endpoint. Name bytes may contain control characters or invalid UTF-8
and must be escaped or rejected by an eventual display/prompt boundary. Registry
timestamps are signed integer claims from the registrant, not runtime Clock data.

## Listing layout

The supported account is exactly 256 bytes, owned by
`AEAiB9bRrKYU5PtqEHbMHHVNC21tmbVJ5DfoS2pu8jZX`, with a nonzero account key and
no executable flag. The offsets follow the upstream D writer's aligned layout,
not the sum of its field widths.

| Offset | Bytes | Interpretation |
|---:|---:|---|
| 0 | 1 | Initialization: 0 retired, 1 active; other values reject |
| 1 | 1 | Historical bump field; not evidence of a derived address |
| 2 | 1 | Kind, currently 0–23; unknown kinds reject |
| 3 | 32 | Nonzero advertised program ID |
| 35 | 32 | Opaque name bytes |
| 67 | 5 | Native layout padding; unspecified by the writer |
| 72 | 8 | Registrant-supplied registration timestamp, signed LE64 |
| 80 | 8 | Registrant-supplied update timestamp, signed LE64 |
| 88 | 2 | URI byte length, LE16, at most 128 |
| 90 | 128 | URI storage; only declared bytes are meaningful |
| 218 | 32 | Listing authority; zero denotes claimable legacy state |
| 250 | 6 | Native layout padding; unspecified by the writer |

Updates can leave old bytes beyond a shortened URI. Those tails and padding are
ignored rather than treated as canonical zero fields. Returned owned values have
zero unused URI bytes. Failed decoding clears the entire output, preventing stale
authority or program fields from escaping.

An active listing must match the program at the selected index position.
Different entry and page account keys are required. A retired entry remains a
valid decoded record but cannot bind as an active candidate. Both a nonzero
registrant and an unclaimed legacy entry lack executable-control proof.

## Index bounds and cursor semantics

The index contains initialization at byte 0, an unspecified byte at 1, a LE16
count at 2 and 32-byte program IDs starting at 4. The reader checks that the count
fits the supplied allocation and that the account stays within the decoder's
1 MiB bound. An uninitialized page must have count zero. Unused allocation bytes
need not be zero. A common 8,192-byte allocation holds 255 IDs; the reader does
not silently truncate it to 64.

Each call examines at most eight positions. Zero keys and duplicates within that
batch have explicit dispositions and still consume cursor positions. This keeps
one unusable entry from permanently blocking discovery. Cross-batch/program
deduplication requires the future persistent capability inventory; the reader
does not claim to provide it.

| Cursor condition | Result |
|---|---|
| Zero page key, offset/count both zero | Bind a fresh observation to the supplied registry-owned page |
| Different page key | Reject substitution |
| Offset exceeds previous observed count | Reject invalid coverage |
| Current count is smaller than previous observed count | Reject stale observation; require an explicit rescan |
| Current count grew | Continue from the prior offset; include newly appended positions |
| Offset reaches current count | Report `atObservedEnd`; this is not registry-wide exhaustion |

The low-level reader returns an owned cursor. The public discovery interpreter
persists it only through the authenticated state transition described below.
Page ownership does not prove a canonical page number, completeness or stable
contents. Initial page selection must come from an admitted source policy. A
same-count rewrite cannot be detected from count alone; bounded rescans and
revalidation at capability admission remain necessary. Upgrades to the registry
can change its data or rules.

The CLI's shared-page convention uses System `create_with_seed`:
`SHA256(base_authority || UTF8("aea_reg_index_" + decimal_page) || registry_program)`.
This is distinct from a program-derived address with a bump. Entry addresses may
also depend on the registrant. The reader accepts registry-owned listing
provenance without claiming that a comment or stored bump proves a canonical PDA.

## Durable discovery account

Creation version 2 funds a **512-byte** discovery PDA from seeds
`UTF8("aea-h2-discovery"), agent_key`, followed by its canonical bump. Every public
discovery invocation re-derives the address, checks harness ownership, verifies
the header's agent identity, and requires writable discovery data. Core and source
index accounts remain unchanged. The initial source key and interval come from
the signed creation instruction.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 64 | Common `AEAHARN2` header: schema 1, kind 6, payload 448, revision and agent key |
| 64 | 32 | Admitted registry index key |
| 96 | 8 | Minimum scan interval, LE64 |
| 104 | 8 | Next permitted scan slot, LE64 |
| 112 | 8 | Pass/source generation, initially 1 |
| 120 | 8 | Lifetime positions examined |
| 128 | 8 | Lifetime holes and within-batch duplicates skipped |
| 136 | 4 | Next position in the current pass, LE32 |
| 140 | 4 | Last observed index count, LE32 |
| 144 | 1 | Pending candidate count, 0–8 |
| 145 | 1 | Current pass reached its observed end, canonical boolean |
| 146 | 6 | Zero padding |
| 152 | 8 | Last committed scan slot; zero before scanning/configuration |
| 160 | 8 | Source/cadence configuration slot |
| 168 | 8 | Zero padding |
| 176 | 320 | Eight candidate slots: program key (32), index position (LE32), zero padding (4) |
| 496 | 8 | Lifetime probe sequence; zero before the first preparation |
| 504 | 8 | Outstanding probe sequence; zero when none is prepared |

Unused candidate slots must be entirely zero. Occupied positions are strictly
increasing within the most recent scan window, keys are nonzero and distinct,
and counters must agree with the cursor and pending count. Decoding checks every
reserved byte by canonical re-encoding and clears its output on failure.
The probe sequence is strictly below the discovery revision. An outstanding
sequence must equal the lifetime sequence and requires a nonempty queue. Existing
records with a zero tail represent no prior probe and remain valid.

The queue contains **untrusted discovery candidates**, not authorized capabilities.
A public scan cannot replace a nonempty queue. The [durable probe interpreter](PROBING.md)
consumes its head only while recording an observed, transport-rejected or unresolved
terminal attempt. There is no arbitrary dequeue, discard, execute or
caller-claimed-success operation. Backpressure stops scanning until the queue drains.
Mandatory lifecycle maintenance uses separate accounts and remains available.

```mermaid
stateDiagram-v2
    [*] --> Due: Funded creation and owner activation
    Due --> Waiting: Commit scan with no candidates
    Due --> Pending: Commit scan with candidates
    Waiting --> Due: Runtime Clock reaches nextScanSlot
    Pending --> Pending: Commit terminal probe; candidates remain
    Pending --> Waiting: Commit terminal probe for final candidate
    Waiting --> NewPass: Prior scan reached observed end
    NewPass --> Due: Increment generation and reset cursor when due
    Due --> Rejected: Paused, busy, expired, stale revision or source mismatch
    Pending --> Rejected: Scan or configuration would overwrite candidates
```

An empty queue allows another scan when due. Holes and within-batch duplicates
advance coverage without occupying candidate slots. Once the prior pass reached
its observed end, the next due scan starts a new generation at position zero; a
shrunk page is admissible at that explicit rescan boundary. Shrinking during an
unfinished pass rejects. A same-count rewrite is not detected by the cursor;
revalidation before capability admission remains necessary.

Examined/skipped are lifetime activity counts, including rescans; they are not
unique-program counts or proof of market coverage. Owner configuration increments
the generation and preserves both counters. It resets only the current pass and
cadence, and cannot erase pending work. All revision, generation, counter and
next-slot arithmetic fails closed before writing.

## Public discovery instruction

Accounts are ordered: **Core**, **discovery PDA**, **admitted index**, and an
optional **administrative signer**. They must be distinct and nonexecutable.
The administrative role may be a controller PDA with state. Configuration checks
its runtime signer flag and exact Core admin key, rather than accepting approval
claims in instruction data.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Opcode `03` |
| 1 | 1 | ABI version `01` |
| 2 | 2 | Payload length, LE16: 17 for scan, 25 for configure |
| 4 | 8 | Expected Core revision, LE64 |
| 12 | 8 | Expected discovery revision, LE64 |
| 20 | 1 | Operation: 0 scan; 1 configure |
| 21 | 8 | Configure only: positive interval, LE64 |

Scans are exactly 21 bytes; configuration is exactly 29. Configuration selects
the index account supplied in role 2 after validating registry ownership and
index shape. Unknown versions/operations, trailing bytes and stale revisions reject.

| Operation | Admission |
|---|---|
| Scan | Core active or conserving; no active action; empty candidate queue; runtime slot at/after cadence and window start, at/before last admission |
| Configure | Exact admin signer; Core owner-paused and idle; empty queue; monotone configuration time within mandate; usable positive interval |

Clock comes exclusively from `sol_get_clock_sysvar`. Neither operation accepts
a client clock, a new cursor, a coverage count, or a proof flag. Successful scan
or configuration writes exactly one successor discovery record and increments
its revision. Replaying the old instruction rejects even when the core revision
has not changed. A concurrent owner pause changes the core revision as well as
the mode checked by the handler.

```mermaid
sequenceDiagram
    participant C as Public caller or owner
    participant I as Discovery interpreter
    participant H as Pure handler
    participant A as Discovery PDA
    C->>I: Opcode 03 and expected revisions
    I->>I: Check accounts, canonical address and Clock
    I->>H: Const Core, discovery state and index observation
    H->>H: Match operation and mode; check cadence and queue
    H-->>I: Result containing one persistDiscovery effect
    I->>I: Audit successor and encode canonical bytes
    I->>A: Write the complete successor record
    Note over I,A: Every rejection precedes the account write
```

## Probe and verification

The probe accepts ordinary loader envelopes and has two exact instruction forms:

| Mode | Instruction bytes | Accounts | Return |
|---|---|---|---|
| 0 | `0:u8`, cursor page key (32), offset LE32, observed count LE32 | One index account | 44-byte cursor header and up to eight 37-byte position summaries |
| 1 | `1:u8`, index position LE32 | Index, then listing | 277-byte owned listing summary |

No extra or aliased accounts are accepted. Return data is emitted only on
success. Native tests prefill outputs with nonzero bytes; compiled tests map all
input readonly and run with zero and `0xa5` stack fills. Cases cover length and
kind bounds, initialization tags, growth/shrink, page substitution, URI tails,
legacy authority, retired records, duplicates, holes and positions above 64.
The 32,767-entry fixture checks that work remains bounded even on a large account.

[Captured public accounts](research/registry-live.json) are replayed through the
same boundary with their exact keys and owners. Separate RPC observations found
29 registry-owned accounts: 28 listings and an index with 28 positions in shared
page zero. The connector did not apply the requested data-size filter, so the
fixture checks each account's actual byte length. Page one was absent at its own
observation slot. This does not prove that no other pages or registrations exist,
nor that all observations describe one atomic chain state. The fixtures pair only
listings actually present in the captured page. These are local executions of
captured bytes, not deployment or actual-bank execution.

[Build](research/registry-build.json) and [execution](research/registry-execution.json)
receipts identify the artifact, source and captured fixture hashes. Actual bank
authorization, cross-page coverage, executable pinning, typed
descriptor admission and public preparation remain required for the full agent.

The suite passes 873 native envelope cases and 1,746 compiled runs; the largest
observed probe execution uses 14,249 D-VM instructions. This is local test-model
evidence, not a measured chain CU budget or a proof of on-chain scheduling.

The separate [durable discovery suite](research/discovery-execution.json) checks
4,744 public harness executions through wallet and agent selectors with complete account postimages and two stack
fills. It covers fresh creation state, paused administration, cursor reload,
revision replay, queue preservation, empty-pass rescans, holes, duplicate keys,
index shrink, all mode/opcode bytes, canonical padding, source substitution,
Clock/PDA failures, arithmetic exhaustion and the maximum accepted index size.
Its 1,045 native checks cover the codec and pure handler. The largest observed
public discovery execution uses 61,671 D-VM instructions against an unchanged
200,000-instruction test ceiling. Only the 512-byte discovery account changes.
The [canonical address vector](research/discovery-pda.json) comes from an offline
Slonana CLI calculation; the VM hooks still do not prove bank authorization.

| Code | Discovery rejection |
|---:|---|
| 700 | Malformed record, instruction, tag, interval or Core |
| 701 | Account identity, owner, role or canonical address mismatch |
| 702 | Stale expected revision or configuration time |
| 703 | Mode forbids scanning or configuration |
| 704 | Active action or pending candidate queue |
| 705 | Scan is not due or Clock precedes the expense-window start |
| 706 | Admission deadline or zero configured interval |
| 707 | Revision, generation, activity counter or next-slot exhaustion |
| 708 | Missing exact administrative signer |
| 709 | Failed Clock observation |

Registry errors 680–684 and loader errors keep their existing meanings. Every
rejection preserves all input account bytes, including stale replay and syscall
failure; no callback or CPI with spending authority is performed by discovery.
