# Registry discovery and provenance

The [D reader](../source/aea/registry.d) scans AEA index accounts in bounded steps
and binds active listings to exact index positions. Its pure `scanRegistry`
handler accepts const observations and returns `Result!RegistryBatch`. The
[account boundary](../source/aea/registry_input.d) derives keys, owners, flags and
bytes from the loader envelope. It neither writes accounts nor delegates signers.

The reader is compiled and exercised through a [read-only SBF probe](../probes/registry_entry.d).
It is not yet the public `ScanRegistry` instruction: funded cursor/candidate
storage, scheduling and capability admission remain integration work. Public
PrepareAction and ExecuteAction remain disabled.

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

A cursor is an owned value, not yet an authenticated account. Callers must persist
it through an authorized state transition before claiming durable progress.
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
authorization, durable scan state, cross-page coverage, executable pinning, typed
descriptor admission and public preparation remain required for the full agent.

The suite passes 873 native envelope cases and 1,746 compiled runs; the largest
observed probe execution uses 14,123 D-VM instructions. This is local test-model
evidence, not a measured chain CU budget or a proof of on-chain scheduling.
