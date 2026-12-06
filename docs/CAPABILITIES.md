# Typed capability inventory

The public `cap_admit` instruction creates a canonical inventory record from an
authenticated observed list and its observed detail child. The record preserves
typed fields, fee/payee claims, account bindings and evidence links. It classifies
eligibility for a future readonly action or records the requirements for an adapter.
It does not call the advertised tool, sign for it or reserve execution funds.

The implementation consists of the pure [assessment and admission handler](../source/aea/capability.d),
[account codec](../source/aea/capability_record.d), [commitments](../source/aea/capability_hash.d)
and [public interpreter](../source/aea/capability_input.d). The normalized claim
codec is in [descriptor.d](../source/aea/descriptor.d).

```mermaid
flowchart TD
    List["Observed list PDA"] --> Bind["Authenticate owners, PDAs and response hashes"]
    Detail["Observed detail child PDA"] --> Bind
    Bind --> Match["Same agent, nonce, policy and executable identity<br/>Exact selected name and opcode"]
    Match --> Normalize["One tool; bounded JSON and typed normalization"]
    Normalize --> Assess{"Claims meet readonly profile?"}
    Assess -- Yes --> Read["Readonly eligibility"]
    Assess -- No --> Adapter["Preserve explicit adapter requirements"]
    Read --> Plan["Pure admission plan"]
    Adapter --> Plan
    Plan --> Fund["Capped external payer; canonical fresh PDA"]
    Fund --> Verify["Verify all source account bytes and balances again"]
    Verify --> Store["Immutable typed inventory record"]
    Store -. Required next boundary .-> Action["Resolve exact accounts and arguments<br/>Recheck current code and policy<br/>Commit bounded action intent"]
```

## Admission contract

Both source records must be terminal `observed` outcomes, belong to the same Core,
and be related by the detail parent's nonce, digest, revision, registry page,
position and generation. Their full executable identities must agree. The current
Core must be active or conserving, idle, within its admission window, and on the
same policy epoch/hash as both observations. The admission slot cannot precede
the detail outcome.

The interpreter recomputes both response digests. It selects the detail record's
ordinal from the authenticated list, then requires exactly one tool in the detail
document. The detail's normalized name and wallet opcode must match that selection
exactly. An unrelated tool, additional tool, missing opcode, malformed JSON or
ambiguous list cannot be substituted. Registry discovery provenance is retained;
it is not proof that a registrant controls or honestly operates the executable.

Admission uses the observed code identity. It does **not** claim that the executable
is still unchanged at the admission slot: no target executable account is supplied.
Action preparation and execution must reauthenticate current code, policy, account
roles and the intended effect. The [public readonly action profile](READ_ACTIONS.md)
performs these checks with controller authorization and an exact-result verifier.
The [readonly call adapter](TOOL_CALLS.md) supplies typed snapshot binding and
transport. Paid and autonomous economic admission require additional adapters.

| Access value | Meaning |
|---|---|
| `1`, readonly | Explicit zero fee, known argument and return layouts, at most four readonly nonsigner accounts, supported bindings and bounded fixed-width data |
| `2`, requires adapter | Structurally matched claims retained with one or more requirements below; no execution authority |

| Requirement bit | Reason |
|---:|---|
| 1 | Fee is absent, not known to be zero |
| 2 | Nonzero payment claim; requires an asset, payee, budget and custody adapter |
| 4 | At least one writable or signer account claim |
| 8 | Symbolic payer/treasury binding requires an authority-aware resolver |
| 16 | Argument layout is absent |
| 32 | Return layout is absent |
| 64 | More than four account roles exceed the current action snapshot profile |
| 128 | Fixed argument bytes exceed 256 |
| 256 | Fixed return bytes exceed 1,024 |

Types remain `bool`, `u8`, `u16`, `u32`, `u64`, `i64` and `pubkey`. Their widths are
1, 1, 2, 4, 8, 8 and 32 bytes respectively. Size totals exclude the dispatch prefix.
Dynamic, System and explicit literal readonly account claims can qualify; actual
account addresses, owners, aliases and protected-account exclusions still require
per-action resolution. A default or unknown claim is never a free permission.

## Public wire and funding

Wallet opcode `3c` and agent selector `FNV-1a("cap_admit")` share the same payload.
The wallet wire is exactly 36 bytes: opcode, version `1`, LE16 payload length `32`,
Core revision at 4, list revision at 12, detail revision at 20, and maximum payer
debit at 28. All revisions and the cap are LE64.

| Role | Required privileges and state |
|---|---|
| 0, Core | Readonly, nonsigner, harness-owned, exact agent key |
| 1, list | Readonly, nonsigner, harness-owned canonical list-attempt PDA |
| 2, inventory | Writable, nonsigner, fresh empty System-owned capability PDA |
| 3, detail | Readonly, nonsigner, harness-owned canonical detail-attempt PDA |
| 4, payer | Writable signer, empty System-owned account |

All roles must be distinct and nonexecutable. The inventory PDA uses a zero-padded
16-byte `aea-h2-cap` domain, the Core key, and a nine-byte seed containing the list
nonce (LE64) followed by the detail opcode, then the canonical bump. The
[CLI vector](research/capability-pda.json) checks this derivation independently.

The payer funds only the rent deficit for 1,536 bytes, subject to its cap and cash.
Existing donations reduce that debit. The pure plan contains exactly
`provisionAccount(2, debit)` and `persistCapability(1, 0)`. System allocation and
assignment precede persistence; every source account's bytes, owner and balance
are rechecked before the record is written. Any later failure must abort the
transaction. Existing inventory cannot be reset, overwritten or closed.

An external payer currently funds retention. Autonomous sponsorship, exploration
budgets, inventory indexing and retention financing remain implementation work.

## Canonical record

Kind `8` uses the common `AEAHARN2` schema-1 header and a 1,024-byte typed claim.
The metadata revision is permanently `1`.

| Offset | Bytes | Content |
|---:|---:|---|
| 0 | 64 | Common header: payload 1472, revision and agent key |
| 64 | 320 | Target, executable digest, policy hash, list reply hash, detail reply hash, list PDA, detail PDA, payer, capability ID and registry page; each 32 bytes |
| 384 | 48 | LE64 nonce, policy epoch, Core revision, admission slot, expiry slot and payer debit |
| 432 | 1 | Access class |
| 433 | 1 | Reserved zero byte |
| 434 | 6 | LE16 requirement bits, fixed argument bytes and fixed return bytes |
| 440 | 24 | Reserved zero bytes |
| 464 | 32 | Typed schema digest |
| 496 | 16 | Reserved zero bytes |
| 512 | 1024 | Canonical normalized claim |

The claim starts with `AEACLM01`, version byte `1` at 8, and LE16 used length at
10. Other prefix bytes through 15 are zero. Its body starts at 16:

| Body offset | Bytes | Content |
|---:|---:|---|
| 0 | 8 | Fee/payee/opcode/version presence bits, opcode, field/account/argument/return counts, tool-name length and layout declaration bits |
| 8 | 8 | LE64 fee claim |
| 16 | 8 | LE64 tool-name FNV-1a selector |
| 24 | 32 | Payee; zero when absent |
| 56 | Variable | Tool name, ordered fields, then account bindings |

Each field is type/use/flags/name-length (one byte each), followed by its name.
Each account binding is one binding byte and a 32-byte literal key; nonliteral
bindings have a zero key. All unused bytes through the fixed 1,024-byte boundary
are zero. Decoding reconstructs owned fields, validates counts/types/presence,
checks duplicate names and canonical padding, and clears outputs on failure.
Compact-only account roles are positional and may have empty names; the codec
preserves them without inventing identities or rejecting repeated System bindings.

The schema digest is SHA-256 of zero-padded 16-byte `AEA-H2-SCHEMA1` followed by all
1,024 canonical claim bytes. The capability ID is SHA-256 of zero-padded 16-byte
`AEA-H2-CAP1`, agent key, target key, executable digest, schema digest and the exact
tool name. Identical schema/code observations for the same agent share this ID,
while their per-attempt PDAs preserve distinct provenance. No deduplication index
or reputation score is inferred from that equality.

Structural decoding alone does not authenticate a record. Consumers must verify
owner/PDA identity and recompute the schema and capability digests before use.
The [local execution receipt](research/probe-lifecycle-execution.json) binds the
public handler and independent postimages. Actual bank rollback, live deployment
and current-code execution remain separate verification gates.
