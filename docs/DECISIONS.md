# Owned model advice and retained evidence

The [D decision decoder](../source/aea/decision.d) turns a bounded model answer
into owned typed values. It uses `Result!Decision`, explicit variant matching and
pure, allocation-free readers. A successful parse is a proposal, not permission
to spend, sign, invoke a program or establish a claim about the world.

The [canonical advice codec](../source/aea/decision_codec.d) and
[retained record codec](../source/aea/decision_record.d) preserve those values
independently of response storage. Invalid answers can instead produce immutable
rejection evidence with no accessible advice. These codecs execute in native and
compiled SBF tests. **Public consumption, funded decision-account creation,
profile authentication and subsequent policy admission are not integrated yet.**
The harness still refuses cleanup of usable advice before its deadline.

```mermaid
flowchart TD
    Request["Authenticated retained question and native response"] --> Profile["Committed response format"]
    Profile --> Parse["Strict JSON and typed schema"]
    Parse --> Bind["Match nonce, policy epoch and candidate-set hash"]
    Bind --> Result{"Valid proposal?"}
    Result -->|Yes| Owned["Owned Decision; no borrowed response bytes"]
    Result -->|No| Rejected["Rejection code; no advice"]
    Owned --> Record["Canonical retained record with question and response identity"]
    Rejected --> Record
    Record -. Public integration required .-> Close["Close, reconcile capital and archive atomically"]
    Owned -. Separate admission required .-> Policy["Current capability, goal, economics and authority checks"]
    Policy --> Action["New bounded action plan"]
```

## Request identity without a circular prompt

The question ID hashes the finished Request wire, including its POST body. Asking
the model to echo that ID from the prompt would require the request to contain
its own final hash. The model instead echoes the already known monotone
`request_nonce`, policy epoch and candidate-set commitment.

Native response authentication binds the payer, nonce, response address and exact
request. The enclosing interpreter must supply the expected values from that
authenticated question. The retained record stores the actual question ID and
response digest independently of model text. Echo fields help reject stale or
misrouted advice; they do not replace account ownership, PDA, request or body-hash
verification. Candidate membership and evidence truth remain admission checks.

## Canonical model schema

Every answer is one JSON object with these seven required fields:

| Field | Type and rule |
|---|---|
| `v` | JSON integer `1` |
| `request_nonce` | Canonical decimal string, positive u64, equal to the admitted nonce |
| `policy_epoch` | Canonical decimal string, positive u64, equal to the admitted epoch |
| `candidate_set_hash` | Exactly 64 lowercase hex characters, nonzero and equal to the admitted commitment |
| `decision` | One of the five tags below |
| `reason` | Nonempty UTF-8 string, at most 128 decoded bytes, no ASCII controls or DEL |
| `evidence` | Array of zero to four distinct, nonzero 32-byte IDs as lowercase hex strings |

Each tag has a distinct set of additional required fields. Fields belonging to
another tag, or any other unknown field, are rejected.

| Tag | Additional fields | Owned target / reference | Meaning before admission |
|---|---|---|---|
| `wait` | None | Both zero | Propose no discretionary action |
| `call` | `capability_id`, `args` | Capability / zero | Propose a typed call through an admitted capability |
| `inspect` | `capability_id` | Capability / zero | Propose further inspection of a capability |
| `offer` | `job_id`, `capability_id`, `args` | Job / capability | Propose work against a job; prices and obligations come from verified contracts |
| `propose_swarm` | `goal_id`, `agreement_id` | Goal / agreement | Propose cooperation under a referenced agreement; it grants no membership or treasury authority |

All target/reference IDs use the same nonzero lowercase hex encoding. `args` is
an array of at most sixteen objects, each containing exactly `type` and `value`.
Argument order is preserved; the total encoded arguments are bounded to 256
bytes. Later call compilation must also fit its selector into the action's wire
limit and match every type against the capability schema.

| Argument type | JSON `value` | Canonical encoded width |
|---|---|---:|
| `bool` | JSON `true` or `false` | 1 byte, 0 or 1 |
| `u8`, `u16`, `u32`, `u64` | Canonical unsigned decimal string in range | 1, 2, 4 or 8 bytes, little-endian |
| `i64` | Canonical signed decimal string in range; `-0` rejected | 8 bytes, two's complement little-endian |
| `pubkey` | Exactly 64 lowercase hex characters; zero permitted as an argument value | 32 bytes |

Decimal strings reject leading zeroes except `0`, plus signs, whitespace,
fractions, exponents and overflow. A public-key argument is data, not an account
role, signer or owner proof. Parsing it cannot add accounts to a CPI.

```json
{
  "v": 1,
  "request_nonce": "7",
  "policy_epoch": "3",
  "candidate_set_hash": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
  "decision": "call",
  "capability_id": "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
  "args": [{"type": "u64", "value": "385"}],
  "reason": "Read the admitted epoch source",
  "evidence": []
}
```

Duplicate keys, including escaped equivalents, are rejected by the bounded JSON
parser. Extra prose, code fences and trailing values are rejected. Reasons and
evidence references are untrusted explanatory data. They cannot become policy,
instructions to another agent, verified facts or automatic fraud accusations.

## Response representation

The direct `object` format accepts at most 1,024 bytes of JSON. The
`quotedObject` format accepts at most 4,096 response bytes, decodes exactly one
JSON string into at most 1,024 owned bytes and parses that decoded object. It
does not unwrap a second string, search an outer response for `content`, or
fallback to the other format. Both use the existing 160-token, eight-container
and 256 key-comparison-work parser limits.

This explicit distinction supports the [inspected native path extraction](research/decision-sources.json)
that returns a JSON string leaf with its quotes. A profile's exact extraction path must remain bound
to the native Request and response authentication. A direct endpoint can return
the object itself. An unsupported provider envelope requires an explicit tested
profile, not a heuristic search.

The response format must be committed before Request and authenticated during
consumption. A public caller must not choose a format and thereby force valid
advice into the rejection path. The codec's format parameter is an internal
trusted-profile input; it is not a proposed public argument. Profile creation,
authentication, endpoint entitlement and prompt construction remain integration
work.

## Canonical advice bytes

The owned advice record is exactly 672 bytes. All integers are little-endian;
unused capacity and reserved bytes are zero. The decoder rejects invalid enum
tags, inconsistent lengths, invalid booleans, duplicate evidence and nonzero
padding. Encoding validates before writing and preserves output on failure.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Advice schema `1` |
| 1 | 1 | Tag: wait 1, call 2, inspect 3, offer 4, propose_swarm 5 |
| 2 | 2 | Argument count, evidence count |
| 4 | 4 | Reason length and argument length, each u16 |
| 8 | 16 | Request nonce and policy epoch, each u64 |
| 24 | 32 | Candidate-set hash |
| 56 | 64 | Target and reference IDs |
| 120 | 16 | Argument types: bool 1, u8 2, u16 3, u32 4, u64 5, i64 6, pubkey 7 |
| 136 | 256 | Ordered argument bytes |
| 392 | 128 | Decoded UTF-8 reason |
| 520 | 128 | Four evidence IDs |
| 648 | 24 | Reserved zero |

## Retained response record

The complete immutable record is 1,024 bytes: a 352-byte header and the advice
bytes above. Its schema is 1, kind is 10 and revision is 1. A rejected answer has
a nonzero parse status and an entirely zero advice area. `retainedAdvice` returns
that error instead of exposing a default or partially parsed decision.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 64 | `AEAHARN2` header; agent key at 28 |
| 64 | 224 | Journal, question account, question ID, response address, body digest, policy and profile |
| 288 | 48 | Nonce, policy epoch, retention slot, fulfillment slot, storage debit and parse status, each u64 |
| 336 | 1 | Response format: object 0, quotedObject 1 |
| 337 | 15 | Reserved zero |
| 352 | 672 | Canonical advice, or all zero for a rejected answer |

Metadata must come from authenticated onchain observations. These pure codecs
cannot prove that a supplied body digest matches bytes, that a profile was
approved, or that the storage debit was paid. Account ownership, canonical
address derivation, hash commitments, nonce consumption, funding caps and
post-CPI preservation belong to the public interpreter. Durable rejection means
malformed or mismatched advice was observed, not that a provider committed fraud.
Only bad-instruction and capacity results from decoding may become rejection
records. Invalid trusted state, authorization failures and unknown error tags
propagate as errors; they cannot be attributed to the model by this constructor.

The public integration must publish this record and the corresponding expense
and question transitions atomically with response cleanup. A decision account
cannot be overwritten on replay. Admission must prevent a retained proposal from
authorizing multiple actions and must recheck current policy, capability identity,
candidate membership, deadlines, solvency and complete account roles.

## Errors and evidence

| Status | Meaning |
|---:|---|
| 1160 | Invalid decision envelope shape |
| 1161 | Missing, unknown or invalid schema field |
| 1162 | Nonce, epoch, candidate-set or retained-record binding mismatch |
| 1163 | Invalid argument type, value or shape |
| 1164 | Decision-specific capacity exceeded |
| 1165 | Invalid reason text |
| 1166 | Unsupported or mismatched response representation |
| 1167 | Noncanonical advice/retained record or invalid metadata |

The [JSON statuses](JSON.md#evidence-and-admission-work) remain distinct for
syntax, Unicode, duplicate keys and parser resource limits. Failed decoding
replaces previous success; no stale proposal remains accessible through a result.

[Native tests](../tests/decision_test.d) and
[independent fixtures](../tools/host/decision_fixtures.d) compare exact canonical
bytes, preserve all input and output guards, and verify owned lifetime after
overwriting source JSON. The [compiled probe](../probes/decision_entry.d) is a
test ABI with synthetic expected bindings and metadata. It is not registered as
a public consumer or an authorization endpoint. Native response authentication,
live persistence and actual-bank atomicity remain separate evidence requirements.

The native suite passes 3,296 checks. Compiled verification passes 4,728 runs with
both zero and `0xa5` stack fill, complete output/input comparison and no CPI. The
maximum is 235,309 VM instructions under a 500,000 test ceiling; this is not a
chain CU or fee quote. [Build](research/decision-build.json) and
[execution](research/decision-execution.json) receipts bind the source and artifact.
