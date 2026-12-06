# Owned model advice and retained evidence

The [D decision decoder](../source/aea/decision.d) turns a bounded model answer
into owned typed values. It uses `Result!Decision`, explicit variant matching and
pure, allocation-free readers. A successful parse is a proposal, not permission
to spend, sign, invoke a program or establish a claim about the world.

The [canonical advice codec](../source/aea/decision_codec.d) and
[retained record codec](../source/aea/decision_record.d) preserve those values
independently of response storage. Invalid answers can instead produce immutable
rejection evidence with no accessible advice. `consume_infer` authenticates a ready
native response, provisions the canonical decision account, retains the answer or
its parse rejection, closes the response and settles the exact expenses. The
controller commits the response format and storage cap when preparing the request.
[`admit_decision`](DECISION_CHOICES.md) supports explicitly delegated selection
among committed exact readonly calls. Autonomous provider selection, semantic
verification and economic admission for paid actions remain separate work.
`cleanup_infer` continues to reject ready responses; it cannot discard timely advice.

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
    Record --> Close["Close response, drain purse and settle expenses atomically"]
    Close --> Archive["Separate permissionless archive"]
    Owned -. Explicit delegated menu .-> Policy["Current capability, policy, code and one-time sequence checks"]
    Policy --> Action["New bounded action plan"]
```

## Public consumption and custody

`consume_infer` uses wallet opcode `09` or its eight-byte FNV name selector. The
wallet wire is 28 bytes: opcode, version `1`, payload length `24`, and three
little-endian u64 revisions for Core, Action journal and Question. No instruction
field supplies a parser, response body, timestamp, expense or funding limit.

| Position | Account | Required privilege |
|---|---|---|
| 0 | Core | Writable |
| 1 | Action | Writable |
| 2 | Question | Writable |
| 3 | Canonical treasury | Writable, empty System account |
| 4 | Canonical oracle purse | Writable, empty System account |
| 5 | Reconciled receipt page | Readonly |
| 6 | Native response | Writable, native oracle owner |
| 7 | Fresh decision PDA | Writable, empty System account |

All eight accounts are distinct, nonexecutable and nonsigners. Only the treasury,
decision and purse PDAs sign their respective internal operations. The decision
address derives from `aea-h2-decision`, the Core key, the action sequence as eight
little-endian bytes, and the canonical bump under this harness program.

The interpreter reads Clock and Rent, authenticates the action snapshot and
question commitments, then verifies the native response identity, request,
fulfillment and received-body hash. Only a ready response at or before the
inclusive action deadline can be consumed. Pending, failed, expired and stale
responses do not become decision records through this endpoint. Failed/expired/
stale recovery uses `cleanup_infer`; pending expiry needs the native Expire path.

The decision account holds 1,024 bytes. Its treasury debit is the rent-exempt
minimum minus any existing prefunding, floored at zero. That actual debit must
fit the controller-committed decision storage cap and preserve the treasury's
reserve floor. Provisioning uses System Transfer only when needed, then Allocate
and Assign. Prefunding is donated capital, never revenue. A zero storage cap
requires sufficient prefunding; a changed rent rate cannot enlarge the cap.

```mermaid
sequenceDiagram
    participant R as Any relayer
    participant H as Harness
    participant S as System program
    participant O as Native oracle
    participant D as Decision PDA
    R->>H: consume_infer(revisions, eight accounts)
    H->>H: Authenticate commitments, Clock and native response
    H->>H: Decode committed format into owned advice or rejection
    H->>S: Fund shortfall, Allocate 1024, Assign
    H->>H: Verify funding and protected account postconditions
    H->>O: Close with purse PDA signer
    O-->>H: Exact response refund to purse
    H->>S: Transfer entire purse to treasury
    H->>H: Verify release, costs and state transition
    H->>D: Publish immutable advice or rejection record
    H->>H: Publish Closed question and terminal Core/Action
```

No decision or terminal account state is published until every fallible operation
has succeeded. The decision allocation stays zero during CPIs. Failure after a CPI
returns an error and requires runtime transaction rollback; the local VM tests
expose intermediate effects and cannot prove bank rollback. Closing can erase the
response body because the decision has already been copied into owned staging
storage. The stored body hash remains evidence of the authenticated bytes.

The Action's completion commitment is SHA-256 over three slices: an 80-byte prefix
(`AEA-H2-CONSUME1` padded to 16 bytes, program key, decision key), the ordinary
32-byte terminal-question hash, and the exact 1,024-byte decision record. Settlement
charges question storage, native registry top-up, oracle fee and actual decision
storage debit. Refunds and purse donations never count as earnings. Paused agents
can finish this cost-only operation without authorizing a new action.

The decision record is immutable. Repeating consumption fails on the occupied
record or terminal question, even with refreshed revision arguments. Archiving
the Action is a separate transaction. Retaining a `call`, `offer` or swarm proposal
does not execute it: subsequent admission must recheck current policy, executable
identity, capability membership, economics and authority, and prevent reuse.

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
input loaded from the authenticated question. Autonomous profile creation and
selection, endpoint entitlement and prompt construction remain integration work.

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
bytes above. Its schema is 2, kind is 10 and revision is 1. A rejected answer has
a nonzero parse status and an entirely zero advice area. `retainedAdvice` returns
that error instead of exposing a default or partially parsed decision.
Earlier retained-record schemas reject. The question, preparation wire and
retained-record format changes are predeployment changes, not a live migration.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 64 | `AEAHARN2` header; agent key at 28 |
| 64 | 224 | Journal, question account, question ID, response address, body digest, policy and profile |
| 288 | 48 | Nonce, policy epoch, retention slot, fulfillment slot, storage debit and parse status, each u64 |
| 336 | 1 | Response format: object 0, quotedObject 1 |
| 337 | 1 | Delegation permission: none 0, exact readonly choice 1 |
| 338 | 14 | Reserved zero |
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
| 1168 | Decision commitment hashing failure |
| 1169 | Response/question is not eligible for decision consumption |
| 1170 | Consumption is outside the admitted time or phase |
| 1171 | Decision funding or settlement exceeds its budget |

The [JSON statuses](JSON.md#evidence-and-admission-work) remain distinct for
syntax, Unicode, duplicate keys and parser resource limits. Failed decoding
replaces previous success; no stale proposal remains accessible through a result.

[Native tests](../tests/decision_test.d) and
[independent fixtures](../tools/host/decision_fixtures.d) compare exact canonical
bytes, preserve all input and output guards, and verify owned lifetime after
overwriting source JSON. The [compiled probe](../probes/decision_entry.d) is a
test ABI with synthetic expected bindings and metadata. It is not registered as
a public consumer or an authorization endpoint. The public lifecycle is exercised
separately through `consume_infer`; live persistence and actual-bank atomicity
remain separate evidence requirements.

The native suite passes 3,296 checks. Compiled verification passes 4,728 runs with
both zero and `0xa5` stack fill, complete output/input comparison and no CPI. The
maximum is 235,321 VM instructions under a 500,000 test ceiling; this is not a
chain CU or fee quote. [Build](research/decision-build.json) and
[execution](research/decision-execution.json) receipts bind the source and artifact.

The [public consumption receipt](research/oracle-consume-execution.json) records
7,888 compiled-harness checks using 20 actual preparation/submission pairs and
independently modeled native fulfillment. It includes 1,776 archives and rejected
fresh-revision replays, both selector forms and stack fills, all five modes,
all five proposal kinds, malformed answers, prefunding, exact and insufficient
storage caps, reserve-floor boundaries, counter exhaustion and failures at all
68 observed hash positions and five CPI positions. Every success and failure
compares the full loader envelope, including intermediate CPI effects on failure.

Sixteen maximum-answer cases combine a full five-receipt history with 1,024
decoded bytes, sixteen arguments or 224 owned argument bytes, and, for the quoted
profile, 4,096 outer bytes with extensive Unicode escapes. The observed maximum
is 1,068,468 VM instructions under a dedicated 1,250,000 test ceiling. Existing
request-submission and cleanup ceilings remain 500,000 and 750,000 respectively.
These limits are test interpreter budgets, not actual chain CU measurements.
[Independent offline PDA vectors](research/decision-pdas.json) bind sequences
one and six. Native fulfillment, System execution and bank rollback still need
actual-runtime verification.
