# Oracle transport and response authentication

The [D response reader](../source/aea/oracle_response.d) authenticates a polled
HTTP-oracle account against an expected request and separates usable transport
results from partial, failed, expired and stale observations. It does not submit
requests, buy inference, authenticate a provider's model, parse a decision or
authorize an action. The expected request must eventually come from the harness's
authenticated pending-intent account, with the observation slot read from Clock.
That durable integration remains required.

The separate [Request CPI adapter](../source/aea/oracle_request.d) implements
capped funding and exact postconditions around the native oracle. It accepts an
internal permission supplied by its enclosing interpreter; it is not a public
spending instruction and does not yet persist a question or reserve Core budget.
The [Close adapter](../source/aea/oracle_close.d) authenticates terminal evidence
before releasing response storage and checks the exact returned balance. Both
adapters still need the enclosing durable lifecycle.

The wire layout and native state transitions are pinned to the oracle header and
program in the [protocol source manifest](research/m0-protocol-sources.json).
The [Slonana agent documentation](https://slonana.com/docs/onchain-agents)
describes the network oracle. The built-in program identity is
`5sqM9xBXoJ2S6gEs3dpb3AW9wromwxo4MAwZDrj1cpjU`.

```mermaid
flowchart TD
    Intent["Expected committed request and current Clock"] --> Bind
    Account["Canonical oracle account"] --> Bind
    Bind["Owner, payer and nonce-derived address"] --> Request
    Request["Exact request strings, fee, limits and slots"] --> State
    State{"Oracle state"} -->|Pending| Wait["Wait or request external expiry"]
    State -->|Expired| Cleanup["Retain outcome; cleanup remains due"]
    State -->|Fulfilled| Hash["Complete body and SHA-256 match"]
    State -->|Delivered or malformed| Reject["Reject this observation"]
    Hash --> Classify{"Deadline, outcome and HTTP status"}
    Classify -->|Timely, outcome 0, HTTP 2xx| Ready["Bounded body available to parser"]
    Classify -->|HTTP or transport failure| Failed["Failure evidence; no planning bytes"]
    Classify -->|Past consumption deadline| Stale["Stale evidence; no planning bytes"]
    Ready --> Next["Pending: typed decision, economic admission and action"]
```

## Input and authority boundary

`OracleExpectation` carries the original `OracleRequest`, payer, exact creation
slot, current observation slot and local consumption deadline. The request includes
nonce, method, URL, POST body, JSON path, response bound, expiry interval and fee.
The reader validates the request's wire limits, rejects callbacks and zero payers,
checks expiry addition for overflow, and requires creation no later than either
the observation slot or consumption deadline.

The response role must be a canonical, nonsigner, nonexecutable account.
A duplicate alias cannot become the response role. Its owner must match the pinned
built-in oracle program. Its key must equal:

```text
SHA256("slonana-http-oracle-v1" || payer[32] || nonce_LE64)
```

The domain is exactly 22 bytes, without padding or a terminating NUL. This is the
oracle's address rule; it uses neither PDA bumps nor the harness's PDA domains.
An account owned by the oracle with a different payer/nonce address is insufficient.
The nonce is absent from the account header and is authenticated through this key.

Both readonly and writable response roles are supported. Timer callbacks supply
their named accounts as writable; this reader still performs no writes or CPI.
The enclosing interpreter must authenticate its own mutable state and keep the
observation and its consumption within the same uninterrupted execution boundary.

All request strings are compared byte for byte. The response cannot select a
different provider URL, POST body or extraction path. Fee, response capacity,
creation slot and expiry interval must also match. Both expected and recorded
callback keys must be zero. A higher-level question identifier, policy epoch,
candidate-set commitment and monotone nonce remain the pending-intent layer's
responsibility; this reader cannot manufacture them from a response.

## Record layout

All numbers are little-endian. The fixed header occupies 178 bytes.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Version, exactly 1 |
| 1 | 1 | State: pending 1, fulfilled 2, delivered 3, expired 4 |
| 2 | 1 | Method: GET 0 or POST 1 |
| 3 | 1 | Oracle outcome, 0–6 |
| 4 | 2 | HTTP status |
| 6 | 32 | Payer |
| 38 | 32 | Callback program, zero for this profile |
| 70 | 32 | Fulfiller |
| 102 | 8 | Creation slot |
| 110 | 8 | Expiry slot |
| 118 | 8 | Fulfillment slot |
| 126 | 8 | Requested oracle fee |
| 134 | 4 | Response capacity |
| 138 | 4 | Received bytes |
| 142 | 4 | Declared total body bytes |
| 146 | 32 | SHA-256 of the complete response body |
| 178 | Variable | Three `u16 length + bytes` fields: URL, POST body, path |
| After strings | Capacity | Received bytes followed by unused zero capacity |

The exact account length is `184 + URL length + POST length + path length +
response capacity`, at most 21,240 bytes. Response capacity is 1–16,384; URL, POST
and path retain the [request codec](PROTOCOL.md#oracle-instructions) limits. Extra
or missing allocation bytes fail. Received must not exceed total, and total must
not exceed capacity. Unused capacity must be zero, as initialized and preserved by
the pinned runtime; a future runtime that changes this invariant needs a new
compatibility review.

## Observations

| Disposition | Required evidence | Planning body |
|---|---|---|
| `pending` | Canonical fresh/partial pending record; current slot at or before expiry | None |
| `needsExpiry` | Same pending record; current slot strictly after expiry | None |
| `ready` | Fulfilled, complete, valid body hash, nonzero fulfiller, timely local consumption, outcome 0 and HTTP 200–299 | Borrowed received bytes |
| `failed` | Same authenticated completion, but nonzero outcome or HTTP outside 200–299 | None |
| `expired` | Canonical pending/partial metadata retained by the runtime's Expire; current slot strictly after expiry | None |
| `stale` | Authenticated completion observed after the local consumption deadline | None |

Fresh pending records have zero fulfillment metadata, received/total lengths,
outcome, HTTP status, fulfiller and body hash. A partial pending record has a
nonzero fulfiller and `0 < received < total`; its committed full-body hash cannot
yet authenticate the received prefix. Expiry preserves this distinction. Partial
bytes are never returned as planning input. Delivered is rejected because it
requires a callback, outside this polling profile.

Fulfillment may occur at creation or expiry, inclusively, and must not occur in
the future relative to observation. Received and total must match. SHA-256 covers
exactly the complete body, without a domain prefix. Failed and stale completions
also require this hash check: failure status cannot bypass evidence validation.
The local consumption deadline is inclusive and independent of the oracle's
fulfillment expiry; policy may allow later consumption of a timely fulfillment.

An empty successful body is transport-ready but still has to pass the later typed
decision parser. HTTP 402 is a failed observation, never proof of payment or
authorization. Oracle outcome 0 and HTTP 2xx do not establish inference quality,
model identity, truthful claims or economic value.

## Errors and memory lifetime

| Code | Meaning |
|---:|---|
| `960` | Malformed record, envelope or impossible state shape |
| `961` | Wrong response role, owner or derived address |
| `962` | Invalid expected request or recorded request mismatch |
| `963` | Invalid slot chronology or overflowing expiry |
| `964` | Address/body SHA syscall failure |
| `965` | Complete body differs from its committed digest |

`observeOracle` returns `Result!OracleObservation`. Errors clear any previously
successful result. It never mutates the input, writes accounts or invokes another
program. A ready body's slice borrows the input; consume it before CPI or backing
storage mutation. The expected strings have the same lifetime requirement. The
hash syscall uses staged output so a failed syscall cannot leak partial hashes.

## Evidence and integration work

### Native Request transport

`requestOracle` accepts an authenticated `AccountLayout` and an internal
`OracleRequestPermit`: exact request bytes, purse PDA signer seeds, registry and
response roles, current slot, supported rent rate, maximum debit and minimum purse
balance. Public instruction bytes cannot supply that permission without the
enclosing policy, budget, durable-intent and Clock checks.

```mermaid
flowchart TD
    Intent["Pending integration: committed question and reserved budget"] --> Permit
    Permit["Internal Request permission"] --> Quote
    Quote["Bind purse, registry and fresh response; compute exact funding"] --> Cap
    Cap{"Debit and remaining balance within permission?"}
    Cap -->|No| Refuse["Reject before CPI"]
    Cap -->|Yes| Capture["Commit request, old registry entries and protected accounts"]
    Capture --> CPI["Native Request: purse signer; registry and response writable"]
    CPI --> Refresh["Refresh account views at original allocation offsets"]
    Refresh --> Verify["Exact balances, registry append and fresh pending response"]
    Verify -->|Mismatch or hash failure| Abort["Propagate transaction error"]
    Verify -->|Match| Receipt["Funding receipt for durable pending-state commit"]
```

The purse must be an empty System-owned PDA of the calling program. The bounded
CPI bridge verifies its supplied seeds through the address syscall before signing.
The native target and registry identities are pinned. All three roles must be
distinct canonical writable nonsigner/nonexecutable accounts. Only the purse
receives signer privilege in the inner instruction. The adapter passes no
additional account metas to the oracle.

The response address is derived from the purse and request nonce and must be an
empty, zero-balance System account. Prefunding that predictable address blocks
this request; the native oracle does not accept a prefunded response. A retained
never-issued question can use [deadline-qualified abandonment](ORACLE_INTENTS.md#never-issued-question-recovery)
and archival without reusing its nonce. Automatic bounded retry remains pending.
The registry may be a
fresh zero-balance System account or an oracle-owned canonical `u32 count +
count*32 keys` record. It must have fewer than 1,024 entries and cannot already
contain the proposed response key.

Address scanning stops at the first differing public byte and permits at most
1,280 byte comparisons across the registry. Long shared prefixes can therefore
produce a capacity rejection even below 1,024 entries. Rejection happens before
CPI; a partial scan never establishes absence. This bounds local work while
supporting a full 1,023-entry registry of ordinary response addresses.

The readonly quote returns an opaque absence proof over the exact response key,
registry key and registry bytes. Public submission can reuse it after funding:
the Request adapter rehashes those bytes instead of scanning again. Roles,
ownership, count, current balances, rent and debit limits are still validated at
execution. The proof cannot authorize spending or replace the admitted question.

Funding is computed before CPI:

```text
response funding = response rent + oracle fee
registry top-up  = max(0, rent for appended registry - current registry balance)
total debit      = response funding + registry top-up
remaining purse  = current purse balance - total debit
```

All additions and subtractions are checked. Total debit cannot exceed the
permission's cap. Remaining purse balance must cover both the explicit floor
and System-account rent. The supported rent profile has threshold 2.0 and a
positive yearly rate whose multiplication is exactly representable by the native
calculation. The interpreter must bind the rate to the supported runtime profile;
an incorrect quote cannot succeed merely because it is under the cap, since exact
post-CPI balances are checked too.

Response allocation is additionally limited to the fresh account's 10,240-byte
CPI growth reserve. The larger 16,384-byte response format remains readable, but
requests that would require greater growth reject before CPI. The registry grows
by 32 bytes, retaining all old entries in their original order and appending only
the bound response key. The adapter hashes the old prefix before and after CPI,
checks the new count and exact owner/balance/length, and verifies that every
nonparticipating account's metadata and data stayed unchanged. The generic bridge
includes their AccountInfos, so these postconditions remain explicit even though
they are absent from the oracle's requested metas.

After successful invocation, the adapter uses the original captured allocation
layout to refresh views. Re-decoding the initial loader serialization after an
account grows would use incorrect offsets. The response reader accepts this
authenticated refreshed frame, verifies the exact expected request, and requires
a fresh pending response with no received bytes. Request bytes are also rehashed
after CPI before any borrowed fields are used as expectations.

The returned receipt distinguishes the fee, response rent, registry top-up, total
debit and remaining purse balance. Funding an escrowed fee is not proof that the
fee was earned by a validator. Response rent is locked capital; shared-registry
rent does not return through response Close. Neither refunds nor purse donations
are service revenue. The enclosing lifecycle must persist this receipt atomically
and later reconcile fulfillment, expiry and Close.

Any error after CPI must propagate from the enclosing transaction. The adapter
does not attempt local rollback or let a caller report success after failed
postconditions. Actual bank rollback remains a deployment gate.

| Code | Request transport failure |
|---:|---|
| `980` | Malformed envelope, request, registry length or overflowing expiry |
| `981` | Wrong account identity, ownership, privilege or occupied response |
| `982` | Full registry or response beyond the fresh CPI growth reserve |
| `983` | Unsupported rent quote |
| `984` | Arithmetic overflow, exceeded debit cap or insufficient remaining purse |
| `985` | Pre-CPI commitment syscall failure |
| `986` | Post-CPI account, request, funding or response mismatch, including failed verification syscalls |

The bounded bridge also propagates its own PDA derivation, invocation and refresh
errors. Every failure clears the successful receipt alternative. A postcondition
failure is a transaction failure, not an observed successful purchase.

### Native Close transport

`closeOracle` takes an authenticated original account layout and an internal
`OracleClosePermit`. Its expected request and observation slot must come from
committed intent and Clock, just as for consumption. The purse is a writable,
nonsigner, empty System-owned PDA matching the expected payer; the response is a
distinct writable, nonsigner account. The response reader verifies its pinned
owner, derived address, exact request, state, chronology and complete-body digest
before any CPI.

```mermaid
flowchart TD
    Intent["Authenticated pending intent and Clock"] --> Read["Verify exact oracle response"]
    Read --> State{"Transport disposition"}
    State -->|Pending or needs expiry| Wait["No Close; external Expire remains due"]
    State -->|Ready, failed, stale or expired| Evidence["Own terminal evidence; retain decision before Close"]
    Evidence --> Quote["Read exact refundable balance; reject purse overflow"]
    Quote --> Pin["Hash instruction and every protected account"]
    Pin --> Close["Native Close: purse signer and response writable"]
    Close --> Check["Exact purse credit; response balance and length zero; protected bytes unchanged"]
    Check --> Receipt["Owned evidence and capital refund receipt"]
    Receipt --> Ledger["Authenticated lifecycle: drain purse, reconcile cost and release reservation once"]
```

Ready, failed, stale and expired responses may be closed. A late response may be
unusable for planning while its rent is still recoverable. Pending and partial
pending records cannot be closed, even after their deadline: the native program
requires a separate top-level Expire first. Close never substitutes a synthetic
expired record or treats a missed deadline as proof of a refund.

The CPI requests exactly two metas, signs only the bound purse, and sends the
single Close opcode `4` to the pinned native program. It verifies the PDA seeds
through the bounded bridge. No registry mutation is authorized. After refresh at
the original allocation offsets, the purse must remain an empty System account
with exactly its prior balance plus the observed response balance. The response
must retain the oracle owner, have zero lamports and zero data length. The pinned
native implementation leaves ownership until bank reclamation. Bytes beyond the
new zero length are not treated as data and need not be erased by writeback.
Instruction bytes and all nonparticipating canonical accounts must remain intact.

The receipt owns the observation metadata and body digest. Its body slice is
always empty: a caller must parse a decision into owned values before closing
the account that supplied its bytes. Any parse result, terminal outcome and
accounting receipt must commit atomically with cleanup. A refund reports the
actual response balance, including donations; it does not certify that balance
as revenue or as the expected original rent. Close alone does not prove the
fee refund from a previous Expire, drain the purse, release Core reservation or
establish the operation's total net cost.

| Code | Close failure |
|---:|---|
| `1000` | Malformed layout or test-adapter envelope |
| `1001` | Wrong purse, account role or privilege |
| `1002` | Response is still pending, including overdue pending |
| `1003` | Exact refund would overflow the purse |
| `1004` | Protected-state commitment failed before CPI |
| `1005` | Refund, owner, allocation or protected-state postcondition failed |

Reader errors `960`–`965` and bounded CPI bridge errors propagate unchanged.
Post-CPI failures must abort the enclosing transaction; the adapter cannot
perform local rollback. The [ledger's late reconciliation](STATE.md#capital-and-completion)
can record verified expired-action costs without inventing income, but deriving
those costs and authorizing that transition remain the durable interpreter's job.

### Tests and pending integration

[Native tests](../tests/oracle_test.d) perform 21,581 checks. The
[compiled test receipt](research/oracle-execution.json) records 682 executions
under both stack fills, with a maximum of 53,883 VM instructions against the
300,000 ceiling. Together they exercise independent layouts, all state bytes,
exact boundaries, every truncation
of the maximum record, role and request substitution, partial replies, HTTP 402,
hash failures, capacity padding and observation deadlines. The
[SBF test adapter](../probes/oracle_entry.d) obtains expectations from test
instruction bytes and publishes an 88-byte observation summary. This is deliberately
a test ABI; exposing caller-chosen expectations in the production consume path
would defeat the pending-intent binding.

A [captured oracle account](research/oracle-account.json) was read at finalized
slot 118,006,219. Its payer and nonce 1 reproduce the RPC address, and its complete
body reproduces the recorded SHA-256. The fixtures test it at its historical
fulfillment slot and at the capture slot, where it is stale. Reconstructed expected
request fields make this a real-layout compatibility fixture, not evidence that
this harness submitted or authorized the request. No new HTTP request or paid
inference was made to obtain it.

The [build receipt](research/oracle-build.json) pins the D artifact and sources.
Compiled tests use the repository's bounded SBF interpreter and SHA syscall hook;
they do not prove live bank behavior, validator stake verification or chain CU.
The runtime owner supplies the provenance trust boundary. The application does
not independently verify the fulfiller's signature, stake or HTTP transcript.

The [Request build](research/oracle_request-build.json) and
[Request execution receipt](research/oracle_request-execution.json) cover the
separate transport artifact. Its synthetic permission and purse-address hook test
exact C ABI, requested metas, signer seeds, complete postimages, shared registry
funding, failure propagation and refreshed response parsing. They do not prove
canonical harness purse derivation, public admission or durable question storage.
The 124 executions cover both stack fills, exact-cap admission, a registry with
1,023 existing entries, the full 10,240-byte fresh response allocation, a valid
partial response substituted for a fresh one, and each commitment syscall failure.
The maximum is 98,450 VM instructions against a 500,000 test ceiling.

The [Close build](research/oracle_close-build.json) and
[Close execution receipt](research/oracle_close-execution.json) cover 110 executions
under both stack fills. Cases include each terminal disposition, fresh/partial
pending at and after expiry, maximum record size, all nine account slots, zero
refund, donations, exact balance overflow boundaries, malformed roles, invalid
body hashes, each commitment syscall failure and malicious post-CPI account
changes. Erasing all old response bytes during the Close hook leaves the owned
terminal evidence intact. The maximum is 85,077 VM instructions against a 500,000
test ceiling. Synthetic intent and PDA hooks remain explicit; no test receipt
claims live refund settlement or bank rollback.

The [retained question module](ORACLE_INTENTS.md) implements canonical request
storage, commitment authentication, pure lifecycle transitions and expense
classification across reloads. Public preparation binds controller authority,
snapshot, canonical question provisioning and monotone nonce consumption.
Public submission funds the exact canonical purse shortfall and verifies Request
CPI before publishing Pending. Public cleanup closes failed, native-expired or
stale responses, verifies the entire purse transfer to the fixed treasury and
settles costs without crediting returned capital as revenue. Usable advice is
preserved. Public [`consume_infer`](DECISIONS.md#public-consumption-and-custody)
retains ready advice or parse-rejection evidence, funds its canonical record and
settles costs with Close. Repeated consumption is rejected. Autonomous admission
of the resulting proposal remains required.
Pending expiry cannot be sent
through the oracle's current CPI interface: cleanup needs an explicitly tracked
external Expire transaction before Close. Refunds and retained rent must be
accounted separately from earned revenue. Model advice can only propose actions
that independently pass capability, policy, solvency and semantic checks.
