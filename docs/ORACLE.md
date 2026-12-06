# Oracle response authentication

The [D response reader](../source/aea/oracle_response.d) authenticates a polled
HTTP-oracle account against an expected request and separates usable transport
results from partial, failed, expired and stale observations. It does not submit
requests, buy inference, authenticate a provider's model, parse a decision or
authorize an action. The expected request must eventually come from the harness's
authenticated pending-intent account, with the observation slot read from Clock.
That durable integration remains required.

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

[Native tests](../tests/oracle_test.d) perform 21,581 checks. The
[compiled test receipt](research/oracle-execution.json) records 682 executions
under both stack fills, with a maximum of 52,635 VM instructions against the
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

Next integration requires a policy-bound request intent and monotone nonce,
bounded account-backed question construction, capped oracle-purse funding,
Request CPI with exact postconditions, durable consumption exactly once, typed
decision parsing and Close/refund reconciliation. Pending expiry cannot be sent
through the oracle's current CPI interface: cleanup needs an explicitly tracked
external Expire transaction before Close. Refunds and retained rent must be
accounted separately from earned revenue. Model advice can only propose actions
that independently pass capability, policy, solvency and semantic checks.
