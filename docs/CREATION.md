# Funded agent creation

`CreateAgent` creates five canonically derived accounts through the System
program, initializes an agent paused, and binds its administrative signer. The
[pure handler](../source/aea/creation_policy.d) calculates a bounded funding plan;
the [interpreter](../source/aea/creation.d) alone invokes syscalls and writes account
bytes. It is part of `build/sbf/harness.so`.

On a local Agave validator, signed wallet and separate-admin transactions funded
the five PDAs, wrote the paused Core and paid the observed rent. A failing
instruction after creation rolled back all five accounts. The target Slonana
bank and multisig controller invocation still require verification.

## Authority and addresses

Clients supply five distinct PDAs, the administrative signer, an independent
funding signer when needed, and the readonly System program as the last
account. The runtime authenticates the signer privileges.

| Position | Role | Required initial state |
|---:|---|---|
| 0 | AgentCore | Canonical PDA; writable, System-owned, empty data |
| 1 | Action journal | Canonical PDA; writable, System-owned, empty data |
| 2 | Receipt page zero | Canonical PDA; writable, System-owned, empty data |
| 3 | Treasury | Canonical PDA; writable, System-owned, empty data |
| 4 | Discovery | Canonical PDA; writable, System-owned, empty data |
| 5 | Origin/admin | Signer, writable System-owned empty-data payer when it funds creation |
| 6 | Optional separate payer | Signer, writable, System-owned, empty data |
| Last (6 or 7) | System program | Fixed all-zero public key, readonly, nonsigner. Its owner and executable flag are not read |

With a separate payer, the origin may be a program-owned controller PDA, including
one with its own state. A multisig controller can sign through CPI while a
separate wallet funds creation. The harness checks the controller signature, not
its member list or threshold. A selected controller's quorum, delay and upgrade
behavior still require the [multisig integration proof](MULTISIG.md).

```mermaid
flowchart TB
    Members["Multisig members"] --> Controller["Controller executes approved instruction"]
    Controller -- "PDA signer" --> Origin["Origin and bound admin"]
    Wallet["Separate funding signer"] --> Payer["Capped payer debit"]
    Origin --> Create["CreateAgent"]
    Payer --> Create
    Create --> Core["Paused agent core"]
    Core --> Journal["Empty journal"]
    Core --> Page["Empty receipt page"]
    Core --> Treasury["System-owned treasury"]
    Core --> Discovery["Funded discovery cursor and candidate queue"]
```

All seeds are raw bytes. Nonce and page number are eight-byte little-endian
integers. `sol_try_find_program_address` supplies the canonical bump, which is
appended as the final one-byte signing seed. The supplied account key must equal
the returned address. Noncanonical bumps are not accepted as alternative identities.

| Account | Seeds before bump |
|---|---|
| Core | UTF-8 `aea-h2-agent`, origin key (32), creation nonce (LE64) |
| Journal | UTF-8 `aea-h2-action`, Core key (32) |
| Page zero | UTF-8 `aea-h2-log`, Core key (32), zero (LE64) |
| Treasury | UTF-8 `aea-h2-vault`, Core key (32) |
| Discovery | UTF-8 `aea-h2-discovery`, Core key (32) |

The origin is immutable in this address scheme. Future administrative rotation
must change authority without deriving a new identity. The present profile has
no rotation instruction. Repeating creation for an initialized identity rejects
before CPI; it cannot clear history or replace the admin.

## Wire format

The version-2 instruction is exactly **116 bytes**. Creation has no expected
revision fields because all records must be unallocated. Version 1 and its old
account list reject; there is no automatic migration of previously initialized
profiles.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Opcode `00` |
| 1 | 1 | ABI version `02` |
| 2 | 2 | Payload length 112, LE16 |
| 4 | 8 | Creation nonce |
| 12 | 8 | Minimum treasury balance after creation |
| 20 | 8 | Maximum total payer debit for this instruction |
| 28 | 8 | Treasury reserve floor |
| 36 | 8 | Per-action cap |
| 44 | 8 | Expense-window cap |
| 52 | 8 | Window duration in slots |
| 60 | 8 | Last admission slot |
| 68 | 8 | Mandate end slot |
| 76 | 32 | Admitted registry index key, nonzero |
| 108 | 8 | Discovery interval in slots, positive and addable to the current slot |

All eight-byte fields are LE64. Policy geometry follows [Core validation](STATE.md).
Creation after the last admission slot rejects. The window starts at the observed
runtime Clock slot, not a caller-provided timestamp. The initial policy commitment
is SHA-256 of the following exact bytes:

```text
"AEA-H2-HOTPOL1" padded with two zero bytes to 16 bytes
| agent_key (32)
| six policy fields from instruction offsets 28 through 75 (48)
```

This commitment covers the implemented hot policy. It is not a commitment to all
future goal, custody or service-policy fields in the full specification.
The discovery source/cadence are stored in their own revisioned account. The
runtime owner and index shape are checked on every public scan; creation authorizes
the exact source key without claiming that its listings control executable code.

## Rent and capped funding

Rent is read through `sol_get_rent_sysvar`. The supported profile requires the
exemption threshold to have the exact IEEE-754 encoding for `2.0`. It reads the
lamports-per-byte-year rate from the runtime rather than hardcoding today's rate.
The integer calculation is `(data_length + 128) × rate × 2`, with the yearly
product bounded by `2^53` so it agrees exactly with the runtime's floating-point
calculation in this profile. Unsupported thresholds or rates reject before CPI.
The [Slonana account documentation](https://slonana.com/docs/accounts) describes
rent; the [program interface](https://slonana.com/docs/programs) describes sysvars
and System-program invocation.

| Account | Data bytes | Required balance |
|---|---:|---|
| Core | 352 | Runtime rent minimum |
| Full action record | 1,440 | Runtime rent minimum |
| Receipt page | 9,136 | Runtime rent minimum |
| Treasury | 0 | Requested target, positive and at least reserve floor |
| Discovery | 512 | Runtime rent minimum |

Reserve floor must cover the empty treasury's rent. Each top-up is only the
positive difference between the target and existing balance. Excess prefunding
is preserved; creation neither refunds it nor treats it as earned revenue.
All top-ups are summed with overflow checks before invoking System. The sum must
fit both the caller's debit cap and the observed payer balance. A debited payer
must either end at zero or retain the empty-account rent minimum. Transaction
fees are outside this CPI debit cap and require separate payer budgeting.

## Effect interpretation and failure

```mermaid
sequenceDiagram
    participant E as Entry boundary
    participant H as Pure creation handler
    participant I as Effect interpreter
    participant S as System program
    participant B as Transaction bank
    E->>E: Authenticate roles, Clock, Rent and canonical addresses
    E->>H: Blank state and authenticated observations
    H-->>I: Four ordered provisionAccount effects and paused state
    I->>I: Stage encoded core, journal and page header
    loop Four account roles
        opt Balance below target
            I->>S: Transfer missing balance from payer
            S-->>I: Status and refreshed account observations
        end
        opt Core, journal or receipt page
            I->>S: Allocate exact size with PDA signature
            S-->>I: Status and refreshed observations
            I->>S: Assign invoking program owner with PDA signature
            S-->>I: Status and refreshed observations
        end
        I->>I: Verify balances, lengths, owners and payer after every CPI
    end
    alt Every CPI and postcondition succeeds
        I->>I: Require zero data and write staged records
        I-->>B: Success
    else Any failure
        I-->>B: Nonzero error; transaction rollback required
    end
```

Creation uses Transfer → Allocate → Assign so prefunded addresses remain usable.
The treasury remains System-owned and empty. There are at most thirteen System CPIs;
a fully prefunded creation needs eight. Agave resolves the invoked System
program from the caller's account list. Both MCP descriptors include it. The
decoder also accepts the older frames on runtimes that resolve native
targets implicitly. Each signed Allocate/Assign checks the PDA through the
bounded [CPI adapter](CPI.md).

Account offsets are captured before CPI. Resizing refreshes lengths at those
original positions rather than reparsing the envelope using changed lengths.
Subsequent transactions receive freshly serialized envelopes. Compiled fixtures
cover that reload followed by an authenticated resume.

No header is written until provisioning succeeds and all new record data is
zero. Failures propagate to the entrypoint. A failed later CPI can leave earlier
CPI effects visible inside the test interpreter; only the actual bank can roll
them back. These tests deliberately retain and check those partial postimages.
Returning success, ignoring an error, or attempting compensating transfers would
break this contract.

Initial Core/Journal revisions and policy epoch are one. Next sequence is one;
archived sequence, active action, reservations, spending and earnings are zero.
All six complete-record receipt slots are available. The action account contains
a kind-4 header, idle lifecycle metadata and a zero snapshot; the kind-5 receipt
page contains an empty header and six zero slots. Both are schema 1. The treasury balance is contributed
capital, with no automatic claim to shares or returns. Activation requires a
separate authenticated pause/resume command. Paid execution remains unsupported.
Discovery starts at revision/generation one, with an empty queue and cursor,
zero lifetime counters, and its first scan due at the creation slot. Public scans
still require an active or conserving core. See the [discovery account and ABI](REGISTRY.md#durable-discovery-account).

| Status | Meaning |
|---:|---|
| 640 | Malformed creation instruction or policy |
| 641 | Invalid account role or nonblank state |
| 642 | Missing origin or payer authority |
| 643 | Unsupported rent profile or invalid payer remainder |
| 644 | Canonical address derivation failure or mismatch |
| 645 | Funding, reserve, deadline or debit-cap rejection |
| 646 | Invalid effect plan or unexpected System postimage |
| 647 | Failed Clock, Rent or policy-hash observation |

Loader, state and CPI errors retain their existing ranges. A nonzero result never
means partial success.

## Evidence and remaining gates

[Pure tests](../tests/creation_test.d) cover prefunding, caps, payer balances,
checked rent arithmetic and reset rejection. [Compiled fixtures](../tools/host/creation_fixtures.d)
build expected bytes independently of production code. Their runner checks every
System instruction, seed, C account-info pointer, refreshed length, signer flag,
status and complete postimage under zero and `0xa5` stack fill. Cases include
wallet and controller origins, prefunding, replay, fresh reload, malformed input,
invalid policy, dirty allocation, overflow, syscall failures and failure at each
of the thirteen CPI positions.

[PDA vectors](research/creation-pdas.json) were derived independently using the
installed Slonana CLI without a wallet or network request. The receipt identifies
the executable digest and reports its development-binary status. These vectors
validate the fixture addresses; they do not establish that an actual bank accepted
a harness-signed CPI. [Execution evidence](research/creation-execution.json) and
[the harness build](research/harness-build.json) bind results to source hashes.
The [discovery PDA vector](research/discovery-pda.json) identifies its own offline
CLI build and seeds. No wallet or network access is used by either derivation.

The current suite has 294 pure checks and 316 compiled executions, including
wallet/agent selectors and the separate controller/payer MCP form. The largest
creation run uses 394,077 D-VM instructions under a separate 1,000,000-instruction
ceiling for this one-time operation. This does not establish a chain CU budget
or fit within a timer callback's limits.

`make test-harness-bank` exercises both funding forms, full transaction rollback
and replay on a fresh validator with public test keys. Its separate-admin case
uses a second transaction signer. In that run, wallet creation used 435,282 CU
and separate-admin creation used 457,712 CU, including the compute-budget
instruction. Clients must request enough compute for the complete transaction.
Simulate the exact accounts and instruction mix before submission.
[Signed creation transactions](research/harness-creation-local-bank.json)

A real quorum-approved controller CPI,
prefunding races and target-network compute limits remain release gates.
