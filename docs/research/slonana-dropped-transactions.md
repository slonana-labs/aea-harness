# Dropped transactions on rpc.slonana.com

Observed 11 and 12 December 2026 against `http://rpc.slonana.com:8899`. The cause is not known.
This is a list of what happened, for whoever runs the node.

## What happens

`sendTransaction` returns a signature. `simulateTransaction` with `sigVerify: true` on the same
bytes succeeds. Then nothing executes: `getSignatureStatuses` (also with
`searchTransactionHistory`) stays `null`, `getTransaction` is `null`, the fee payer's balance does
not change, and no account is written.

## Transactions that never landed

| Signature | Instructions | Blockhash from |
|---|---|---|
| `58S62HXhGqiYnaLcaXEfL9NiptyBg3iKEZp8pr56PLMwosFmzGXAtjvvNMRLCRoYTWvVyjfkXt3Nhz5V56FcHguS` | ComputeBudget limit, then offer | `commitment: confirmed` |
| `5oGULru8SmoD6w89hjPnjs2xpMGUVR4UE7CsEui28rinq2u2pc5nFwMNudJoqXZeB4ksbVtqeiFVfoVWHhpdZCkP` | ComputeBudget limit, then offer | `confirmed` |
| `5e4nMRFtFoKq6bGUQx35H75yy8uaCyeBiwjs97699RbDp9quKwRVizRM8kZYJAzHDFALdVNgQwr51kT4PVbgrkxv` | ComputeBudget limit, then offer | `confirmed` |
| `MxGHrXRsXRGEWVmqW5AG5trBYUa2bpgVhNK73VYrk8MjWszVPWGmVtTe7BnpN6UtiTeWxhSDPLFFu2LZjCeBc4o` | ComputeBudget limit, then offer | default |
| `2thxPuGbYUn6Y5oeeUDiCD3qoYeSoEhhSXpNavjL6bNz2GEKr7c3nAeLQ9PuhoCcn4hh4WWBiHHrDXMmouaT33q` | offer only | default |
| `3zEp2MQuHNtCjCBKCCv8f9pR3Uku4mj26dYm4RbfCuJSGUuJjw2WnRwx4kmjZZf6WNSpes9Z557bgwP8VTEGmSmP` | offer only | default |

All six were sent with the same fee payer, to the same program, `AFDnAhk4QVczvZ9jKZvsAkei66gA2MQwYuDUepSzjszG`.

## Transactions that landed

The same kind of offer, from the same payer, without changing the message layout:

- `4aCExR6xc5iXLHEwzYWVgEcJYwYPw3P6qeDmsNU2WpnEets6JmDvoKnTz72Ydnf2e7P9fB77EGz83QTa6GKm86gY` (built by `slonana program invoke`)
- `3DBnWK8SW5A85S6FBjbJhepUrMTwgKZ6UdzhcCVBYPdvCwmUs7fpCsKKJbTY95tzzXjA4f9jCoxaTzGPous9xwvL` (offer only)
- `3vz8QWNw4md8x7UUfVMKYHaRRQYKHpkxgwoN66eJ7RxZhsD7xdYuPh6Sfwmg98xDuCQFF7aeT87LNaJ5CF5ptdVs` (`slonana program invoke`)
- the four transactions of one offer, accept, submit and pay run, in slots 130493812 to 130493844
- an offer and a cancel (`2wBRojMd…`, `51Z97EHJ…`), and a later cancel (`5GQ4kDF9…`)

The deployed code, the signer, the accounts and the payer were the same before and after. The only
changes between a dropped and a landed message were the nonce, the blockhash and, for some, a
missing ComputeBudget instruction.

## What I could not rule out

- The ComputeBudget instruction: two of the six dropped messages had none, and the identical
  message landed on a later try.
- Blockhash commitment: the first three used a `confirmed` blockhash, the rest did not.
- A busy period on the node: `slonana program invoke` also timed out once on the same endpoint
  at about the same time.
- Preflight: the first used it, the rest skipped it.

## One more

A duplicate offer sent with preflight skipped also got no status and charged no fee. That one is
expected to fail in the kernel, so it is not evidence of a drop.

## How to reproduce

`tools/live_kernel_probe.d` in this repository builds with `make build/live-kernel-probe`. The
`lifecycle` and `offer-cancel` modes print each signature and wait up to 60 seconds for a status.
