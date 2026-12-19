# The hop axis

**Running the hop signature on its own suite.** Applies to `abri-payments-modular` 0.1.0 and later.
Companion to [ALGORITHM-POLICY.md](ALGORITHM-POLICY.md), which covers the profile axis.

## What the hop layer is

Every envelope carries three signatures. The **author** signature sits inside the ciphertext and
proves the originating SDK end to end. The **sender** signature covers the header and the body
ciphertext and is verifiable by any third party later. The **hop** signature covers the content
digest and the data-key wrap, and it is checked by the next hop only: the switch checks the SDK's
hop, and the receiving party checks the switch's.

That asymmetry is the point of this axis. Author and sender have to stay third-party verifiable, so
they keep a full signature. The hop does not, so a deployment can run it on a cheaper suite, with
its own order of preference and its own fallback, without touching the other two.

## Configuring it

Two things change: a credential and a policy.

```rust,no_run
use abri_payments_modular::agility::{AlgorithmPolicy, HopPolicy, Profile};
use abri_payments_modular::party::{Credential, Participant};
use abri_payments_modular::suite::SigSuite;

// One extra certificate for the switch: same subject, same role, cheaper suite, issued with
// `TrustRoot::certify_hop` (signature key only).
let hop_cred = Credential::new(hop_cert, hop_signing_key, None)?;

let policy = AlgorithmPolicy::new(Profile::PURE_PQ, &[])?
    .with_hop(HopPolicy::new(SigSuite::MlDsa44, &[SigSuite::MlDsa65])?);

let switch = Participant::new(SWITCH, Role::Switch, creds, trust, policy, replay)?
    .with_hop_credentials(vec![hop_cred])?;
```

`HopPolicy::new(primary, fallbacks)` is the ordered list. `with_hop` pins it on the policy: the
party signs hops with the first listed suite it holds a credential for, and refuses an inbound hop
signed under any other suite. Without `with_hop` the hop reuses the profile credential and any
unretired suite is accepted, which is the 0.1.0 behaviour, so nothing changes for existing
deployments.

## No wire change, no certificate format change

The envelope already carries the hop signer, its key fingerprint and the signature. Verification
already resolves that fingerprint inside a `(subject, role)` pair, and the trust store already
holds a list of certificates per subject. A hop credential is therefore just a second certificate
for the same subject and role with a different signature suite: nothing in the record, the header,
the wrap or the certificate encoding changes, and 0.1.0 receivers interoperate.

Issue hop certificates with `TrustRoot::certify_hop`. It uses the same encoding but accepts only the
SDK and switch roles and refuses a key establishment key, so a sender choosing where to wrap a data
key never selects a hop certificate. `TrustRoot::certify` keeps its rule that a switch or party
certificate carries a key establishment key.

## What it saves

Envelope bytes for a 1 KiB payload with no issuer token, SDK to switch, measured on this build.

| Profile | Now | Hop at ML-DSA-44 | Saved | Hop at ML-DSA-44 + Ed25519 |
|---|---:|---:|---:|---:|
| HYBRID (ML-DSA-65 + ECDSA P-384) | 12,795 | 11,810 | 985 | 11,874 |
| NIST_HYBRID (ML-DSA-87 + ECDSA P-384) | 17,294 | 14,991 | 2,303 | 15,055 |
| PURE_PQ (ML-DSA-87) | 16,905 | 14,698 | 2,207 | 14,762 |

The switch-to-party leg saves the same amount.

The receiving party also drops one of its three signature verifications, and the switch drops one
verification and one signing.

## On break day

A break notice names primitives, so retiring ML-DSA-65 retires it on every axis at once, and the
hop's own list supplies the fallback: the first suite in `HopPolicy` whose primitives are intact at
that time and for which the party holds a credential. If no credential qualifies, sealing fails with
`Error::Policy` rather than reuse a retired suite: fail closed, as everywhere else in the policy.

## Choosing the hop suite

- **ML-DSA-44** is the safe default: post-quantum at NIST category 2, 2,420-byte signatures, and the
  cheapest suite that keeps the hop's own break resilience.
- **ML-DSA-44 + Ed25519** costs 64 bytes more and keeps the hop valid while either component
  stands, for deployments that want a classical half on every axis.
- **Ed25519 alone** is not a signature suite in this crate. A classical-only hop would save a further
  2.4 KB, but a message in flight when Ed25519 falls would carry a hop proof that means nothing, so
  it is left out on purpose.
- **The profile suite**: leave `with_hop` unset. Correct when you want one ceremony, one key per
  party and no second thing to reason about.

## Limits

- The hop stays a signature, so it stays attributable: a monitor or a dispute auditor can check it
  against the trust store with no shared secret. A MAC would lose that.
- The recipient still verifies the author and the sender, so the saving is one of three signature
  verifications, not two of three.
- Every signing party needs a second key pair and a second certificate, and one more offline signing
  operation per party at the root ceremony.
