# Changelog

## Unreleased

- Proposal, no code: [docs/DELEGATION-BY-REFERENCE.md](docs/DELEGATION-BY-REFERENCE.md) sends an issuer
  token's delegation as a 32-byte reference, 6,663 bytes smaller per token. Awaiting cryptographic review.
- The hop layer is its own axis. `AlgorithmPolicy::with_hop(HopPolicy)` pins the signature suites a
  party signs and accepts hop signatures under, and `Participant::with_hop_credentials` holds the
  certificates that sign them. A switch can run hops on a cheaper suite than the profiles use
  without touching the author and sender proofs. No wire or certificate format change; with no hop
  policy set, behaviour is unchanged. See [docs/HOP-AXIS.md](docs/HOP-AXIS.md).
- `TrustRoot::certify_hop` issues a hop certificate: same encoding, SDK or switch role only, and no
  key establishment key, so a sender never wraps a data key to it. `TrustRoot::certify` is unchanged.
- Benchmarks: `throughput` prints a second table with the hop axis, and a new `hop_axis` bench
  times the two side by side. Results in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- `sandbox::Network::with_hop` builds a network whose SDK and switch sign hops with a chosen suite,
  and `sandbox::HOP_SIG` is the default hop suite used by the tests.

## 0.1.0, 16 December 2026

First release, by Aarish Bhesania.

- All 21 findings of the 16 December 2026 review resolved (docs/REVIEW-2026-12-16.md): crash-safe replay journal with an OS lock and 0600 files, no message lost on a full store, break notices honour their effective time, composite keys never silently re-derived, cumulative revocation lists, keys validated at decode, oversize messages refused at seal, FIPS check inside every participant constructor.

- SDK, central switch (route, inspect and route, translate) and party roles.
- Third-party issuers with BIP-44 style derived token keys, delegations and tokens.
- One trust root: role certificates, sequenced revocation lists, break notices.
- Seven key establishment suites (ML-KEM-512, 768, 1024; ML-KEM with ECDH P-256, P-384, P-521; ML-KEM-768 with X25519) and ten signature suites (ML-DSA-44, 65, 87; composites with ECDSA P-256, P-384, P-521 and Ed25519), eight named profiles, automatic fallback on a signed break notice.
- Envelope with author, sender and hop signatures and a data key commitment.
- Replay protection in memory or in an HMAC-chained journal.
- AWS-LC FIPS module by default; start-up refusal outside FIPS mode.
- Tokens and token issuer keys under a retired signature suite are refused.
- Design principles in the white paper; algorithm policy document; illustrated white paper page and the white paper as HTML.
- White paper, trust model, implementation notes, use cases, developer guide, benchmarks.
