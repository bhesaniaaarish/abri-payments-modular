# Changelog

## 0.1.0, 16 December 2026

First release, by Aarish Bhesania.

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
