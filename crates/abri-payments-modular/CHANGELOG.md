# Changelog

## 0.1.0, 16 December 2026

First release, by Aarish Bhesania.

- SDK, central switch (route, inspect and route, translate) and bank roles.
- Third-party issuers with BIP-44 style derived token keys, delegations and tokens.
- One trust root: role certificates, sequenced revocation lists, break notices.
- Profiles: ML-KEM-768 + X25519 with ML-DSA-65 + ECDSA P-384; ML-KEM-1024 + ECDH P-384 with ML-DSA-87 + ECDSA P-384; ML-KEM-1024 with ML-DSA-87. Automatic fallback on a signed break notice.
- Envelope with author, sender and hop signatures and a data key commitment.
- Replay protection in memory or in an HMAC-chained journal.
- AWS-LC FIPS module by default; start-up refusal outside FIPS mode.
- White paper, trust model, implementation notes, use cases, developer guide, benchmarks.
