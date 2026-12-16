# abri-payments-modular in one page

**Version 0.1.0** · Author: Aarish Bhesania · Apache-2.0

**What it is.** A Rust library for sending payment messages from one bank to another through a central switch, with tokens from third-party issuers, protected by post-quantum cryptography from the FIPS 140-3 validated AWS-LC module.

**Who it is for.** Banks and their SDK vendors, central switches and clearing houses, issuers of vouchers, entitlements and consents, and scheme operators who run the trust root.

**What it guarantees.**

- Only the switch and the destination bank can read a message, even against an adversary with a quantum computer.
- The receiving bank can prove which bank authored the message, for which destination and when, even after the switch re-encrypted it.
- Every token proves its issuer through a chain to one root of trust.
- Nobody, the switch included, can redirect a message or alter it unnoticed.
- Each message is accepted once.
- If an algorithm breaks, the operator signs one notice and every party moves to a fallback.

**How it works.** The SDK signs the message as author, encrypts it under a fresh key and wraps that key to the switch. The switch either re-wraps the key for the destination bank (routing) or decrypts, verifies and re-encrypts (translation). The bank verifies author, switch and tokens before acting. One offline root key certifies every party by role.

**Algorithms.** ML-KEM and ML-DSA, alone or in hybrids with X25519, ECDH P-384 and ECDSA P-384; AES-256-GCM; SHA-2, SHA-3, HMAC and HKDF. Implementers choose a primary profile and fallbacks.

**Performance.** Each step costs one to three milliseconds of one CPU core per message (see [BENCHMARKS.md](BENCHMARKS.md)).

**Status.** Reference implementation for review. Not audited.

**Read next.** [Developer guide](DEVELOPER-GUIDE.md) · [White paper](WHITEPAPER.md) · [Trust model](TRUST-MODEL.md) · [Use cases](USE-CASES.md)
