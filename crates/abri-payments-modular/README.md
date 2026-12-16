# abri-payments-modular

**Post-quantum payment messaging between banks, a central switch and third-party token issuers, on FIPS 140-3 validated cryptography.**

Part of [Abri](https://github.com/bhesaniaaarish/abri) by Aarish Bhesania. Version 0.1.0. Apache-2.0.

```text
 issuer ──token──▶ SDK at bank A ──envelope──▶ central switch ──envelope──▶ bank B
                   verify token                route: re-wrap the data key
                   author-sign, seal           translate: open, verify, re-seal
```

## What it does

| Capability | How |
|---|---|
| SDK component at the sending bank | Verifies issuer tokens, signs the message as author, seals it to the switch |
| Bank A to switch to bank B, with re-encryption | Translate mode: the switch decrypts, verifies the author and every issuer signature, re-encrypts for bank B |
| Simple routing | Route mode: the switch re-wraps only the data key for bank B; the body passes through untouched |
| Choice of algorithms, automatic fallback | A primary profile and ordered fallbacks; a signed break notice from the trust root moves every party to the next intact profile |
| One source of trust | One root key certifies every party by role; every signature traces back to it |

## Algorithms

All primitives come from AWS-LC through `aws-lc-rs`, built in FIPS mode by default.

| Profile | Key establishment | Signatures |
|---|---|---|
| `HYBRID` (default primary) | ML-KEM-768 + X25519, X-Wing style combiner | ML-DSA-65 + ECDSA P-384 |
| `NIST_HYBRID` | ML-KEM-1024 + ECDH P-384, HKDF-SHA-384 combiner | ML-DSA-87 + ECDSA P-384 |
| `PURE_PQ` | ML-KEM-1024 | ML-DSA-87 |

Bodies use AES-256-GCM with a key commitment. Party keys can come from one seed along BIP-44 style paths (`m/44'/coin'/account'/change'/index'`, hardened only).

## Quick start

```sh
# Needs a Rust toolchain, CMake, Go, Perl and a C compiler (for the AWS-LC FIPS module).
./scripts/vendor.sh
cargo test --offline
cargo run --offline --example quickstart
cargo run --offline --example break_and_fallback
cargo bench --offline --bench throughput
```

```rust,no_run
use abri_payments_modular::envelope::Message;
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::sandbox::{Layout, Network, BANK_B, T0};

let mut net = Network::new(&Layout::default())?;
let now = T0 + 1000;
let msg = Message { tokens: vec![net.token(now, b"voucher:500")?], payload: b"pay 500".to_vec() };
let env = net.bank_a.seal(BANK_B, 1, &msg, now, 600)?;
let out = net.switch.forward(&env, SwitchMode::Translate, now)?;
let opened = net.bank_b.open(&out.envelope, now)?;
assert_eq!(opened.message, msg);
# Ok::<(), abri_payments_modular::Error>(())
```

## Documents

| Document | For |
|---|---|
| [Description](docs/DESCRIPTION.md) | What the crate is, in one page |
| [White paper](docs/WHITEPAPER.md) | Design, security argument, limits |
| [Trust model](docs/TRUST-MODEL.md) | The source of trust and every chain a verifier walks |
| [Implementation](docs/IMPLEMENTATION.md) | Wire format, key handling, deployment |
| [Use cases and sample flows](docs/USE-CASES.md) | Every flow, step by step |
| [Developer guide](docs/DEVELOPER-GUIDE.md) | From first build to production, by task |
| [Benchmarks](docs/BENCHMARKS.md) | Measured cost of every step |
| [Approved algorithms](docs/APPROVED-ALGORITHMS.md) | Which primitive comes from where, and its NIST status |

## Status

Version 0.1.0 is a reference implementation for review. It has not had an external audit. The AWS-LC FIPS module is validated; this crate as a whole is not.
