# Developer guide

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

A step-by-step path from a first build to a production integration. Each step ends with a check you can run.

## 1. Prepare the machine

| Need | Why | Check |
|---|---|---|
| Rust 1.91 or later | Language edition and lints | `rustc --version` |
| CMake, Go, Perl, a C compiler, Clang | Build the AWS-LC FIPS module | `cmake --version && go version && perl -v && cc --version` |
| Linux x86_64 or aarch64, or macOS | Platforms where the FIPS module builds | |

Without the FIPS toolchain, build with `--no-default-features --features non-fips` for development only. `Runtime::new(Mode::RequireFips)` then refuses to start, by design.

## 2. Build and run the tests

```sh
cd crates/abri-payments-modular
./scripts/vendor.sh          # downloads the pinned dependencies into vendor/
cargo test --offline         # unit tests and the end-to-end flows
cargo run --offline --example quickstart
```

Check: the quick start prints `FIPS mode: true` and `party B opened: author party-a, sender switch`.

## 3. Learn the shape with the sandbox

`sandbox::Network::new(&Layout::default())` builds a root, an issuer, an SDK at `party-a`, a `switch` and `party-b`, all in memory. Read `tests/flows.rs` next: every flow in [USE-CASES.md](USE-CASES.md) is one test there.

## 4. Check the module at start-up

```rust,ignore
let rt = Runtime::new(Mode::RequireFips)?;   // first line of main
log::info!("AWS-LC {} FIPS {}", rt.version(), rt.fips());
```

## 5. Choose profiles

| If you need | Primary | Fallbacks |
|---|---|---|
| Strongest hedge against a break in either family | `Profile::HYBRID` | `NIST_HYBRID`, `PURE_PQ` |
| Every component NIST-approved, hybrid | `Profile::NIST_HYBRID` | `NIST_HYBRID_P521`, `PURE_PQ` |
| Every component NIST-approved, smaller and faster | `Profile::NIST_HYBRID_P256` | `PURE_PQ_768` |
| Highest security category | `Profile::NIST_HYBRID_P521` | `PURE_PQ` |
| Smallest set of algorithms, all approved | `Profile::PURE_PQ` | `NIST_HYBRID` |
| Smallest messages (category 1) | `Profile::PURE_PQ_512` | `PURE_PQ_768` |
| Ed25519 instead of ECDSA | `Profile::HYBRID_ED25519` | `NIST_HYBRID` |

For an approved-only deployment, list only profiles for which `Profile::nist_approved()` is true. Any pairing can be built as `Profile { kem, sig }`.

A party must hold a certified credential for every profile in its list, or that profile is skipped. Keep at least one fallback that shares no asymmetric primitive with the primary.

```rust,ignore
let policy = AlgorithmPolicy::new(Profile::NIST_HYBRID, &[Profile::PURE_PQ])?;
```

## 6. Onboard a party

1. The party generates its keys locally, per profile:
   ```rust,ignore
   let sig = SigningKey::generate(profile.sig)?;           // or derive::Node::...signing_key
   let kem = KemSecretKey::generate(profile.kem)?;          // switch and party only
   ```
2. It sends the public halves (`sig.public().to_bytes()`, `kem.public().to_bytes()`) to the operator.
3. The operator certifies them with `TrustRoot::certify(CertificateRequest { .. })` and returns `cert.to_bytes()`.
4. The party binds them: `Credential::new(Certificate::from_bytes(&b)?, sig, Some(kem))?`.
5. Store `sig.to_secret_bytes()` and `kem.to_secret_bytes()?` encrypted, or keep the keys in a key store.

Check: `TrustStore::add_certificate` accepts the certificate at every peer.

## 7. Distribute trust

Every party builds a `TrustStore` from the pinned root key and adds the certificates of the parties it talks to (or the whole directory). Apply each new revocation list with `apply_revocation` (lists are cumulative: one that drops a revoked serial is refused) and each break notice with `policy.apply(&anchor, &notice, now)`; a notice takes effect at its effective time. Persist the last applied sequence numbers so a restart cannot accept an older list.

## 8. Integrate the SDK at a sending party

```rust,ignore
let party = Party::new("party-a", Role::Sdk, creds, trust, policy, Box::new(MemoryReplay::new(1 << 20)))?;
let sdk = Sdk::new(party, "switch")?;
let env = sdk.seal("party-b", KIND_PAYMENT, &Message { tokens, payload }, now, 600)?;
send(env.to_bytes());
```

Choose `ttl` to cover transit and retries, no longer. The default limit is one day (`Party::with_limits`).

## 9. Integrate the switch

```rust,ignore
let replay = FileReplay::open(Path::new("/var/lib/switch/replay"), &mac_key, 10_000_000, now)?;
let mut switch = Switch::new(Party::new("switch", Role::Switch, creds, trust, policy, Box::new(replay))?)?;
let env = Envelope::from_bytes(&inbound)?;
let out = switch.forward(&env, SwitchMode::Translate, now)?;
deliver(&out.destination, out.envelope.to_bytes());
```

Keep the MAC key of the journal in a key store. The journal holds an operating-system lock on `<path>.lock` while open; the kernel releases it when the process exits, so a crashed switch restarts without manual steps. A torn final entry left by a crash is dropped at load. The journal and lock are created with mode 0600. When the store is full, `check_and_insert` refuses before writing anything, so a refused message can be retried. Record `FileReplay::head()` in monitoring after each batch, and compare it at start-up.

## 10. Integrate a receiving party

```rust,ignore
let mut party = Party::new(Party::new("party-b", Role::Party, creds, trust, policy, replay)?)?;
let opened = party.open(&Envelope::from_bytes(&inbound)?, now)?;
act_on(opened.header.kind, &opened.message.payload);
```

Act only after `open` returns `Ok`. Treat every error as a rejection; do not retry the same bytes.

## 11. Integrate an issuer

```rust,ignore
let issuer = Issuer::new(&issuer_certificate, certified_key, &master_seed, COIN)?; // key must match the certificate
let (delegation, token_key) = issuer.delegate(SigSuite::MlDsa65, product, day_index, day_start, day_end)?;
let token = Issuer::issue(&delegation, &token_key, now, now + 3600, &claims)?;
```

Rotate `day_index` every window; keep the master seed offline.

## 12. Handle errors

| Error | Meaning | Action |
|---|---|---|
| `Format` | Bytes do not decode | Reject; do not retry |
| `Verify` | A signature, tag or commitment failed | Reject; alert on repeats |
| `Trust` | Window, role, revocation or routing rule | Reject; check clocks and certificates |
| `Policy` | Suite broken or not configured | Reject; check profiles and notices |
| `Replayed` | Already accepted | Reject silently; it may be a retry |
| `Store` | Replay store cannot be written | Stop accepting; fix storage |
| `NotFips` | Module not in FIPS mode | Do not start |

## 13. Before production

- Run `cargo test --offline`, `cargo clippy --offline --all-targets -- -D warnings` and the benchmark on the target hardware.
- Keep clocks synchronised; the default skew is 300 seconds.
- Hold private keys in a key store; the sandbox is for tests only.
- Rehearse a break notice and a revocation in staging.
- Read the limits in [WHITEPAPER.md](WHITEPAPER.md) section 11.
