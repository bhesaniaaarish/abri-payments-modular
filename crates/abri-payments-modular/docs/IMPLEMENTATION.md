# Implementation

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

## Modules

| Module | Contents |
|---|---|
| `runtime` | FIPS mode check at start-up |
| `suite` | KEM and signature suites, keys, combiners, fingerprints |
| `derive` | BIP-44 style hardened key tree (HMAC-SHA-512) |
| `trust` | Trust root, certificates, revocation lists, trust store |
| `issuer` | Issuers, delegations, tokens |
| `agility` | Profiles, break notices, algorithm policy |
| `envelope` | Wire format, body encryption, data key wrap |
| `party` | Credentials, SDK, switch, bank |
| `replay` | In-memory and journal replay stores |
| `sandbox` | Complete in-memory network for tests and examples |

## Encoding rules

- Integers are big-endian. Byte strings carry a 32-bit length prefix (`lp`).
- Identifiers are 1 to 64 printable ASCII bytes.
- Every decoder is strict: truncation, oversized fields, unknown codes and trailing bytes are refused. The header is re-encoded after decoding and must match byte for byte.
- Wire codes: KEM suites 1 to 4, signature suites 1 to 4, primitives 1 to 8, roles 1 to 4 (see `suite` and `trust`).

## Key formats

| Key | Public encoding | Secret encoding |
|---|---|---|
| KEM | `suite ‖ lp(ML-KEM key) ‖ lp(classical key or empty)` | `suite ‖ lp(ML-KEM key) ‖ lp(classical key) ‖ lp(ML-KEM public key)`; a pairing check runs at load |
| Signature | `suite ‖ lp(ML-DSA key) ‖ lp(ECDSA SEC1 point or empty)` | `suite ‖ ML-DSA seed:32 ‖ lp(ECDSA PKCS#8 or empty)` |

Fingerprints: SHA3-256 under `APM-KEY-FINGERPRINT-v1` for signature keys; the first 32 bytes of SHA-384 under `APM-KEM-FINGERPRINT-v1` for KEM keys.

## Signature framing

Every signature is over `lp(context) ‖ message`. Composite signatures are `lp(ML-DSA signature) ‖ lp(ECDSA signature)`, and both must verify. ML-DSA runs in pure mode (no pre-hash) with an empty FIPS 204 context string; the domain separation is in the framed message.

| Context | Message |
|---|---|
| `APM-CERT-v1` | certificate fields |
| `APM-REVOCATION-v1` | sequence, time, sorted serials |
| `APM-BREAK-NOTICE-v1` | sequence, time, sorted primitive codes |
| `APM-DELEGATION-v1` | issuer, issuer key, path, window, token key |
| `APM-TOKEN-v1` | issuer, token key fingerprint, token id, window, claims |
| `APM-AUTHOR-v1` | msg_id, window, kind, author, author key, destination, message |
| `APM-SENDER-v1` | content digest |
| `APM-HOP-v1` | SHA-384 of (content digest, wrap, signer, signer key) |

## Derivations

| Value | Construction |
|---|---|
| Content digest | SHA-384 over `lp("APM-CONTENT-v1")`, `lp(header)`, `lp(body)` |
| Data key commitment | SHA-384 under `APM-DEK-COMMIT-v1` |
| KEK | HKDF-SHA-384, salt `APM-KEK-v1`, IKM the KEM shared secret, info `content digest ‖ recipient ‖ SHA-384(KEM ciphertext)` |
| X25519 hybrid secret | SHA3-256(`ss_mlkem ‖ ss_x25519 ‖ ephemeral ‖ static ‖ "APM-KEM-MLKEM768-X25519-v1"`) |
| P-384 hybrid secret | HKDF-SHA-384, salt `APM-KEM-MLKEM1024-P384-v1`, IKM `ss_mlkem ‖ z_ecdh`, info `ML-KEM ciphertext ‖ ephemeral ‖ static` |
| Replay key | first 32 bytes of SHA-384 over (`APM-REPLAY-KEY-v1`, author, msg_id) |
| Key tree | master `HMAC-SHA-512("APM-HD-SEED-v1", seed)`; child `HMAC-SHA-512(chain, 0x00 ‖ key ‖ index | 2^31)` |

## Receive pipeline

1. Decode strictly; refuse envelopes above 16 MiB plus overhead.
2. Window: `created_at ≤ now + skew`, `now < expires_at`, lifetime within the limit.
3. Wrap addressed to this party.
4. Sender: the author in role SDK, or a switch in role switch with `prior` set; verify against a valid, unrevoked certificate.
5. Hop: the sender, or a switch; verify.
6. Policy: KEM suite and sender suite configured and secure; hop suite secure.
7. Unwrap the data key; check the commitment.
8. (Full open) Decrypt with the header as associated data; verify the author in role SDK; verify every token chain.
9. Record the replay key, durably for `FileReplay`, before returning success.

## Secrets in memory

Data keys, KEKs, shared secrets and seeds sit in `Zeroizing` buffers and are wiped on drop. Long-lived secret keys stay inside AWS-LC objects. Error messages are fixed strings and never include secret or attacker-chosen bytes.

## Build

The crate is outside the Abri workspace, with its own lock file. `scripts/vendor.sh` fills `vendor/` from crates.io (it runs cargo outside the repository so the Abri offline configuration does not apply), then every build is `--offline`. `unsafe_code` is forbidden and `missing_docs` is denied.

## Testing

- Unit tests per module: encoding strictness, every suite round trip and restore, composite halves, key tree determinism, journal tamper detection.
- `tests/flows.rs`: every switch mode end to end, replay at both hops, tamper sweep, destination rewrite, expiry, tokens, revocation, break notice, hybrid survival, forged notice, translation between profiles.
