# abri-payments-modular: post-quantum payment messaging with a central switch

**White paper, version 0.1.0, December 2026**
**Author:** Aarish Bhesania
**Licence:** Apache-2.0

The illustrated white paper, with diagrams of the message path, the envelope, break day and the measured cost, is [`docs/payments/index.html`](../../../docs/payments/index.html); this full text is also published as [`docs/payments/whitepaper.html`](../../../docs/payments/whitepaper.html). The design extends [the Abri white paper](https://bhesaniaaarish.github.io/abri/whitepaper.html).

## Abstract

Payment messages between parties travel through a central switch and often carry tokens from third parties: vouchers, entitlements, consents, limits. Each message needs confidentiality against everyone but its endpoints, an author that cannot be forged or denied, and tokens whose issuer can be proven. A record captured today must stay confidential after large quantum computers exist, and a scheme must be able to retire an algorithm overnight when it breaks. `abri-payments-modular` meets these needs with one envelope format, three signatures, one source of trust and a signed algorithm policy. Every primitive comes from the FIPS 140-3 validated AWS-LC module.

## 1. Setting

Five kinds of participant take part.

| Participant | Role | Holds |
|---|---|---|
| Trust root | Scheme operator, offline | Root signing key |
| Token issuer | Third party that signs tokens | Certified key, master seed for token keys |
| SDK | Component inside the sending party | Signing keys |
| Central switch | Routes and translates between parties | Signing and key establishment keys |
| Party (party A, party B) | Endpoint that sends through its SDK and receives from the switch | Signing and key establishment keys |

A message goes from the SDK at party A, through the switch, to party B. Party A never sends to party B directly, and party B accepts a message only if a switch handled it.

## 2. Design principles

1. **No single algorithm decides security.** Hybrid suites pair a post-quantum algorithm with an elliptic-curve one. Confidentiality holds while either key establishment holds; unforgeability holds while either signature holds.
2. **Approved cryptography from a validated module.** Every primitive is called from AWS-LC in FIPS mode. The crate adds only combiners and a key tree built from approved hashes, HMAC and HKDF. X25519 is the one non-approved algorithm and appears only inside a hybrid.
3. **One source of trust, separated by role.** One offline root key. A certificate names a role (token issuer, SDK, switch, party), and every check asks for a specific role, so a key certified for one job cannot act in another.
4. **Authorship survives every hop.** The author signature sits inside the encryption and binds the destination. Routing and translation never touch it, so party B verifies party A end to end and nobody can redirect a message.
5. **Least knowledge at the switch.** Route mode gives the switch the data key but not the payment. Inspection and translation are explicit modes, chosen per deployment, never a side effect.
6. **Agility by signed statement, never by rumour.** Algorithms are retired only by a notice signed by the root, sequenced and cumulative. A notice cannot restore a broken algorithm, roll back, or retire the root's own suite.
7. **Fail closed.** When no configured profile is intact, a participant stops and reports it. It never falls back to an algorithm it has just declared broken, and every refusal is a distinct error class.
8. **Every byte bound to its purpose.** Every signature, key derivation and digest carries a versioned context label. A signature made for one purpose cannot verify for another; a wrap cannot move to another envelope or recipient.
9. **Strict parsing.** Decoders refuse truncation, oversized fields, unknown codes and trailing bytes; headers must re-encode byte for byte. Errors are fixed strings that never echo secret or attacker bytes.
10. **Once only, durably.** A message is accepted once per hop until it expires. The file journal is chained under HMAC and synced to disk before acceptance, so a crash cannot forget what was accepted.
11. **Secrets wiped, unsafe code forbidden.** Data keys, key encryption keys, shared secrets and seeds are wiped on drop. Long-term keys stay inside AWS-LC objects. `unsafe_code` is forbidden in the crate.
12. **Generic by design.** The payload is opaque bytes and tokens are opaque claims. Any message kind, scheme or rail can ride on it without the crate knowing its format.

## 3. Goals

1. **Confidentiality.** Only the switch and the destination party can read a message, under a key establishment that resists a quantum adversary.
2. **Authorship.** Party B can prove that the SDK of party A authored the exact message, for this destination, in this window, even after translation by the switch.
3. **Token provenance.** Every issuer token verifies through a chain to the trust root.
4. **Routing integrity.** No party, the switch included, can redirect a message to another party or change its content without detection.
5. **Once only.** A message is accepted once at each hop until it expires.
6. **Agility.** The scheme names a primary algorithm profile and fallbacks; a root notice moves every party to a fallback without new software.
7. **Validated primitives.** Every approved algorithm comes from a validated module; anything else is named and isolated.

## 4. Algorithms

| Function | Algorithms | Source |
|---|---|---|
| Key establishment | ML-KEM-512, 768, 1024 (FIPS 203); ECDH P-256, P-384, P-521 (SP 800-56A); X25519 | AWS-LC |
| Signatures | ML-DSA-44, 65, 87 (FIPS 204); ECDSA P-256, P-384, P-521 and Ed25519 (FIPS 186-5) | AWS-LC |
| Encryption | AES-256-GCM (SP 800-38D) | AWS-LC |
| Hashing and derivation | SHA-384, SHA3-256, HMAC-SHA-384, HMAC-SHA-512, HKDF-SHA-384 | AWS-LC |

Seven key establishment suites and ten signature suites combine into profiles. Eight are named:

| Profile | Key establishment | Signatures | All NIST-approved |
|---|---|---|---|
| `HYBRID` (default primary) | ML-KEM-768 + X25519, X-Wing style | ML-DSA-65 + ECDSA P-384 | No (X25519) |
| `HYBRID_ED25519` | ML-KEM-768 + X25519, X-Wing style | ML-DSA-65 + Ed25519 | No (X25519) |
| `NIST_HYBRID` | ML-KEM-1024 + ECDH P-384 | ML-DSA-87 + ECDSA P-384 | Yes |
| `NIST_HYBRID_P256` | ML-KEM-768 + ECDH P-256 | ML-DSA-65 + ECDSA P-256 | Yes |
| `NIST_HYBRID_P521` | ML-KEM-1024 + ECDH P-521 | ML-DSA-87 + ECDSA P-521 | Yes |
| `PURE_PQ` | ML-KEM-1024 | ML-DSA-87 | Yes |
| `PURE_PQ_768` | ML-KEM-768 | ML-DSA-65 | Yes |
| `PURE_PQ_512` | ML-KEM-512 | ML-DSA-44 | Yes |

Any other pairing of the 7 key establishment suites and 10 signature suites can be used as a custom `Profile { kem, sig }`; every one of the 70 pairs is tested end to end.

A hybrid key establishment stays confidential while either component holds; a composite signature stays unforgeable while either component holds. A pure suite rests on its single post-quantum component.

The X25519 hybrid follows the X-Wing construction: SHA3-256 over the ML-KEM shared secret, the X25519 shared secret, the X25519 ephemeral key and the recipient's X25519 key. It uses its own label, so it does not interoperate with the IETF X-Wing draft. The ECDH hybrids (P-256, P-384, P-521) concatenate both secrets as the input of HKDF-SHA-384 (SP 800-56C two-step), with both ciphertexts and the static key in the context.

## 5. The envelope

```text
header   version, msg_id, created_at, expires_at, kind, author, destination,
         sender, sender key fingerprint, prior digest (optional)
body     dek_commit || nonce || AES-256-GCM(dek, inner, aad = header)
inner    author key fingerprint || message || author signature
wrap     recipient, KEM suite, recipient key fingerprint, KEM ciphertext,
         nonce || AES-256-GCM(kek, dek, aad = content digest || recipient)
hop      signer, signer key fingerprint, signature over (content digest, wrap)
```

**Author signature** (inside the ciphertext). Covers the message identifier, window, kind, author, author key, destination and message. It never changes after the SDK makes it, so party B verifies party A end to end in every mode. It lives inside the encryption, so observers cannot use it to link messages to an author.

**Sender signature.** Covers SHA-384 of the header and the body ciphertext, the content digest. In route mode it remains the SDK's; in translate mode it is the switch's, and the header names the inbound digest as `prior`.

**Hop signature.** Covers the content digest and the wrap. The party that wraps the data key signs the choice of recipient, so a recipient knows which certified switch sent it the message.

**Key commitment.** AES-GCM does not commit to its key. A party that knows the data key could look for a second key that opens the same ciphertext to a different plaintext, then wrap that key to the next hop. The body starts with SHA-384 of the data key under a label, inside the sender-signed content, and every receiver checks it before decrypting.

**Data key wrap.** The key encryption key is HKDF-SHA-384 of the KEM shared secret, with the content digest, the recipient identifier and a digest of the KEM ciphertext in the context. A wrap cannot be moved to another envelope or another recipient.

## 6. Switch modes

| Mode | Switch reads the body | Switch checks tokens | Body changes | Sender signature |
|---|---|---|---|---|
| Route | No | No | No | SDK's |
| Inspect and route | Yes | Yes | No | SDK's |
| Translate | Yes | Yes | New data key, new ciphertext | Switch's, with `prior` |

Route is the cheapest: one decapsulation and one encapsulation. Translate lets the switch move a message between profiles (for example from a hybrid party to a pure post-quantum party) and give party B a sender it already trusts. In every mode the switch verifies the SDK's sender and hop signatures before it touches the data key, and party B verifies the author signature.

## 7. Source of trust

One root key, kept offline, signs certificates that bind an identifier and a role (issuer, SDK, switch, party) to keys and a window. Parties pin the root key out of band. A revocation list signed by the root withdraws serials; a newer sequence number replaces an older list and an older list is refused. Issuers do not sign tokens with their certified key: they delegate short-lived token keys derived from one seed along BIP-44 style paths, so a token key compromise is bounded by its delegation window, and revoking the issuer certificate cuts every token at once. See [TRUST-MODEL.md](TRUST-MODEL.md).

## 8. Algorithm agility

Each party lists profiles in order of preference. The trust root publishes a break notice: a sequence number, an effective time and the set of broken primitives, signed by the root. On a notice, a party:

1. verifies the signature against the pinned root;
2. refuses it if its sequence is not newer, or if it drops a primitive an earlier notice named;
3. refuses it if it breaks the root suite itself (the root must rotate first);
4. records it; from the notice's effective time on, it seals with the first profile with no broken primitive, or failing that the first whose suites each keep one intact component, and refuses retired suites everywhere. A notice with an effective time in the past takes effect at once; one in the future schedules a cutover, which `AlgorithmPolicy::pending` reports;
5. if no configured profile stays secure at that time, stops operating rather than use a broken one.

Inbound messages are accepted while each of their suites keeps one intact component, since that is the guarantee a hybrid gives. Senders and recipients choose a profile jointly: the sender picks the first profile for which it holds a signing credential and the next hop holds a key establishment certificate. A sender cannot force a weaker suite on a receiver, because a receiver refuses a key establishment suite or sender signature suite that appears in none of its configured profiles. The two are checked separately, not as a pair: in route mode the switch chooses the key establishment suite on the second hop while the sender signature was chosen on the first. Hop, author, token and token issuer signatures must be secure.

The root key itself should use a composite suite (ML-DSA-87 with ECDSA P-384), so a single algorithm break cannot be used to forge a notice.

## 9. Replay

Each hop records SHA-384 of (author, message identifier) until the message expires. The file store is an append-only journal; each entry is chained under HMAC-SHA-384 with a key only the party holds, and an entry is synced to disk before the message is accepted. A journal that was edited, truncated mid-entry or written with another key is refused at load. A journal rolled back to an older, internally consistent copy is detected by comparing the head tag with one kept elsewhere. One process owns a journal at a time.

## 10. Security argument, in outline

- **Confidentiality** reduces to the IND-CCA security of the key establishment suite (for a hybrid, of either component through the combiner), HKDF as a PRF, and AES-256-GCM.
- **Author unforgeability** reduces to the EUF-CMA security of the author's signature suite (for a composite, of either component). The author signature binds the destination, so redirection is a forgery.
- **Content integrity** follows from AES-GCM authentication with the header as associated data, together with the key commitment, which prevents a key holder from substituting a second key.
- **Wrap binding** follows from the hop signature and from the content digest and recipient in the KEK derivation and the wrap's associated data.
- **Token provenance** reduces to the signatures on the certificate, the delegation and the token.

## 11. Limits

- A switch in any mode learns the data key, and in inspect and translate modes the content. The design trusts the switch with confidentiality; it does not trust it with authorship or destination.
- Route mode does not let the switch check tokens; party B checks them at open.
- One recipient per wrap. Multicast is several envelopes.
- Tokens are checked against the clock of each party that checks them, so a token must stay valid until the message reaches party B.
- Tokens are authenticated but not single-use: the crate does not record token identifiers, so the same token can ride in several messages. A scheme in which a token is spent (a voucher redeemed once) keeps its own spent-token register at the issuer or at party B.
- A participant keeps working without a call to `Runtime::new`, but in a build with the `fips` feature `Participant::new` itself refuses to construct anything unless the module is in FIPS mode.
- The time source is the caller's. A party with a wrong clock refuses valid messages or accepts expired ones within its skew.
- The sandbox generates keys in memory. Production keys belong in hardware or a key store with export controls; the crate takes keys as values.
- This is version 0.1.0 and has not had an external audit.

## 12. Measured cost

See [BENCHMARKS.md](BENCHMARKS.md). On one core of a shared cloud machine, each step of the flow (seal, route, translate, open) takes between about 0.4 and 3.5 milliseconds per message depending on the profile, so one core handles several hundred to a few thousand messages a second per step. Post-quantum signatures dominate both time and size: an envelope without tokens is 9 to 17 kilobytes (three post-quantum signatures), and each issuer token adds about 10 kilobytes (its delegation, key and two signatures).
