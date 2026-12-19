# Delegation by reference: design note

**Proposal for review, 19 December 2026** · Author: Aarish Bhesania

Sending an issuer token’s delegation as a 32-byte reference instead of inline cuts every envelope by 6,663 bytes per token, about 30% of a typical message. This note asks for a cryptographic review before any code is written.

| Item | Value |
| --- | --- |
| Author | Aarish Bhesania |
| Reviewer | Independent cryptographer (to confirm) |
| Applies to | abri-payments-modular, `main` at 9a71042 (0.1.0 plus the hop axis) |
| Status | Proposal for review. No code written. |
| Format impact | New token encoding. 0.1.0 receivers refuse the new form. |

## Problem

Every issuer token carries its full delegation: 6,696 of a token’s 10,056 bytes. The chain a verifier walks is pinned root, issuer certificate, delegation, token. The delegation is the issuer’s certified key (ML-DSA-87) signing a derived token key (ML-DSA-65) for a window.

| Part of the delegation | Bytes |
| --- | --: |
| Issuer’s signature (ML-DSA-87) | 4,627 |
| Token public key (ML-DSA-65, with suite tag) | about 1,955 |
| Issuer id, issuer key fingerprint, BIP-44 path, window, length prefixes | about 114 |
| Total, measured | 6,696 |

One delegation covers every token its key signs in that window, often thousands. The same 6,696 bytes are sent and verified with every token, and twice when one message carries two tokens from the same key. Verifying it costs one ML-DSA-87 verification at seal and again at every open.

## Proposal

A token may name its delegation by a 32-byte reference instead of carrying it. Receivers get delegations ahead of time from a directory, verify each once, and keep it for its window.

1. **Publish.** When an issuer delegates a token key, it publishes the delegation to a delegation directory. This is the same distribution path as certificates and revocation lists, and it needs no trust: every entry is signed by the issuer’s certified key.
2. **Sync and verify once.** Each party that checks tokens, the switch in Translate mode and the receiving party, pulls new delegations. It runs today’s `Delegation::verify` on each and stores only those that pass, keyed by reference, until the delegation’s `not_after`.
3. **Seal by reference.** The SDK writes the token in reference form. The body is end-to-end encrypted, so the SDK cannot see the receiver’s store. It sends the inline form when its own policy says to, for example in the first minutes after a new delegation, before receivers can have synced it.
4. **Fail closed on a miss.** A receiver that does not hold a referenced delegation refuses the message with a distinct error (`unknown delegation`). It does not fetch during `open`, which keeps opening offline and deterministic. The sender re-seals with the inline form, or the receiver syncs and the sender retries.

The inline form stays valid everywhere. A deployment that never runs a directory sends inline forever and gains nothing but loses nothing.

## Wire format

A message with only inline tokens stays byte-identical to 0.1.0. Only a message that uses the reference form changes, and a 0.1.0 receiver refuses it cleanly.

**The reference.** A hash of the delegation’s signed fields under its own label, in the style of the crate’s key fingerprint:

```latex
\mathrm{ref} = \mathrm{SHA3\text{-}256}(\texttt{"APM-DELEGATION-REF-v1"} \parallel \mathrm{tbs}_{\mathrm{delegation}})
```

The input is the to-be-signed bytes, not the signature. ML-DSA signing may be randomized, so one delegation can carry different valid signatures; hashing the signed fields gives every copy of a delegation the same reference.

**The message.** Today the token list opens with a count byte, at most 16. The new form sets the high bit of that byte (`0x80 | count`) and puts a form byte before each token:

| Form byte | Token encoding that follows |
| --- | --- |
| `0x01` inline | Delegation (signed fields, signature), then token id, issued, expires, claims, signature. As today. |
| `0x02` reference | 32-byte reference, then token id, issued, expires, claims, signature. |

A 0.1.0 receiver reads `0x80 | count` as a count above 16 and refuses with `too many tokens` before reading further. A sender uses the flagged form only when at least one token is a reference.

**What the token signature covers** does not change: issuer, token key fingerprint, token id, issue and expiry times, claims. The reference is not signed by the token key; section Security argument says why that is no weaker than today.

## Receiver rules

A reference-form token is checked exactly as an inline one, except that the delegation’s signature was checked once at storage instead of at every open. Every time-dependent check still runs on every use.

**Storing a delegation** (directory sync, or an inline token seen in a message):

1. Run `Delegation::verify(trust, now)`: issuer certificate valid and not revoked, the issuer’s signature over the delegation good, `now` inside the window.
2. Recompute the reference from the signed fields. Store under that reference only. Never store under a reference a peer supplied.
3. Drop the entry at `not_after`. The store is bounded: delegations live for a window, an issuer has few at a time, and a size cap refuses new entries rather than evicting by pressure from unverified input.

**Opening a reference-form token**, in this order:

1. Look up the reference. Missing: refuse with `unknown delegation`.
2. Check `now` is inside the delegation window.
3. Check the issuer certificate the delegation names (subject, role, key fingerprint) is still valid and not revoked at `now`, with `TrustStore::by_fingerprint`. This is a lookup, no signature check.
4. Check the token window lies inside the delegation window.
5. Verify the token signature with the stored delegation’s key.

Steps 2 to 5 are what `IssuedToken::verify` does today; only the delegation’s signature verification moves to storage time. An inline token is verified in full, as today, and its delegation may then be stored.

## Security argument

The claim: a receiver that accepts a reference-form token accepts exactly the tokens it would accept inline, provided SHA3-256 is collision resistant under the label. One property is lost: a message in reference form is no longer self-contained evidence.

**Unchanged.** The chain, the keys that sign each link, the token’s signed fields, both windows and the per-use revocation check are as today. The delegation’s signature is still verified by every receiver, once, before the delegation can be used.

**What the reference binds.** The receiver computes the reference itself from a delegation it has verified, so a peer cannot plant an entry under a chosen reference. To make one reference stand for two different delegations, an attacker needs a SHA3-256 collision on the labelled signed fields: 128-bit collision security. A second-preimage against an existing delegation costs 2^256.

**The reference is not under the token signature.** Today the token signature does not cover the delegation either. A verifier accepts the token with any valid delegation of the same token key, so if an issuer delegated one key twice, either delegation stands for the token. The reference form keeps that behaviour exactly. Binding the reference into the token’s signed fields would close it in both forms (question 2).

**Revocation.** Revoking the issuer certificate stops every reference-form token at its next use (receiver rule 3), as it does for inline tokens. A delegation cannot be revoked on its own, today or here; short windows remain the control.

**Evidence lost.** An auditor holding only an archived message can no longer walk the chain from it. The delegation must come from the directory or from the receiver’s archive. A deployment that needs self-contained evidence keeps the inline form, or archives each referenced delegation next to the message (question 3).

**Linkability and denial of service.** No change in linkability: an inline delegation is the same bytes in every message, so it already links tokens of one key, and tokens sit inside the end-to-end encrypted body. An unknown reference costs the receiver one table lookup; the store is capped and fills only with verified entries.

## Savings

Each reference-form token is 6,663 bytes smaller: the 6,696-byte delegation becomes a form byte and a 32-byte reference. That takes 27% to 35% off a one-token envelope.

| Profile (hop axis on) | Envelope today, bytes | With a reference, bytes | Saved |
| --- | --: | --: | --: |
| `HYBRID` | 21,354 | 14,691 | 31% |
| `NIST_HYBRID` | 24,535 | 17,872 | 27% |
| `PURE_PQ` | 24,242 | 17,579 | 27% |
| `PURE_PQ_512` | 19,028 | 12,365 | 35% |

Today’s sizes are measured (`BENCHMARKS.md`, one token, 512-byte payload); the reference column is computed from the measured 6,696-byte delegation. A message with k tokens saves 6,663 × k bytes. Each token also drops one ML-DSA-87 verification at seal and at every open; the time saved is not yet measured. Inline-only messages are unchanged in size.

## Questions for the reviewer

1. **Reference input.** Is hashing the delegation’s signed fields, rather than the whole encoding with its signature, the right choice given that ML-DSA signatures may be randomized?
2. **Bind the delegation into the token.** Should the token’s signed fields gain the reference (a new token context, `APM-TOKEN-v2`), so a token stands for exactly one delegation in both forms? It costs nothing in size and needs a context change.
3. **Evidence.** Is losing self-contained evidence acceptable if the directory is append-only and kept for the dispute period, or should reference form be refused for message types that may end in a dispute?
4. **Storage-time verification.** Is moving the delegation signature check from use time to storage time sound when every time-dependent check (windows, revocation) still runs on every use?
5. **Failure mode.** Is refusing on an unknown reference and asking the sender to re-seal inline the right default, against fetching from the directory during open?

## Out of scope and rollout

The directory’s transport, the hop and sender signatures, and certificates are out of scope; none of them change.

Rollout follows the order the hop axis used, receivers before senders:

1. Ship receivers that understand both forms and keep a delegation store. They keep accepting inline tokens.
2. Run the directory and let receivers sync it.
3. Move SDKs to the reference form, sending inline for each new delegation’s first sync interval.

No code is written until the reviewer has answered the questions above. The first build would put the form behind a feature flag, with tests for the 0.1.0 refusal, an unknown reference, a forged store entry, and an expired delegation still held in the store.

## Other options considered

| Option | Saving | Trade | Status |
| --- | --- | --- | --- |
| Token key at ML-DSA-44 instead of ML-DSA-65 | About 1.5 KB per token | Long-lived tokens drop from NIST category 3 to 2 | Not taken; configuration only, no format change |
| Cache verified delegations, inline form kept | One ML-DSA-87 verification per token at seal and open | A cache in a security-critical path; windows and revocation must still be checked on every use | Folded into this proposal as the delegation store |
