# Trust model and source of trust

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

## The one source of trust

Everything a party accepts traces back to a single **trust root**: an ML-DSA-87 with ECDSA P-384 key held offline by the scheme operator. Every party receives the root verification key out of band (at onboarding, in its configuration, in a hardware module) and pins it. No other key is trusted by default.

The root signs four kinds of statement and nothing else:

| Statement | Says | Signature context |
|---|---|---|
| Certificate | This identifier, in this role, holds these keys, in this window | `APM-CERT-v1` |
| Revocation list | These serials are withdrawn (sequence n replaces every list below n and must contain every serial they named) | `APM-REVOCATION-v1` |
| Break notice | These primitives are broken from this time (sequence n replaces every notice below n) | `APM-BREAK-NOTICE-v1` |
| (by a certified issuer) Delegation | This token key may sign tokens in this window | `APM-DELEGATION-v1` |

Every signature in the system carries a context label, so a signature made for one purpose never verifies for another.

## Roles

| Role | May | Needs a key establishment key |
|---|---|---|
| Token issuer | Sign delegations for token keys | No |
| SDK | Author and seal messages; sign as sender and hop for its own messages | No |
| Switch | Receive from SDKs; route, inspect, translate; sign as sender and hop | Yes |
| Party (party A, party B) | Receive from a switch and open | Yes |

A verifier always asks for a specific role. A party certificate cannot sign as a switch; an SDK certificate cannot be the hop that delivers to a party.

## The chains a verifier walks

**Token, at the SDK, the switch (inspect and translate) and party B:**

```text
pinned root ──cert──▶ issuer key ──delegation──▶ token key ──signature──▶ token
```

Each link checks its window at the current time and the revocation list. A token cannot outlive its delegation.

**Author, at party B (and at the switch in inspect and translate):**

```text
pinned root ──cert (role SDK)──▶ author key ──author signature──▶ message, destination, window
```

**Sender and hop, at every receiver:**

```text
pinned root ──cert (role SDK or switch)──▶ sender key ──sender signature──▶ header and body
pinned root ──cert (role SDK or switch)──▶ hop key ──hop signature──▶ content digest and wrap
```

A sender other than the author must be a switch and must name the inbound digest as `prior`. A hop delivering to a party must be a switch.

**Key establishment:** the sender wraps the data key to the key named in the recipient's valid certificate; the recipient finds its own credential by the key fingerprint in the wrap.

## Keys from one seed

Issuers, and any party that wants recoverable keys, derive signing keys from one seed along BIP-44 style paths `m/44'/coin'/account'/change'/index'`. Every level is hardened, because ML-DSA has no public child derivation. Each node yields a 32-byte ML-DSA seed. Backing up one seed backs up every ML-DSA key. The classical half of a composite suite (ECDSA or Ed25519) is not derived: `Node::signing_key` refuses a composite suite, and `Node::composite_signing_key` takes the backed-up classical key, so a restore can never silently produce a different identity.

An issuer delegates one derived key per window (for example per day): `index` counts windows, `account` separates products. A leaked token key signs nothing after its window, and the issuer never exposes its certified key to online signing.

## Revocation

- Revoke a party: add its certificate serial to the next list. Every verifier refuses it at once, in every role.
- Revoke an issuer: revoke its certificate serial. Every delegation and token under it fails.
- Revoke one token key: let its delegation expire; for an urgent case, revoke the issuer certificate and re-certify the issuer under a new serial.
- Lists are cumulative and sequenced. A party refuses a list whose sequence is not higher than the last one applied, so an attacker cannot replay an older, shorter list.

## Algorithm breaks

When cryptanalysis breaks a primitive, the root publishes a break notice naming it. Each party verifies it, refuses rollbacks, and moves to its first intact profile. A notice that would break the root suite itself is refused: rotate the root first. See [WHITEPAPER.md](WHITEPAPER.md) section 8.

## Root ceremony, in outline

1. Generate the root key in an offline machine or hardware module; record the fingerprint.
2. Distribute the root verification key to every party through a channel that does not depend on the network being onboarded (signed configuration, hardware provisioning, in-person exchange).
3. Certify each party from a certificate request it generated itself; the private key never leaves the party.
4. Publish revocation lists and break notices on a schedule, even when empty, so a party can detect a missing update.
5. Plan root rotation: certify the new root key with the old one, distribute it, then retire the old one.

## What the trust root cannot do

- It cannot read messages: it holds no key establishment key.
- It cannot forge a message by an SDK without first certifying a key in that SDK's name. Certificate issuance must therefore be logged and reviewed.
- It cannot undo a break notice: notices only grow.
