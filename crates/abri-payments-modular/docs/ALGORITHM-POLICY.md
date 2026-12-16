# Algorithm policy and agility

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

One payment from party A to party B through the central switch, and what happens the day an algorithm breaks.

## 1. The short version

- Each participant configures an ordered list of algorithm profiles: one primary, then fallbacks.
- A message is sealed with the first profile for which the sender holds a valid signing credential and the next hop holds a valid key establishment certificate.
- Every message carries three signatures: the author's, the sender's, and the hop signature of whoever wrapped the data key.
- The switch either re-wraps the data key (it never sees the payment) or opens, checks and re-seals the message.
- If an algorithm breaks, the trust root signs a notice and every participant moves to the next intact profile, with no redeploy.
- A hybrid survives one of its two algorithms breaking; a participant with nothing secure left stops instead of falling back to something weak.
- Noticing the break is a separate layer: canaries and honey records in Abri's canary layer raise the alarm, and a person with the root key signs the notice.

## 2. What there is to choose

Seven key establishment suites and ten signature suites give seventy profiles; eight are named. See [APPROVED-ALGORITHMS.md](APPROVED-ALGORITHMS.md) for every primitive and its standard, and [WHITEPAPER.md](WHITEPAPER.md) section 4 for the profile table. X25519 is the only non-approved component; it appears only inside the two `HYBRID` profiles. An approved-only deployment lists profiles for which `Profile::nist_approved()` is true.

## 3. Who decides what

| Layer | Held by | Decides |
|---|---|---|
| Profile list | Each participant's own operator | Order of preference, primary first |
| Certificates | The offline trust root | Which participant may use which suites, in which role, until when |
| Break notices | The offline trust root | Which primitives are retired, from when; signed, sequenced, cumulative |

A message can only use a profile that the sender is certified for, the receiver is certified for, and neither side's policy has retired.

## 4. How a message picks its profile

1. The sender walks its list: profiles with no retired primitive first, then profiles whose suites each keep one intact component.
2. It takes the first for which it holds a valid signing credential and the next hop holds a valid key establishment certificate.
3. The KEM suite is written into the wrap; the signature suite is named by the key fingerprint, which resolves to a certificate. Both are covered by signatures.
4. Every receiver checks the suites against its own policy before acting.

## 5. What the policy checks at every receiver

| Suite | Rule |
|---|---|
| Key establishment (wrap) | Configured by the receiver, and secure |
| Sender signature | Configured by the receiver, and secure (checked separately from the wrap, because in route mode the two are chosen on different hops) |
| Hop signature | Secure |
| Author signature | Secure |
| Token key and token issuer key | Secure |
| AES-256-GCM | Not retired, or nothing is accepted |

A suite is **secure** while at least one of its components is not retired: that is the guarantee a hybrid gives. Sealing prefers a profile with no retired component at all.

## 6. The break notice

A notice names primitives (fifteen codes, from ML-KEM-512 to Ed25519), not suites, and carries an effective time. Every participant records it on arrival and recomputes its active profile from the list it already has from that time on: a time in the past means at once, a time in the future schedules a cutover (`policy.pending(now)` reports it). Five rules make it safe to obey:

1. It must verify under the pinned root key. The root uses a composite suite, so breaking one algorithm does not let anyone forge a notice.
2. Its sequence must be newer than the last applied, so an old notice cannot roll a participant back.
3. It cannot restore: a notice that drops a primitive named earlier is refused.
4. It cannot retire the root's own suite: the operator rotates the root first.
5. If no configured profile stays secure, the participant refuses to operate and says so.

## 7. How a break gets noticed

A broken algorithm still produces correct-looking signatures and secrets, so detection has to be provoked. Abri's canary layer (`crates/abri-canary`) provides it and runs beside this crate:

- **Canaries**: public challenges whose answer nobody has ever known (keyless curve points, keyless signature keys, hash targets, and key establishment or cipher instances whose randomness was destroyed). A correct answer proves the primitive fell.
- **The ladder**: each canary at three strengths (Reduced, Intermediate, Deployed). The weak rung falls first, as early warning.
- **Claims**: Calibration leads at most to Watch, Implementation to a Hold on that engine, Algorithm (confirmed by two independent engines) to an Advisory that supports a notice a person signs.
- **Honey records**: decoy rows nobody can open; any read means someone is walking the store. They detect key theft, not cryptanalysis.

Automation only adds protection. Declaring a break is a signed act by the root.

## 8. Break day

Suppose ML-KEM-768 is weakened.

1. **Detect.** A canary or a published result raises it. Human judgement.
2. **Sign.** The operator signs notice N+1 from the offline root: ML-KEM-768 plus everything retired before.
3. **Distribute.** The same file reaches every SDK, switch and party over the channel that carries certificates.
4. **Apply.** Profiles resting on ML-KEM-768 alone are retired; `HYBRID` stays secure through X25519 but is no longer preferred; the first intact profile becomes active.
5. **Refuse at the edge.** Messages, tokens and certificates under a retired suite are refused at the next check.
6. **Re-seal.** The sender seals again under the new active profile and the payment completes.

Had the notice retired X25519 instead, `HYBRID` would still hold through ML-KEM-768. Only a notice naming both halves of a pair, or AES-256-GCM, takes a hybrid out.

## 9. Refusals

| Error | Cause | Action |
|---|---|---|
| `Policy` | Retired or unconfigured suite, or no profile shared with the next hop | Apply the notice; add a fallback both sides hold; certify the missing suite |
| `Trust` | Window, role, revocation, wrong recipient or destination, or no switch on the path | Check clocks, certificates and routing |
| `Verify` | Signature, data key commitment or body authentication failed | Reject; do not retry blindly |
| `Replayed` | Message already accepted | Treat as a duplicate |
| `Store` | Replay store full, locked or unwritable | Stop accepting; the message was not accepted |

## 10. In one line

Pick a hybrid profile you trust, list fallbacks that share as few algorithms with it as possible, keep the root key offline, watch the canary signals, and rehearse one break notice before you need it.
