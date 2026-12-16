# Use cases and sample flows

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

Every flow below runs in `tests/flows.rs` or the examples. Times are Unix seconds; `now` is passed by the caller.

## Who uses it for what

| User | Uses it to |
|---|---|
| A bank sending payments | Embed the SDK: verify tokens, author and seal instructions |
| A central switch or clearing house | Route or translate between member banks without trusting them, and without being able to forge them |
| A receiving bank | Verify author, switch and tokens before acting |
| A token issuer (voucher, entitlement, consent, limit) | Prove that a token came from it, with keys that rotate per window |
| A scheme operator | Hold the one source of trust, revoke parties, retire algorithms |

Typical message kinds: credit transfer, request to pay, return, status, mandate, token redemption. The crate treats the payload as opaque bytes; the `kind` field lets the application tell them apart.

## Flow 1: simple routing (bank A, switch, bank B)

```text
SDK (bank A)                      switch                              bank B
  verify tokens
  author-sign (dest = bank B)
  encrypt body, sign as sender
  wrap data key to switch, hop-sign
           ──── envelope ────▶
                                  check window, replay
                                  verify sender (SDK) and hop
                                  unwrap data key, check commitment
                                  wrap data key to bank B, hop-sign
                                            ──── envelope ────▶
                                                                    check window, destination
                                                                    verify sender (SDK), hop (switch)
                                                                    unwrap, decrypt
                                                                    verify author, tokens, replay
```

```rust,ignore
let env = sdk.seal("bank-b", KIND_PAYMENT, &msg, now, 600)?;
let out = switch.forward(&env, SwitchMode::Route, now)?;
let opened = bank_b.open(&out.envelope, now)?;
```

The switch never decrypts the body. The content digest is the same at both hops.

## Flow 2: decrypt, verify issuer signature, re-encrypt for bank B (translate)

```text
SDK (bank A) ── envelope ──▶ switch: unwrap, decrypt, verify author and every token,
                                     new data key, encrypt again, sign as sender with
                                     prior = inbound digest, wrap to bank B, hop-sign
                                  ── envelope ──▶ bank B: verify switch as sender and hop,
                                                          decrypt, verify bank A as author,
                                                          verify tokens
```

```rust,ignore
let out = switch.forward(&env, SwitchMode::Translate, now)?;
assert_eq!(out.envelope.header.prior, Some(env.content_digest()));
```

Use translate when the switch must check tokens before accepting liability, when bank A and bank B use different profiles, or when bank B should see the switch as its counterparty.

## Flow 3: inspect and route

The switch decrypts and checks author and tokens, as in translate, then forwards the original body with only the data key re-wrapped. Bank B still sees bank A as sender. Use it when the switch must screen content but the body should stay byte-identical end to end.

## Flow 4: third-party token in a payment

```rust,ignore
// Issuer, once per window:
let (delegation, token_key) = issuer.delegate(SigSuite::MlDsa65, account, day, start, end)?;
// Issuer, per token:
let token = Issuer::issue(&delegation, &token_key, now, now + 3600, b"voucher:500")?;
// Bank A:
let msg = Message { tokens: vec![token], payload };
```

The SDK refuses to seal if a token fails; the switch (inspect, translate) and bank B check again. A token is bound to the issuer, its delegated key and its window.

## Flow 5: primary suite, break, automatic fallback

```rust,ignore
let policy = AlgorithmPolicy::new(Profile::HYBRID, &[Profile::NIST_HYBRID, Profile::PURE_PQ])?;
// later, the operator publishes:
let notice = BreakNotice::issue(&root, 1, now, BTreeSet::from([Primitive::X25519, Primitive::EcdsaP384]))?;
// every party:
party.policy.apply(&anchor, &BreakNotice::from_bytes(&wire)?)?;
```

After the notice, `seal` picks ML-KEM-1024 and ML-DSA-87, messages already sealed under the hybrid still open (ML-KEM-768 and ML-DSA-65 are intact), and a forged or replayed notice is refused.

## Flow 6: banks on different profiles

Bank A holds only the hybrid profile; bank B holds only pure post-quantum keys. Route mode re-wraps the data key under ML-KEM-1024 but keeps bank A's hybrid sender signature, which bank B does not accept. Translate mode re-seals with the switch's pure post-quantum credential; the author signature by bank A stays inside and still verifies. Translate is the bridge between profiles.

## Flow 7: revocation

```rust,ignore
let list = root.revoke(seq, now, BTreeSet::from([issuer_serial]))?;
party.trust.apply_revocation(&list)?;
```

Every token of the issuer fails from then on, at every party that applied the list.

## What each party refuses

| Case | Refused by | Error |
|---|---|---|
| Message sent from bank A directly to bank B | Bank B | trust or crypto |
| Destination rewritten in transit | Bank B (wrong destination) or any other bank (sender signature) | trust or verify |
| Any byte changed | First receiver | format, verify or crypto |
| Same message twice | Switch and bank B | replayed |
| Expired, from the future, or longer than the lifetime limit | Every receiver | trust |
| Expired or edited token | SDK, switch (inspect, translate), bank B | trust or verify |
| Revoked party or issuer | Every party that applied the list | trust |
| Broken or unconfigured suite | Receiver | policy |
| Forged or stale break notice | Every party | verify or policy |
