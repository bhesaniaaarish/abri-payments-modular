// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! End-to-end flows: issuer, SDK at bank A, central switch, bank B.

use std::collections::BTreeSet;

use abri_payments_modular::agility::{BreakNotice, Profile};
use abri_payments_modular::envelope::{Envelope, Message};
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::runtime::{Mode, Runtime};
use abri_payments_modular::sandbox::{Layout, Network, BANK_B, SWITCH, T0};
use abri_payments_modular::suite::{KemSuite, Primitive, SigSuite};
use abri_payments_modular::Error;

const NOW: u64 = T0 + 1000;
const PAYMENT: u16 = 1;

fn net() -> Network {
    Runtime::new(Mode::ReportOnly).unwrap();
    Network::new(&Layout::default()).unwrap()
}

fn message(n: &Network) -> Message {
    Message {
        tokens: vec![n.token(NOW - 10, b"voucher:500").unwrap()],
        payload: b"pay 500 from acct-1 to acct-2".to_vec(),
    }
}

#[test]
fn every_switch_mode_delivers_and_verifies_end_to_end() {
    for mode in [
        SwitchMode::Route,
        SwitchMode::InspectRoute,
        SwitchMode::Translate,
    ] {
        let mut n = net();
        let m = message(&n);
        let env = n.bank_a.seal(BANK_B, PAYMENT, &m, NOW, 600).unwrap();
        let wire = env.to_bytes();
        let inbound = Envelope::from_bytes(&wire).unwrap();
        let out = n.switch.forward(&inbound, mode, NOW + 1).unwrap();
        assert_eq!(out.destination, BANK_B);
        let delivered = Envelope::from_bytes(&out.envelope.to_bytes()).unwrap();
        let opened = n.bank_b.open(&delivered, NOW + 2).unwrap();
        assert_eq!(opened.message, m, "{mode:?}");
        assert_eq!(opened.header.author, "bank-a");
        match mode {
            SwitchMode::Translate => {
                assert_eq!(opened.header.sender, SWITCH);
                assert_eq!(opened.header.prior, Some(inbound.content_digest()));
                assert_ne!(delivered.content_digest(), inbound.content_digest());
            }
            _ => {
                assert_eq!(opened.header.sender, "bank-a");
                assert_eq!(delivered.content_digest(), inbound.content_digest());
            }
        }
        // Replay at both hops.
        assert_eq!(
            n.bank_b.open(&delivered, NOW + 3).unwrap_err(),
            Error::Replayed
        );
        assert_eq!(
            n.switch.forward(&inbound, mode, NOW + 3).unwrap_err(),
            Error::Replayed
        );
    }
}

#[test]
fn a_bank_refuses_a_message_that_skipped_the_switch() {
    let n = net();
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let mut n = n;
    // Wrapped for the switch, so bank B cannot even unwrap it.
    assert!(n.bank_b.open(&env, NOW).is_err());
}

#[test]
fn tampering_anywhere_is_refused() {
    let mut n = net();
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let wire = env.to_bytes();
    // Flip one byte at a spread of offsets: decoding or verification must fail at the switch.
    let step = wire.len() / 97;
    for i in (4..wire.len()).step_by(step.max(1)) {
        let mut w = wire.clone();
        w[i] ^= 0x01;
        if let Ok(e) = Envelope::from_bytes(&w) {
            assert!(
                n.switch.forward(&e, SwitchMode::Translate, NOW).is_err(),
                "byte {i} flipped and accepted"
            );
        }
    }
    // The untouched envelope still goes through: no flip above consumed its replay slot.
    n.switch.forward(&env, SwitchMode::Translate, NOW).unwrap();
}

#[test]
fn the_destination_cannot_be_changed_in_transit() {
    let mut n = net();
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    // Rewrite the destination in the cleartext header (same length, so it still decodes).
    let mut w = out.envelope.to_bytes();
    let at = w.windows(6).position(|x| x == b"bank-b").unwrap();
    w[at..at + 6].copy_from_slice(b"bank-c");
    let e = Envelope::from_bytes(&w).unwrap();
    assert_eq!(e.header.destination, "bank-c");
    // Bank B refuses it as addressed elsewhere; a bank C would fail the sender signature.
    assert!(n.bank_b.open(&e, NOW).is_err());
    n.bank_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn expired_future_and_overlong_messages_are_refused() {
    let mut n = net();
    let m = Message {
        tokens: vec![],
        payload: b"status".to_vec(),
    };
    let env = n.bank_a.seal(BANK_B, PAYMENT, &m, NOW, 60).unwrap();
    assert!(matches!(
        n.switch.forward(&env, SwitchMode::Route, NOW + 60),
        Err(Error::Trust(_))
    ));
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &m, NOW + 10_000, 60)
        .unwrap();
    assert!(matches!(
        n.switch.forward(&env, SwitchMode::Route, NOW),
        Err(Error::Trust(_))
    ));
    assert!(n.bank_a.seal(BANK_B, PAYMENT, &m, NOW, 0).is_err());
    assert!(n
        .bank_a
        .seal(BANK_B, PAYMENT, &m, NOW, 10 * 24 * 3600)
        .is_err());
}

#[test]
fn a_bad_or_expired_token_stops_the_sdk_and_the_switch() {
    let n = net();
    let m = message(&n);
    // The token expires an hour after NOW - 10.
    assert!(matches!(
        n.bank_a.seal(BANK_B, PAYMENT, &m, NOW + 4000, 600),
        Err(Error::Trust(_))
    ));
    // A token whose claims were edited fails its signature.
    let t = n.token(NOW, b"voucher:500").unwrap();
    let mut raw = t.to_bytes();
    let at = raw.windows(11).position(|w| w == b"voucher:500").unwrap();
    raw[at + 8] = b'9';
    let forged = abri_payments_modular::issuer::IssuedToken::from_bytes(&raw).unwrap();
    let bad = Message {
        tokens: vec![forged],
        payload: vec![],
    };
    assert!(matches!(
        n.bank_a.seal(BANK_B, PAYMENT, &bad, NOW, 600),
        Err(Error::Verify(_))
    ));
}

#[test]
fn revoking_the_issuer_cuts_every_token() {
    let mut n = net();
    let m = message(&n);
    let env = n.bank_a.seal(BANK_B, PAYMENT, &m, NOW, 600).unwrap();
    // The issuer certificate is serial 1 in the sandbox.
    let r = n.root.revoke(1, NOW, BTreeSet::from([1])).unwrap();
    n.switch.party().trust.apply_revocation(&r).unwrap();
    assert!(n.switch.forward(&env, SwitchMode::Translate, NOW).is_err());
    // Route mode does not read the tokens, so it still forwards; bank B then refuses.
    let mut n2 = net();
    let env = n2
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n2), NOW, 600)
        .unwrap();
    let out = n2.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    let r = n2.root.revoke(1, NOW, BTreeSet::from([1])).unwrap();
    n2.bank_b.party().trust.apply_revocation(&r).unwrap();
    assert!(n2.bank_b.open(&out.envelope, NOW).is_err());
    // A stale list is refused.
    assert!(n2.bank_b.party().trust.apply_revocation(&r).is_err());
}

#[test]
fn a_break_notice_moves_every_party_to_the_fallback() {
    let mut n = net();
    assert_eq!(n.bank_a.party().active_profile().unwrap(), Profile::HYBRID);
    let notice = BreakNotice::issue(
        &n.root,
        1,
        NOW,
        BTreeSet::from([Primitive::X25519, Primitive::EcdsaP384]),
    )
    .unwrap();
    let wire = notice.to_bytes();
    let notice = BreakNotice::from_bytes(&wire).unwrap();
    for p in [n.bank_a.party(), n.switch.party(), n.bank_b.party()] {
        let anchor = p.trust.anchor().clone();
        assert!(p.policy.apply(&anchor, &notice).unwrap());
        assert_eq!(p.active_profile().unwrap(), Profile::PURE_PQ);
        assert!(p.policy.apply(&anchor, &notice).is_err(), "replayed notice");
    }
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    assert_eq!(env.wrap.kem, KemSuite::MlKem1024);
    let out = n.switch.forward(&env, SwitchMode::Translate, NOW).unwrap();
    assert_eq!(out.envelope.wrap.kem, KemSuite::MlKem1024);
    n.bank_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn a_hybrid_survives_one_broken_component() {
    let mut n = net();
    let notice =
        BreakNotice::issue(&n.root, 1, NOW, BTreeSet::from([Primitive::MlKem768])).unwrap();
    let anchor = n.bank_b.party().trust.anchor().clone();
    // Bank B learns of the break; the SDK has not yet. A hybrid ML-KEM-768 + X25519 message
    // still decrypts at B: X25519 is intact, so the suite is secure though no longer preferred.
    n.bank_b.party().policy.apply(&anchor, &notice).unwrap();
    assert_eq!(
        n.bank_b.party().active_profile().unwrap(),
        Profile::NIST_HYBRID
    );
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    n.bank_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn a_forged_notice_is_ignored() {
    let mut n = net();
    let other = Network::new(&Layout::default()).unwrap();
    let forged =
        BreakNotice::issue(&other.root, 1, NOW, BTreeSet::from([Primitive::MlKem1024])).unwrap();
    let anchor = n.bank_a.party().trust.anchor().clone();
    assert!(matches!(
        n.bank_a.party().policy.apply(&anchor, &forged),
        Err(Error::Verify(_))
    ));
}

#[test]
fn the_switch_translates_between_suites() {
    // Bank A holds only the hybrid profile, bank B only pure NIST.
    let layout = Layout {
        bank_a: vec![Profile::HYBRID],
        switch: vec![Profile::HYBRID, Profile::PURE_PQ],
        bank_b: vec![Profile::PURE_PQ],
    };
    let mut n = Network::new(&layout).unwrap();
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    assert_eq!(env.wrap.kem, KemSuite::MlKem768X25519);
    // Route: the data key is re-wrapped under ML-KEM-1024, but the sender signature stays
    // the hybrid ML-DSA-65 + ECDSA, which bank B does not accept.
    let routed = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    assert_eq!(routed.envelope.wrap.kem, KemSuite::MlKem1024);
    assert!(matches!(
        n.bank_b.open(&routed.envelope, NOW),
        Err(Error::Policy(_))
    ));
    // Translate on a fresh message: the switch re-seals with its pure NIST credential.
    let env = n
        .bank_a
        .seal(BANK_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Translate, NOW).unwrap();
    assert_eq!(out.envelope.wrap.kem, KemSuite::MlKem1024);
    // The author signature (hybrid, from bank A) stays inside and is still verified: bank B
    // accepts any unbroken signature suite for the author, and its own suites for the outside.
    let opened = n.bank_b.open(&out.envelope, NOW).unwrap();
    assert_eq!(opened.header.author, "bank-a");
    assert_eq!(opened.header.sender, SWITCH);
    let _: SigSuite = SigSuite::MlDsa87;
}
