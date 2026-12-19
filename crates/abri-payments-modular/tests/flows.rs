// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! End-to-end flows: issuer, SDK at party A, central switch, party B.

use std::collections::BTreeSet;

use abri_payments_modular::agility::{BreakNotice, HopPolicy, Profile};
use abri_payments_modular::envelope::{Envelope, Message};
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::runtime::{Mode, Runtime};
use abri_payments_modular::sandbox::{Layout, Network, HOP_SIG, PARTY_B, SWITCH, T0};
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
        let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
        let wire = env.to_bytes();
        let inbound = Envelope::from_bytes(&wire).unwrap();
        let out = n.switch.forward(&inbound, mode, NOW + 1).unwrap();
        assert_eq!(out.destination, PARTY_B);
        let delivered = Envelope::from_bytes(&out.envelope.to_bytes()).unwrap();
        let opened = n.party_b.open(&delivered, NOW + 2).unwrap();
        assert_eq!(opened.message, m, "{mode:?}");
        assert_eq!(opened.header.author, "party-a");
        match mode {
            SwitchMode::Translate => {
                assert_eq!(opened.header.sender, SWITCH);
                assert_eq!(opened.header.prior, Some(inbound.content_digest()));
                assert_ne!(delivered.content_digest(), inbound.content_digest());
            }
            _ => {
                assert_eq!(opened.header.sender, "party-a");
                assert_eq!(delivered.content_digest(), inbound.content_digest());
            }
        }
        // Replay at both hops.
        assert_eq!(
            n.party_b.open(&delivered, NOW + 3).unwrap_err(),
            Error::Replayed
        );
        assert_eq!(
            n.switch.forward(&inbound, mode, NOW + 3).unwrap_err(),
            Error::Replayed
        );
    }
}

#[test]
fn a_party_refuses_a_message_that_skipped_the_switch() {
    let n = net();
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let mut n = n;
    // Wrapped for the switch, so party B cannot even unwrap it.
    assert!(n.party_b.open(&env, NOW).is_err());
}

#[test]
fn tampering_anywhere_is_refused() {
    let mut n = net();
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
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
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    // Rewrite the destination in the cleartext header (same length, so it still decodes).
    let mut w = out.envelope.to_bytes();
    let at = w.windows(7).position(|x| x == b"party-b").unwrap();
    w[at..at + 7].copy_from_slice(b"party-c");
    let e = Envelope::from_bytes(&w).unwrap();
    assert_eq!(e.header.destination, "party-c");
    // Party B refuses it as addressed elsewhere; a party C would fail the sender signature.
    assert!(n.party_b.open(&e, NOW).is_err());
    n.party_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn expired_future_and_overlong_messages_are_refused() {
    let mut n = net();
    let m = Message {
        tokens: vec![],
        payload: b"status".to_vec(),
    };
    let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 60).unwrap();
    assert!(matches!(
        n.switch.forward(&env, SwitchMode::Route, NOW + 60),
        Err(Error::Trust(_))
    ));
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &m, NOW + 10_000, 60)
        .unwrap();
    assert!(matches!(
        n.switch.forward(&env, SwitchMode::Route, NOW),
        Err(Error::Trust(_))
    ));
    assert!(n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 0).is_err());
    assert!(n
        .party_a
        .seal(PARTY_B, PAYMENT, &m, NOW, 10 * 24 * 3600)
        .is_err());
}

#[test]
fn a_bad_or_expired_token_stops_the_sdk_and_the_switch() {
    let n = net();
    let m = message(&n);
    // The token expires an hour after NOW - 10.
    assert!(matches!(
        n.party_a.seal(PARTY_B, PAYMENT, &m, NOW + 4000, 600),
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
        n.party_a.seal(PARTY_B, PAYMENT, &bad, NOW, 600),
        Err(Error::Verify(_))
    ));
}

#[test]
fn revoking_the_issuer_cuts_every_token() {
    let mut n = net();
    let m = message(&n);
    let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
    // The issuer certificate is serial 1 in the sandbox.
    let r = n.root.revoke(1, NOW, BTreeSet::from([1])).unwrap();
    n.switch.participant().trust.apply_revocation(&r).unwrap();
    assert!(n.switch.forward(&env, SwitchMode::Translate, NOW).is_err());
    // Route mode does not read the tokens, so it still forwards; party B then refuses.
    let mut n2 = net();
    let env = n2
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n2), NOW, 600)
        .unwrap();
    let out = n2.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    let r = n2.root.revoke(1, NOW, BTreeSet::from([1])).unwrap();
    n2.party_b.participant().trust.apply_revocation(&r).unwrap();
    assert!(n2.party_b.open(&out.envelope, NOW).is_err());
    // A stale list is refused.
    assert!(n2.party_b.participant().trust.apply_revocation(&r).is_err());
}

#[test]
fn a_break_notice_moves_every_party_to_the_fallback() {
    let mut n = net();
    assert_eq!(
        n.party_a.participant().active_profile(NOW).unwrap(),
        Profile::HYBRID
    );
    let notice = BreakNotice::issue(
        &n.root,
        1,
        NOW,
        BTreeSet::from([Primitive::X25519, Primitive::EcdsaP384]),
    )
    .unwrap();
    let wire = notice.to_bytes();
    let notice = BreakNotice::from_bytes(&wire).unwrap();
    for p in [
        n.party_a.participant(),
        n.switch.participant(),
        n.party_b.participant(),
    ] {
        let anchor = p.trust.anchor().clone();
        assert!(p.policy.apply(&anchor, &notice, NOW).unwrap());
        assert_eq!(p.active_profile(NOW).unwrap(), Profile::PURE_PQ);
        assert!(
            p.policy.apply(&anchor, &notice, NOW).is_err(),
            "replayed notice"
        );
    }
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    assert_eq!(env.wrap.kem, KemSuite::MlKem1024);
    let out = n.switch.forward(&env, SwitchMode::Translate, NOW).unwrap();
    assert_eq!(out.envelope.wrap.kem, KemSuite::MlKem1024);
    n.party_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn a_hybrid_survives_one_broken_component() {
    let mut n = net();
    let notice =
        BreakNotice::issue(&n.root, 1, NOW, BTreeSet::from([Primitive::MlKem768])).unwrap();
    let anchor = n.party_b.participant().trust.anchor().clone();
    // Party B learns of the break; the SDK has not yet. A hybrid ML-KEM-768 + X25519 message
    // still decrypts at B: X25519 is intact, so the suite is secure though no longer preferred.
    n.party_b
        .participant()
        .policy
        .apply(&anchor, &notice, NOW)
        .unwrap();
    assert_eq!(
        n.party_b.participant().active_profile(NOW).unwrap(),
        Profile::NIST_HYBRID
    );
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    n.party_b.open(&out.envelope, NOW).unwrap();
}

#[test]
fn a_forged_notice_is_ignored() {
    let mut n = net();
    let other = Network::new(&Layout::default()).unwrap();
    let forged =
        BreakNotice::issue(&other.root, 1, NOW, BTreeSet::from([Primitive::MlKem1024])).unwrap();
    let anchor = n.party_a.participant().trust.anchor().clone();
    assert!(matches!(
        n.party_a.participant().policy.apply(&anchor, &forged, NOW),
        Err(Error::Verify(_))
    ));
}

#[test]
fn the_switch_translates_between_suites() {
    // Party A holds only the hybrid profile, party B only pure NIST.
    let layout = Layout {
        party_a: vec![Profile::HYBRID],
        switch: vec![Profile::HYBRID, Profile::PURE_PQ],
        party_b: vec![Profile::PURE_PQ],
    };
    let mut n = Network::new(&layout).unwrap();
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    assert_eq!(env.wrap.kem, KemSuite::MlKem768X25519);
    // Route: the data key is re-wrapped under ML-KEM-1024, but the sender signature stays
    // the hybrid ML-DSA-65 + ECDSA, which party B does not accept.
    let routed = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    assert_eq!(routed.envelope.wrap.kem, KemSuite::MlKem1024);
    assert!(matches!(
        n.party_b.open(&routed.envelope, NOW),
        Err(Error::Policy(_))
    ));
    // Translate on a fresh message: the switch re-seals with its pure NIST credential.
    let env = n
        .party_a
        .seal(PARTY_B, PAYMENT, &message(&n), NOW, 600)
        .unwrap();
    let out = n.switch.forward(&env, SwitchMode::Translate, NOW).unwrap();
    assert_eq!(out.envelope.wrap.kem, KemSuite::MlKem1024);
    // The author signature (hybrid, from party A) stays inside and is still verified: party B
    // accepts any unbroken signature suite for the author, and its own suites for the outside.
    let opened = n.party_b.open(&out.envelope, NOW).unwrap();
    assert_eq!(opened.header.author, "party-a");
    assert_eq!(opened.header.sender, SWITCH);
}

#[test]
fn every_named_profile_and_every_suite_works_end_to_end() {
    for p in Profile::NAMED {
        let layout = Layout {
            party_a: vec![p],
            switch: vec![p],
            party_b: vec![p],
        };
        let mut n = Network::new(&layout).unwrap();
        let m = message(&n);
        for mode in [SwitchMode::Route, SwitchMode::Translate] {
            let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
            assert_eq!(env.wrap.kem, p.kem);
            let out = n.switch.forward(&env, mode, NOW).unwrap();
            assert_eq!(
                n.party_b.open(&out.envelope, NOW).unwrap().message,
                m,
                "{p:?} {mode:?}"
            );
        }
        assert_eq!(
            p.nist_approved(),
            !p.primitives().contains(&Primitive::X25519)
        );
    }
    // Every suite pair, including those not named, through one custom profile each.
    for kem in KemSuite::ALL {
        for sig in SigSuite::ALL {
            let p = Profile { kem, sig };
            let layout = Layout {
                party_a: vec![p],
                switch: vec![p],
                party_b: vec![p],
            };
            let mut n = Network::new(&layout).unwrap();
            let m = Message {
                tokens: vec![],
                payload: b"x".to_vec(),
            };
            let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
            let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
            n.party_b.open(&out.envelope, NOW).unwrap();
        }
    }
}

#[test]
fn a_token_under_a_retired_suite_is_refused() {
    // Sandbox token keys are ML-DSA-65; issuer certificates are ML-DSA-87.
    let mut n = net();
    let m = message(&n);
    let notice = BreakNotice::issue(&n.root, 1, NOW, BTreeSet::from([Primitive::MlDsa65])).unwrap();
    let anchor = n.party_a.participant().trust.anchor().clone();
    n.party_a
        .participant()
        .policy
        .apply(&anchor, &notice, NOW)
        .unwrap();
    assert!(matches!(
        n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600),
        Err(Error::Policy(_))
    ));
    // Without tokens the same party still seals under its fallback profile.
    let bare = Message {
        tokens: vec![],
        payload: b"status".to_vec(),
    };
    n.party_a.seal(PARTY_B, PAYMENT, &bare, NOW, 600).unwrap();
}

#[test]
fn review_a01_a_message_no_receiver_could_open_is_refused_at_seal() {
    let n = net();
    let big = Message {
        tokens: vec![],
        payload: vec![0; abri_payments_modular::MAX_FIELD + 1],
    };
    assert!(matches!(
        n.party_a.seal(PARTY_B, PAYMENT, &big, NOW, 600),
        Err(Error::Argument(_))
    ));
    let t = n.token(NOW, b"x").unwrap();
    let many = Message {
        tokens: vec![t; 17],
        payload: vec![],
    };
    assert!(matches!(many.to_bytes(), Err(Error::Argument(_))));
}

#[test]
fn review_a04_a_notice_takes_effect_at_its_effective_time() {
    let mut n = net();
    let at = NOW + 3600;
    let notice = BreakNotice::issue(
        &n.root,
        1,
        at,
        BTreeSet::from([Primitive::X25519, Primitive::EcdsaP384]),
    )
    .unwrap();
    let p = n.party_a.participant();
    let anchor = p.trust.anchor().clone();
    assert!(
        p.policy.apply(&anchor, &notice, NOW).unwrap(),
        "the profile will change"
    );
    assert_eq!(
        p.active_profile(NOW).unwrap(),
        Profile::HYBRID,
        "not yet in force"
    );
    assert!(p.policy.pending(NOW).is_some());
    assert_eq!(
        p.active_profile(at).unwrap(),
        Profile::PURE_PQ,
        "in force at the cutover"
    );
    assert!(p.policy.pending(at).is_none());
}

#[test]
fn review_b02_an_empty_profile_list_is_an_error() {
    let layout = Layout {
        party_a: vec![],
        switch: vec![Profile::PURE_PQ],
        party_b: vec![Profile::PURE_PQ],
    };
    assert!(matches!(Network::new(&layout), Err(Error::Argument(_))));
}

#[test]
fn review_b06_a_revoked_participant_stops_sealing_itself() {
    let mut n = net();
    let serials: BTreeSet<u64> = (2..=4).collect(); // party A's three certificates in the sandbox
    let r = n.root.revoke(1, NOW, serials).unwrap();
    n.party_a.participant().trust.apply_revocation(&r).unwrap();
    let m = Message {
        tokens: vec![],
        payload: b"x".to_vec(),
    };
    assert!(matches!(
        n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600),
        Err(Error::Policy(_))
    ));
}

#[test]
fn review_b07_a_list_cannot_un_revoke() {
    let mut n = net();
    let r1 = n.root.revoke(1, NOW, BTreeSet::from([1, 2])).unwrap();
    let r2 = n.root.revoke(2, NOW, BTreeSet::from([2])).unwrap();
    let r3 = n.root.revoke(3, NOW, BTreeSet::from([1, 2, 3])).unwrap();
    let t = &mut n.party_b.participant().trust;
    t.apply_revocation(&r1).unwrap();
    assert!(matches!(t.apply_revocation(&r2), Err(Error::Trust(_))));
    t.apply_revocation(&r3).unwrap();
    assert!(t.is_revoked(1) && t.is_revoked(3));
}

#[test]
fn review_b04_a_malformed_key_is_refused_at_decode() {
    use abri_payments_modular::suite::{SigningKey, VerifyingKey};
    let k = SigningKey::generate(SigSuite::MlDsa65EcdsaP384).unwrap();
    let mut b = k.public().to_bytes();
    let last = b.len() - 1;
    b[last] ^= 0xFF; // corrupt the ECDSA point
    assert!(VerifyingKey::from_bytes(&b).is_err());
    VerifyingKey::from_bytes(&k.public().to_bytes()).unwrap();
}

#[test]
fn review_b09_an_issuer_key_must_match_its_certificate() {
    use abri_payments_modular::issuer::Issuer;
    use abri_payments_modular::suite::SigningKey;
    use abri_payments_modular::trust::{CertificateRequest, Role};
    let n = net();
    let key = SigningKey::generate(SigSuite::MlDsa87).unwrap();
    let other = SigningKey::generate(SigSuite::MlDsa87).unwrap();
    let cert = n
        .root
        .certify(CertificateRequest {
            serial: 900,
            subject: "issuer-9".into(),
            role: Role::Issuer,
            not_before: T0,
            not_after: T0 + 10,
            sig_key: key.public().clone(),
            kem_key: None,
        })
        .unwrap();
    assert!(Issuer::new(&cert, other, &[1u8; 32], 1).is_err());
    Issuer::new(&cert, key, &[1u8; 32], 1).unwrap();
}

// ---------------------------------------------------------------- the hop axis

fn pure_pq_layout() -> Layout {
    Layout {
        party_a: vec![Profile::PURE_PQ],
        switch: vec![Profile::PURE_PQ],
        party_b: vec![Profile::PURE_PQ],
    }
}

fn hop_net(layout: &Layout, sig: SigSuite) -> Network {
    Runtime::new(Mode::ReportOnly).unwrap();
    Network::with_hop(layout, sig).unwrap()
}

#[test]
fn the_hop_suite_is_independent_of_the_profile() {
    // The profile is PURE_PQ (ML-DSA-87); the hop layer runs on ML-DSA-44.
    let mut n = hop_net(&pure_pq_layout(), HOP_SIG);
    let m = Message {
        tokens: vec![],
        payload: b"hop axis".to_vec(),
    };
    assert_eq!(
        n.party_a.participant().hop_credentials()[0]
            .certificate()
            .sig_key()
            .suite(),
        HOP_SIG
    );
    let sdk_hop = n.party_a.participant().hop_credentials()[0]
        .certificate()
        .sig_key()
        .fingerprint();
    let switch_hop = n.switch.participant().hop_credentials()[0]
        .certificate()
        .sig_key()
        .fingerprint();
    let mut plain = Network::new(&pure_pq_layout()).unwrap();
    for mode in [SwitchMode::Route, SwitchMode::Translate] {
        let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
        // The SDK's author and sender signatures keep the profile suite; only the hop moved.
        assert_eq!(env.hop.signer_key, sdk_hop);
        let out = n.switch.forward(&env, mode, NOW).unwrap();
        assert_eq!(out.envelope.hop.signer_key, switch_hop);
        assert_eq!(n.party_b.open(&out.envelope, NOW).unwrap().message, m);
        // ML-DSA-44 in place of ML-DSA-87 on the hop: the envelope is smaller on every leg.
        let base = plain.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
        let base_out = plain.switch.forward(&base, mode, NOW).unwrap();
        assert!(env.to_bytes().len() < base.to_bytes().len());
        assert!(out.envelope.to_bytes().len() < base_out.envelope.to_bytes().len());
    }
}

#[test]
fn a_hop_certificate_is_signature_only_and_never_a_wrap_recipient() {
    use abri_payments_modular::suite::{KemSecretKey, SigningKey};
    use abri_payments_modular::trust::{CertificateRequest, Role};
    let mut n = hop_net(&pure_pq_layout(), HOP_SIG);
    let req = |role, kem: Option<&KemSecretKey>| CertificateRequest {
        serial: 950,
        subject: "switch-9".into(),
        role,
        not_before: T0,
        not_after: T0 + 10,
        sig_key: SigningKey::generate(HOP_SIG).unwrap().public().clone(),
        kem_key: kem.map(|k| k.public().clone()),
    };
    let kem = KemSecretKey::generate(Profile::PURE_PQ.kem).unwrap();
    // A hop certificate refuses a key establishment key, so no sender can wrap to it.
    assert!(n.root.certify_hop(req(Role::Switch, Some(&kem))).is_err());
    // Only an SDK or a switch signs hops.
    assert!(n.root.certify_hop(req(Role::Party, None)).is_err());
    assert!(n.root.certify_hop(req(Role::Issuer, None)).is_err());
    assert!(n.root.certify_hop(req(Role::Switch, None)).is_ok());
    // The ordinary rule is unchanged: a switch certificate still needs a key establishment key.
    assert!(n.root.certify(req(Role::Switch, None)).is_err());
    // The switch's hop certificate is in the store with no KEM key.
    let hop = n.switch.participant().hop_credentials()[0].certificate();
    assert!(hop.kem_key().is_none());
}

#[test]
fn an_unpinned_hop_suite_is_refused() {
    let mut n = hop_net(&pure_pq_layout(), HOP_SIG);
    // Party B pins its hop layer to ML-DSA-87 only, so the switch's ML-DSA-44 hop is refused
    // even though that suite is unretired.
    let b = n.party_b.participant();
    let pinned = b
        .policy
        .clone()
        .with_hop(HopPolicy::new(SigSuite::MlDsa87, &[]).unwrap());
    b.policy = pinned;

    let m = Message {
        tokens: vec![],
        payload: b"unpinned".to_vec(),
    };
    let env = n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();
    // The switch pins ML-DSA-44, so it accepts the SDK's hop and forwards.
    let out = n.switch.forward(&env, SwitchMode::Route, NOW).unwrap();
    // Party B refuses the switch's hop suite.
    assert!(matches!(
        n.party_b.open(&out.envelope, NOW),
        Err(Error::Policy(_))
    ));
}

#[test]
fn a_break_notice_that_retires_the_hop_suite_fails_closed() {
    let mut n = hop_net(&pure_pq_layout(), HOP_SIG);
    let m = Message {
        tokens: vec![],
        payload: b"break day".to_vec(),
    };
    n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600).unwrap();

    // The root retires ML-DSA-44, the hop suite. The profile (ML-DSA-87) is untouched.
    let mut broken = BTreeSet::new();
    broken.insert(Primitive::MlDsa44);
    let notice = BreakNotice::issue(&n.root, 1, T0, broken).unwrap();
    let anchor = n.root.anchor().clone();
    let a = n.party_a.participant();
    a.policy.apply(&anchor, &notice, NOW).unwrap();

    // The hop policy names ML-DSA-65 as its fallback, but this party holds no ML-DSA-65 hop
    // credential, so sealing refuses rather than reuse a retired suite.
    let hop = HopPolicy::new(SigSuite::MlDsa65, &[]).unwrap();
    let pinned = a.policy.clone().with_hop(hop);
    a.policy = pinned;
    assert!(matches!(
        n.party_a.seal(PARTY_B, PAYMENT, &m, NOW, 600),
        Err(Error::Policy(_))
    ));
}

#[test]
fn two_certificates_for_one_subject_and_role_resolve_by_fingerprint() {
    let mut n = hop_net(&pure_pq_layout(), HOP_SIG);
    let switch = n.switch.participant();
    let hop = switch.hop_credentials()[0].certificate().clone();
    // The hop certificate is a second certificate for the same subject and role.
    assert_eq!(hop.subject(), SWITCH);
    let found = n
        .trust
        .by_fingerprint(hop.subject(), hop.role(), &hop.sig_key().fingerprint(), NOW)
        .unwrap();
    assert_eq!(found.serial(), hop.serial());
    assert_eq!(found.sig_key().suite(), HOP_SIG);
}

#[test]
fn a_hop_policy_picks_its_next_suite_when_one_breaks() {
    let pol = HopPolicy::new(SigSuite::MlDsa44, &[SigSuite::MlDsa65]).unwrap();
    let mut broken = BTreeSet::new();
    assert_eq!(pol.choose(&broken), Some(SigSuite::MlDsa44));
    broken.insert(Primitive::MlDsa44);
    assert_eq!(pol.choose(&broken), Some(SigSuite::MlDsa65));
    broken.insert(Primitive::MlDsa65);
    assert_eq!(pol.choose(&broken), None);
    assert_eq!(
        HopPolicy::new(SigSuite::MlDsa44, &[SigSuite::MlDsa44]).unwrap_err(),
        Error::Argument("hop suite listed twice")
    );
}
