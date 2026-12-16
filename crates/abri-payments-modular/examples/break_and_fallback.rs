// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The trust root announces that X25519 and ECDSA P-384 are broken; every party moves from the
//! hybrid profile to pure ML-KEM-1024 and ML-DSA-87 without a code change.
//! Run with `cargo run --offline --example break_and_fallback`.

use std::collections::BTreeSet;

use abri_payments_modular::agility::BreakNotice;
use abri_payments_modular::envelope::Message;
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::sandbox::{Layout, Network, PARTY_B, T0};
use abri_payments_modular::suite::Primitive;
use abri_payments_modular::Result;

fn main() -> Result<()> {
    let mut net = Network::new(&Layout::default())?;
    let now = T0 + 1000;
    let msg = Message {
        tokens: vec![],
        payload: b"status".to_vec(),
    };

    let before = net.party_a.seal(PARTY_B, 2, &msg, now, 600)?;
    println!("before: {:?}", before.wrap.kem);

    let notice = BreakNotice::issue(
        &net.root,
        1,
        now,
        BTreeSet::from([Primitive::X25519, Primitive::EcdsaP384]),
    )?;
    let wire = notice.to_bytes();
    for party in [
        net.party_a.participant(),
        net.switch.participant(),
        net.party_b.participant(),
    ] {
        let anchor = party.trust.anchor().clone();
        let changed = party
            .policy
            .apply(&anchor, &BreakNotice::from_bytes(&wire)?, now)?;
        println!(
            "{} switched: {changed}, now {:?}",
            party.id(),
            party.active_profile(now)?
        );
    }

    let after = net.party_a.seal(PARTY_B, 2, &msg, now, 600)?;
    println!("after: {:?}", after.wrap.kem);
    let out = net.switch.forward(&after, SwitchMode::Translate, now)?;
    net.party_b.open(&out.envelope, now)?;
    println!("delivered under the fallback profile");
    Ok(())
}
