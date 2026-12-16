// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Party A pays party B through the central switch, with a token from a third-party issuer.
//! Run with `cargo run --offline --example quickstart`.

use abri_payments_modular::envelope::{Envelope, Message};
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::runtime::{Mode, Runtime};
use abri_payments_modular::sandbox::{Layout, Network, PARTY_B, T0};
use abri_payments_modular::Result;

fn main() -> Result<()> {
    // 1. Refuse to run unless the module is in FIPS mode (ReportOnly for a non-FIPS build).
    let mode = if cfg!(feature = "fips") {
        Mode::RequireFips
    } else {
        Mode::ReportOnly
    };
    let rt = Runtime::new(mode)?;
    println!("AWS-LC {} FIPS mode: {}", rt.version(), rt.fips());

    // 2. A sandbox network: trust root, issuer, SDK at party A, switch, party B.
    let mut net = Network::new(&Layout::default())?;
    let now = T0 + 1000;

    // 3. The issuer signs a token; the SDK verifies it before authoring the payment.
    let token = net.token(now, b"voucher:500")?;
    let msg = Message {
        tokens: vec![token],
        payload: b"pay 500 from acct-1 to acct-2".to_vec(),
    };
    let env = net.party_a.seal(PARTY_B, 1, &msg, now, 600)?;
    let wire = env.to_bytes();
    println!("party A sealed {} bytes for the switch", wire.len());

    // 4. The switch translates: decrypts, checks the author and the token, re-seals to party B.
    let inbound = Envelope::from_bytes(&wire)?;
    let out = net
        .switch
        .forward(&inbound, SwitchMode::Translate, now + 1)?;
    println!(
        "switch re-sealed for {} ({} bytes)",
        out.destination,
        out.envelope.to_bytes().len()
    );

    // 5. Party B opens it and sees party A as author and the switch as sender.
    let opened = net.party_b.open(&out.envelope, now + 2)?;
    println!(
        "party B opened: author {}, sender {}, payload {:?}",
        opened.header.author,
        opened.header.sender,
        String::from_utf8_lossy(&opened.message.payload)
    );
    Ok(())
}
