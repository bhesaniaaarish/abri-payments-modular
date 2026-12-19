// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Timing of every step of the flow for each profile. Run with
//! `cargo bench --offline --bench throughput`. Prints a Markdown table of median times, once with
//! the hop signed under the profile credential and once with the hop axis at `HOP_SIG`.

use std::time::{Duration, Instant};

use abri_payments_modular::agility::Profile;
use abri_payments_modular::envelope::Message;
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::runtime::{Mode, Runtime};
use abri_payments_modular::sandbox::{Layout, Network, HOP_SIG, PARTY_B, T0};
use abri_payments_modular::suite::{KemSecretKey, SigSuite, SigningKey};

const N: usize = 200;
const NOW: u64 = T0 + 1000;

fn median(mut v: Vec<Duration>) -> f64 {
    v.sort();
    v[v.len() / 2].as_secs_f64() * 1e6
}

fn time<F: FnMut()>(mut f: F) -> f64 {
    for _ in 0..10 {
        f();
    }
    median(
        (0..N)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed()
            })
            .collect(),
    )
}

fn main() {
    let rt = Runtime::new(Mode::ReportOnly).expect("module");
    println!(
        "AWS-LC {} (FIPS mode: {}), {N} runs each, median in microseconds\n",
        rt.version(),
        rt.fips()
    );
    for (title, hop) in [
        ("Hop signed under the profile credential", None),
        ("Hop axis at ML-DSA-44 (`Network::with_hop`)", Some(HOP_SIG)),
    ] {
        println!("### {title}\n");
        println!("| Profile | KEM keygen | Sig keygen | SDK seal | Switch route | Switch translate | Party B open | Envelope bytes | Without token |");
        println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
        for p in Profile::NAMED {
            row(p, hop);
        }
        println!();
    }
}

fn row(p: Profile, hop: Option<SigSuite>) {
    let layout = Layout {
        party_a: vec![p],
        switch: vec![p],
        party_b: vec![p],
    };
    let mut n = match hop {
        Some(sig) => Network::with_hop(&layout, sig),
        None => Network::new(&layout),
    }
    .expect("network");
    let m = Message {
        tokens: vec![n.token(NOW - 10, b"voucher:500").expect("token")],
        payload: vec![0x42; 512],
    };
    let kg = time(|| {
        KemSecretKey::generate(p.kem).expect("kem");
    });
    let sg = time(|| {
        SigningKey::generate(p.sig).expect("sig");
    });
    let seal = time(|| {
        n.party_a.seal(PARTY_B, 1, &m, NOW, 600).expect("seal");
    });
    let envs: Vec<_> = (0..N + 10)
        .map(|_| n.party_a.seal(PARTY_B, 1, &m, NOW, 600).expect("seal"))
        .collect();
    let size = envs[0].to_bytes().len();
    let bare = Message {
        tokens: vec![],
        payload: m.payload.clone(),
    };
    let bare_size = n
        .party_a
        .seal(PARTY_B, 1, &bare, NOW, 600)
        .expect("seal")
        .to_bytes()
        .len();
    let mut i = 0;
    let route = time(|| {
        n.switch
            .forward(&envs[i], SwitchMode::Route, NOW)
            .expect("route");
        i += 1;
    });
    let envs: Vec<_> = (0..N + 10)
        .map(|_| n.party_a.seal(PARTY_B, 1, &m, NOW, 600).expect("seal"))
        .collect();
    let mut outs = Vec::new();
    let mut i = 0;
    let translate = time(|| {
        outs.push(
            n.switch
                .forward(&envs[i], SwitchMode::Translate, NOW)
                .expect("translate")
                .envelope,
        );
        i += 1;
    });
    let mut i = 0;
    let open = time(|| {
        n.party_b.open(&outs[i], NOW).expect("open");
        i += 1;
    });
    println!(
        "| {} + {} | {kg:.0} | {sg:.0} | {seal:.0} | {route:.0} | {translate:.0} | {open:.0} | {size} | {bare_size} |",
        p.kem.name(),
        p.sig.name()
    );
}
