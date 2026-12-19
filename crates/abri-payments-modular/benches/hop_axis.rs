// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Interleaved A/B timing of the hop axis: the same flow with the hop signed under the profile
//! credential and with the hop at `HOP_SIG`, alternated run by run so both see the same machine
//! load. Run with `cargo bench --offline --bench hop_axis`. Prints a Markdown table of medians.

use abri_payments_modular::agility::Profile;
use abri_payments_modular::envelope::Message;
use abri_payments_modular::party::SwitchMode;
use abri_payments_modular::runtime::{Mode, Runtime};
use abri_payments_modular::sandbox::{Layout, Network, HOP_SIG, PARTY_B, T0};
use std::time::Instant;
const NOW: u64 = T0 + 1000;
fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}
fn main() {
    Runtime::new(Mode::ReportOnly).unwrap();
    println!("| Profile | Route before | Route hop axis | Open before | Open hop axis |");
    println!("|---|---:|---:|---:|---:|");
    for (name, p) in [
        ("HYBRID", Profile::HYBRID),
        ("NIST_HYBRID", Profile::NIST_HYBRID),
        ("PURE_PQ", Profile::PURE_PQ),
    ] {
        let l = Layout {
            party_a: vec![p],
            switch: vec![p],
            party_b: vec![p],
        };
        let mut nets = [
            Network::new(&l).unwrap(),
            Network::with_hop(&l, HOP_SIG).unwrap(),
        ];
        let m = Message {
            tokens: vec![],
            payload: vec![0x42; 512],
        };
        let mut r = [vec![], vec![]];
        let mut o = [vec![], vec![]];
        for i in 0..1200 {
            for k in [i % 2, 1 - i % 2] {
                let n = &mut nets[k];
                let e = n.party_a.seal(PARTY_B, 1, &m, NOW, 600).unwrap();
                let t = Instant::now();
                let out = n.switch.forward(&e, SwitchMode::Route, NOW).unwrap();
                let dr = t.elapsed().as_secs_f64() * 1e6;
                let t = Instant::now();
                n.party_b.open(&out.envelope, NOW).unwrap();
                let dop = t.elapsed().as_secs_f64() * 1e6;
                if i >= 100 {
                    r[k].push(dr);
                    o[k].push(dop);
                }
            }
        }
        let (r0, r1, o0, o1) = (
            med(r[0].clone()),
            med(r[1].clone()),
            med(o[0].clone()),
            med(o[1].clone()),
        );
        println!(
            "| {name} | {r0:.0} | {r1:.0} ({:+.0}%) | {o0:.0} | {o1:.0} ({:+.0}%) |",
            (r1 / r0 - 1.0) * 100.0,
            (o1 / o0 - 1.0) * 100.0
        );
    }
}
