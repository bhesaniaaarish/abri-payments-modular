// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A complete in-process network for tests, examples, benchmarks and first experiments:
//! one trust root, one issuer, an SDK at bank A, a central switch, bank B.
//!
//! Every key is generated fresh and every store is in memory. Production deployments build
//! the same objects from keys held in their own key stores and certificates issued by their
//! own root ceremony; see `docs/IMPLEMENTATION.md`.

use crate::agility::{AlgorithmPolicy, Profile};
use crate::error::Result;
use crate::issuer::{Delegation, IssuedToken, Issuer};
use crate::party::{Bank, Credential, Party, Sdk, Switch};
use crate::replay::MemoryReplay;
use crate::suite::{KemSecretKey, SigSuite, SigningKey};
use crate::trust::{CertificateRequest, Role, TrustRoot, TrustStore};

/// Identifier of the issuer in the sandbox.
pub const ISSUER: &str = "issuer-1";
/// Identifier of the SDK at the sending bank.
pub const BANK_A: &str = "bank-a";
/// Identifier of the central switch.
pub const SWITCH: &str = "switch";
/// Identifier of the receiving bank.
pub const BANK_B: &str = "bank-b";
/// Start of every certificate window in the sandbox.
pub const T0: u64 = 1_800_000_000;
/// Length of every certificate window in the sandbox: one year.
pub const YEAR: u64 = 365 * 24 * 3600;

/// Which profiles each party holds keys for and prefers.
#[derive(Clone, Debug)]
pub struct Layout {
    /// Profiles of bank A's SDK, preferred first.
    pub bank_a: Vec<Profile>,
    /// Profiles of the switch, preferred first.
    pub switch: Vec<Profile>,
    /// Profiles of bank B, preferred first.
    pub bank_b: Vec<Profile>,
}

impl Default for Layout {
    fn default() -> Self {
        let all = vec![Profile::HYBRID, Profile::NIST_HYBRID, Profile::PURE_PQ];
        Self {
            bank_a: all.clone(),
            switch: all.clone(),
            bank_b: all,
        }
    }
}

/// The sandbox network.
#[derive(Debug)]
pub struct Network {
    /// The trust root (keep it offline in production).
    pub root: TrustRoot,
    /// The issuer.
    pub issuer: Issuer,
    /// The issuer's delegation for its current token key.
    pub delegation: Delegation,
    /// The current token key.
    pub token_key: SigningKey,
    /// The SDK at bank A.
    pub bank_a: Sdk,
    /// The central switch.
    pub switch: Switch,
    /// Bank B.
    pub bank_b: Bank,
    /// A trust store with every certificate, for building more parties.
    pub trust: TrustStore,
    serial: u64,
}

impl Network {
    /// Builds the network with the given layout.
    ///
    /// # Errors
    ///
    /// Any error of key generation or certification.
    pub fn new(layout: &Layout) -> Result<Self> {
        let root = TrustRoot::new(SigningKey::generate(SigSuite::MlDsa87EcdsaP384)?);
        let mut trust = TrustStore::new(root.anchor().clone());
        let mut serial = 0u64;
        let mut certify = |trust: &mut TrustStore,
                           id: &str,
                           role: Role,
                           p: Profile,
                           kem: bool|
         -> Result<Credential> {
            serial += 1;
            let sig = SigningKey::generate(p.sig)?;
            let kem = if kem {
                Some(KemSecretKey::generate(p.kem)?)
            } else {
                None
            };
            let cert = root.certify(CertificateRequest {
                serial,
                subject: id.to_owned(),
                role,
                not_before: T0,
                not_after: T0 + YEAR,
                sig_key: sig.public().clone(),
                kem_key: kem.as_ref().map(|k| k.public().clone()),
            })?;
            trust.add_certificate(cert.clone())?;
            Credential::new(cert, sig, kem)
        };
        let issuer_cred_key = certify(&mut trust, ISSUER, Role::Issuer, Profile::PURE_PQ, false)?;
        let mut a = Vec::new();
        for p in &layout.bank_a {
            a.push(certify(&mut trust, BANK_A, Role::Sdk, *p, false)?);
        }
        let mut s = Vec::new();
        for p in &layout.switch {
            s.push(certify(&mut trust, SWITCH, Role::Switch, *p, true)?);
        }
        let mut b = Vec::new();
        for p in &layout.bank_b {
            b.push(certify(&mut trust, BANK_B, Role::Bank, *p, true)?);
        }
        let issuer_sig = issuer_cred_key.into_signing_key();
        let mut seed = [0u8; 64];
        aws_lc_rs::rand::fill(&mut seed)?;
        let issuer = Issuer::new(ISSUER, issuer_sig, &seed, 1)?;
        let (delegation, token_key) = issuer.delegate(SigSuite::MlDsa65, 0, 0, T0, T0 + YEAR)?;
        let party = |id: &str, role, creds, profiles: &[Profile]| -> Result<Party> {
            Party::new(
                id,
                role,
                creds,
                trust.clone(),
                AlgorithmPolicy::new(profiles[0], &profiles[1..])?,
                Box::new(MemoryReplay::new(1 << 20)),
            )
        };
        let bank_a = Sdk::new(party(BANK_A, Role::Sdk, a, &layout.bank_a)?, SWITCH)?;
        let switch = Switch::new(party(SWITCH, Role::Switch, s, &layout.switch)?)?;
        let bank_b = Bank::new(party(BANK_B, Role::Bank, b, &layout.bank_b)?)?;
        Ok(Self {
            root,
            issuer,
            delegation,
            token_key,
            bank_a,
            switch,
            bank_b,
            trust,
            serial,
        })
    }

    /// Issues a token from the sandbox issuer valid for an hour from `now`.
    ///
    /// # Errors
    ///
    /// Any error of [`Issuer::issue`].
    pub fn token(&self, now: u64, claims: &[u8]) -> Result<IssuedToken> {
        Issuer::issue(&self.delegation, &self.token_key, now, now + 3600, claims)
    }

    /// Next unused certificate serial.
    pub fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }
}
