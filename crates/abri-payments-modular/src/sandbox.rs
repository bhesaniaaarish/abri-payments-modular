// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A complete in-process network for tests, examples, benchmarks and first experiments:
//! one trust root, one issuer, an SDK at party A, a central switch, party B.
//!
//! Every key is generated fresh and every store is in memory. Production deployments build
//! the same objects from keys held in their own key stores and certificates issued by their
//! own root ceremony; see `docs/IMPLEMENTATION.md`.

use crate::agility::{AlgorithmPolicy, Profile};
use crate::error::{Error, Result};
use crate::issuer::{Delegation, IssuedToken, Issuer};
use crate::party::{Credential, Participant, ReceivingParty, Sdk, Switch};
use crate::replay::MemoryReplay;
use crate::suite::{KemSecretKey, SigSuite, SigningKey};
use crate::trust::{CertificateRequest, Role, TrustRoot, TrustStore};

/// Identifier of the issuer in the sandbox.
pub const ISSUER: &str = "issuer-1";
/// Identifier of the SDK at the sending party.
pub const PARTY_A: &str = "party-a";
/// Identifier of the central switch.
pub const SWITCH: &str = "switch";
/// Identifier of the receiving party.
pub const PARTY_B: &str = "party-b";
/// Start of every certificate window in the sandbox.
pub const T0: u64 = 1_800_000_000;
/// Length of every certificate window in the sandbox: one year.
pub const YEAR: u64 = 365 * 24 * 3600;

/// Which profiles each party holds keys for and prefers.
#[derive(Clone, Debug)]
pub struct Layout {
    /// Profiles of party A's SDK, preferred first.
    pub party_a: Vec<Profile>,
    /// Profiles of the switch, preferred first.
    pub switch: Vec<Profile>,
    /// Profiles of party B, preferred first.
    pub party_b: Vec<Profile>,
}

impl Default for Layout {
    fn default() -> Self {
        let all = vec![Profile::HYBRID, Profile::NIST_HYBRID, Profile::PURE_PQ];
        Self {
            party_a: all.clone(),
            switch: all.clone(),
            party_b: all,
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
    /// The SDK at party A.
    pub party_a: Sdk,
    /// The central switch.
    pub switch: Switch,
    /// Party B.
    pub party_b: ReceivingParty,
    /// A trust store with every certificate, for building more parties.
    pub trust: TrustStore,
    serial: u64,
}

impl Network {
    /// Builds the network with the given layout.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when a party has an empty profile list; any error of key
    /// generation or certification.
    pub fn new(layout: &Layout) -> Result<Self> {
        if layout.party_a.is_empty() || layout.switch.is_empty() || layout.party_b.is_empty() {
            return Err(Error::Argument(
                "every participant needs at least one profile",
            ));
        }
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
        for p in &layout.party_a {
            a.push(certify(&mut trust, PARTY_A, Role::Sdk, *p, false)?);
        }
        let mut s = Vec::new();
        for p in &layout.switch {
            s.push(certify(&mut trust, SWITCH, Role::Switch, *p, true)?);
        }
        let mut b = Vec::new();
        for p in &layout.party_b {
            b.push(certify(&mut trust, PARTY_B, Role::Party, *p, true)?);
        }
        let (issuer_cert, issuer_sig) = issuer_cred_key.into_parts();
        let mut seed = [0u8; 64];
        aws_lc_rs::rand::fill(&mut seed)?;
        let issuer = Issuer::new(&issuer_cert, issuer_sig, &seed, 1)?;
        let (delegation, token_key) = issuer.delegate(SigSuite::MlDsa65, 0, 0, T0, T0 + YEAR)?;
        let party = |id: &str, role, creds, profiles: &[Profile]| -> Result<Participant> {
            Participant::new(
                id,
                role,
                creds,
                trust.clone(),
                AlgorithmPolicy::new(profiles[0], &profiles[1..])?,
                Box::new(MemoryReplay::new(1 << 20)),
            )
        };
        let party_a = Sdk::new(party(PARTY_A, Role::Sdk, a, &layout.party_a)?, SWITCH)?;
        let switch = Switch::new(party(SWITCH, Role::Switch, s, &layout.switch)?)?;
        let party_b = ReceivingParty::new(party(PARTY_B, Role::Party, b, &layout.party_b)?)?;
        Ok(Self {
            root,
            issuer,
            delegation,
            token_key,
            party_a,
            switch,
            party_b,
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
