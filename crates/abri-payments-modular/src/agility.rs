// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Algorithm agility: a primary profile, ordered fallbacks, and automatic switch-over when a
//! signed break notice retires a primitive.
//!
//! The implementer picks a [`Profile`] (one key establishment suite and one signature suite)
//! as primary and lists fallbacks in order of preference. Parties hold certificates for every
//! profile they may need. When the trust root publishes a [`BreakNotice`] naming broken
//! primitives, every party that applies it:
//! - stops sealing, routing and accepting under any suite that uses a broken primitive;
//! - selects the first profile in its list whose primitives are all intact;
//! - refuses notices that are older than the newest one applied (no rollback).
//!
//! A notice is a statement by the root, so a party never acts on an unsigned rumour, and the
//! root cannot be skipped: an attacker who breaks one algorithm cannot forge a notice unless
//! it also breaks the root signature suite. Use a composite root suite for that reason.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::suite::{KemSuite, Primitive, SigSuite, VerifyingKey};
use crate::trust::TrustRoot;
use crate::wire::{Dec, Enc};

const NOTICE_CONTEXT: &[u8] = b"APM-BREAK-NOTICE-v1";
const NOTICE_MAGIC: &[u8; 4] = b"APMB";

/// A pair of suites used together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Profile {
    /// Key establishment suite.
    pub kem: KemSuite,
    /// Signature suite.
    pub sig: SigSuite,
}

impl Profile {
    /// Hybrid default: ML-KEM-768 with X25519 (X-Wing style), ML-DSA-65 with ECDSA P-384.
    pub const HYBRID: Profile = Profile {
        kem: KemSuite::MlKem768X25519,
        sig: SigSuite::MlDsa65EcdsaP384,
    };
    /// Every component NIST-approved, hybrid: ML-KEM-1024 with P-384, ML-DSA-87 with P-384.
    pub const NIST_HYBRID: Profile = Profile {
        kem: KemSuite::MlKem1024P384,
        sig: SigSuite::MlDsa87EcdsaP384,
    };
    /// Pure NIST post-quantum: ML-KEM-1024, ML-DSA-87.
    pub const PURE_PQ: Profile = Profile {
        kem: KemSuite::MlKem1024,
        sig: SigSuite::MlDsa87,
    };

    /// Every component NIST-approved, hybrid at category 3: ML-KEM-768 with ECDH P-256,
    /// ML-DSA-65 with ECDSA P-256.
    pub const NIST_HYBRID_P256: Profile = Profile {
        kem: KemSuite::MlKem768P256,
        sig: SigSuite::MlDsa65EcdsaP256,
    };
    /// Every component NIST-approved, hybrid at category 5: ML-KEM-1024 with ECDH P-521,
    /// ML-DSA-87 with ECDSA P-521.
    pub const NIST_HYBRID_P521: Profile = Profile {
        kem: KemSuite::MlKem1024P521,
        sig: SigSuite::MlDsa87EcdsaP521,
    };
    /// X-Wing style key establishment with ML-DSA-65 and Ed25519 signatures.
    pub const HYBRID_ED25519: Profile = Profile {
        kem: KemSuite::MlKem768X25519,
        sig: SigSuite::MlDsa65Ed25519,
    };
    /// Pure NIST post-quantum at category 3: ML-KEM-768, ML-DSA-65.
    pub const PURE_PQ_768: Profile = Profile {
        kem: KemSuite::MlKem768,
        sig: SigSuite::MlDsa65,
    };
    /// Pure NIST post-quantum at category 1 (smallest, fastest): ML-KEM-512, ML-DSA-44.
    pub const PURE_PQ_512: Profile = Profile {
        kem: KemSuite::MlKem512,
        sig: SigSuite::MlDsa44,
    };

    /// Every named profile.
    pub const NAMED: [Profile; 8] = [
        Self::HYBRID,
        Self::HYBRID_ED25519,
        Self::NIST_HYBRID,
        Self::NIST_HYBRID_P256,
        Self::NIST_HYBRID_P521,
        Self::PURE_PQ,
        Self::PURE_PQ_768,
        Self::PURE_PQ_512,
    ];

    /// True when every primitive of the profile is NIST-approved (no X25519).
    pub fn nist_approved(&self) -> bool {
        self.primitives().iter().all(|p| p.nist_approved())
    }

    /// Every primitive the profile depends on, with AES-256-GCM for the body.
    pub fn primitives(&self) -> BTreeSet<Primitive> {
        let mut s: BTreeSet<Primitive> = self.kem.primitives().iter().copied().collect();
        s.extend(self.sig.primitives().iter().copied());
        s.insert(Primitive::Aes256Gcm);
        s
    }
}

/// A root statement that primitives are broken, from a time on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakNotice {
    sequence: u64,
    effective_at: u64,
    broken: BTreeSet<Primitive>,
    signature: Vec<u8>,
}

impl BreakNotice {
    fn tbs(sequence: u64, effective_at: u64, broken: &BTreeSet<Primitive>) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(NOTICE_MAGIC)
            .u64(sequence)
            .u64(effective_at)
            .u8(broken.len() as u8);
        for p in broken {
            e.u8(p.code());
        }
        e.finish()
    }

    /// Issues a notice. The set is cumulative: name every primitive broken so far.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] on signing.
    pub fn issue(
        root: &TrustRoot,
        sequence: u64,
        effective_at: u64,
        broken: BTreeSet<Primitive>,
    ) -> Result<Self> {
        let signature = root.sign(NOTICE_CONTEXT, &Self::tbs(sequence, effective_at, &broken))?;
        Ok(Self {
            sequence,
            effective_at,
            broken,
            signature,
        })
    }

    /// The primitives named broken.
    pub fn broken(&self) -> &BTreeSet<Primitive> {
        &self.broken
    }

    /// Encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&Self::tbs(self.sequence, self.effective_at, &self.broken))
            .bytes(&self.signature);
        e.finish()
    }

    /// Strict decoding: codes strictly ascending.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut outer = Dec::new(b);
        let tbs = outer.bytes(64)?;
        let signature = outer.bytes(1 << 14)?.to_vec();
        outer.end()?;
        let mut d = Dec::new(tbs);
        if &d.array::<4>()? != NOTICE_MAGIC {
            return Err(Error::Format("not a break notice"));
        }
        let sequence = d.u64()?;
        let effective_at = d.u64()?;
        let n = d.u8()? as usize;
        let mut broken = BTreeSet::new();
        let mut last = 0u8;
        for _ in 0..n {
            let c = d.u8()?;
            if c <= last {
                return Err(Error::Format("codes not strictly ascending"));
            }
            last = c;
            broken.insert(Primitive::from_code(c)?);
        }
        d.end()?;
        Ok(Self {
            sequence,
            effective_at,
            broken,
            signature,
        })
    }
}

/// The algorithm policy of one party.
#[derive(Clone, Debug)]
pub struct AlgorithmPolicy {
    profiles: Vec<Profile>,
    broken: BTreeSet<Primitive>,
    sequence: u64,
    effective_at: u64,
}

impl AlgorithmPolicy {
    /// A policy with `primary` first, then `fallbacks` in order.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a repeated profile.
    pub fn new(primary: Profile, fallbacks: &[Profile]) -> Result<Self> {
        let mut profiles = vec![primary];
        for f in fallbacks {
            if profiles.contains(f) {
                return Err(Error::Argument("profile listed twice"));
            }
            profiles.push(*f);
        }
        Ok(Self {
            profiles,
            broken: BTreeSet::new(),
            sequence: 0,
            effective_at: 0,
        })
    }

    /// Verifies and applies a notice. Returns true when the active profile changed.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] for a bad signature; [`Error::Policy`] for a stale notice, for a notice
    /// that drops a primitive an earlier one named, or when no profile survives.
    pub fn apply(&mut self, anchor: &VerifyingKey, n: &BreakNotice) -> Result<bool> {
        anchor
            .verify(
                NOTICE_CONTEXT,
                &BreakNotice::tbs(n.sequence, n.effective_at, &n.broken),
                &n.signature,
            )
            .map_err(|_| Error::Verify("break notice signature"))?;
        if n.sequence <= self.sequence {
            return Err(Error::Policy("stale break notice"));
        }
        if !self.broken.is_subset(&n.broken) {
            return Err(Error::Policy("a notice may not restore a broken primitive"));
        }
        if !secure(anchor.suite().primitives(), &n.broken) {
            return Err(Error::Policy(
                "the notice breaks the root suite itself; rotate the root",
            ));
        }
        let before = self.active().ok();
        let mut next = self.clone();
        next.broken = n.broken.clone();
        next.sequence = n.sequence;
        next.effective_at = n.effective_at;
        let after = next.active()?;
        *self = next;
        Ok(before != Some(after))
    }

    /// The profile to seal with: the first with no broken primitive; failing that, the first
    /// whose suites each keep one intact component (a hybrid survives one break).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when no profile is secure.
    pub fn active(&self) -> Result<Profile> {
        self.profiles
            .iter()
            .copied()
            .find(|p| p.primitives().is_disjoint(&self.broken))
            .or_else(|| self.usable().next())
            .ok_or(Error::Policy("every configured profile is broken"))
    }

    /// Profiles to try in order: those with no broken primitive first, then those whose
    /// suites each keep one intact component.
    pub fn preference(&self) -> Vec<Profile> {
        let mut v: Vec<Profile> = self
            .profiles
            .iter()
            .copied()
            .filter(|p| p.primitives().is_disjoint(&self.broken))
            .collect();
        for p in self.usable() {
            if !v.contains(&p) {
                v.push(p);
            }
        }
        v
    }

    /// Profiles in preference order whose suites each keep one intact component.
    pub fn usable(&self) -> impl Iterator<Item = Profile> + '_ {
        self.profiles
            .iter()
            .copied()
            .filter(|p| self.profile_secure(*p))
    }

    fn profile_secure(&self, p: Profile) -> bool {
        !self.broken.contains(&Primitive::Aes256Gcm)
            && secure(p.kem.primitives(), &self.broken)
            && secure(p.sig.primitives(), &self.broken)
    }

    /// Checks suites seen on an inbound message. A hybrid suite stays acceptable while one of
    /// its components is intact, which is the point of a hybrid. A suite outside the configured profiles is
    /// refused too, so a sender cannot pick a weaker suite than the receiver accepts.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a broken or unconfigured suite.
    pub fn accept(&self, kem: KemSuite, sig: SigSuite) -> Result<()> {
        if !secure(kem.primitives(), &self.broken)
            || !secure(sig.primitives(), &self.broken)
            || self.broken.contains(&Primitive::Aes256Gcm)
        {
            return Err(Error::Policy("suite uses a broken primitive"));
        }
        if !self.profiles.iter().any(|p| p.kem == kem)
            || !self.profiles.iter().any(|p| p.sig == sig)
        {
            return Err(Error::Policy("suite not configured"));
        }
        Ok(())
    }

    /// Checks a signature suite alone (for issuer tokens and certificates).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a broken suite.
    pub fn accept_sig(&self, sig: SigSuite) -> Result<()> {
        if !secure(sig.primitives(), &self.broken) {
            return Err(Error::Policy("signature suite uses a broken primitive"));
        }
        Ok(())
    }

    /// The primitives currently broken.
    pub fn broken(&self) -> &BTreeSet<Primitive> {
        &self.broken
    }
}

/// A suite is secure while one of its components is intact.
fn secure(parts: &[Primitive], broken: &BTreeSet<Primitive>) -> bool {
    parts.iter().any(|p| !broken.contains(p))
}
