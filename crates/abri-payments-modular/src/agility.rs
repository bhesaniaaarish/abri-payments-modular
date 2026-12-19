// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Algorithm agility: a primary profile, ordered fallbacks, and automatic switch-over when a
//! signed break notice retires a primitive.
//!
//! The implementer picks a [`Profile`] (one key establishment suite and one signature suite)
//! as primary and lists fallbacks in order of preference. Parties hold certificates for every
//! profile they may need. When the trust root publishes a [`BreakNotice`] naming broken
//! primitives, every party that applies it:
//! - from the notice's `effective_at` time on, stops sealing, routing and accepting under any
//!   suite that has no intact component left;
//! - selects the first profile in its list whose primitives are all intact;
//! - refuses notices that are older than the newest one applied (no rollback).
//!
//! A notice is a statement by the root, so a party never acts on an unsigned rumour, and the
//! root cannot be skipped: an attacker who breaks one algorithm cannot forge a notice unless
//! it also breaks the root signature suite. Use a composite root suite for that reason.
//!
//! # The hop layer is its own axis
//!
//! The signature that binds a data-key wrap to the party that wrapped it (the hop signature) is
//! consumed only by the next hop, never by a third party later. A deployment can therefore run
//! it on a cheaper suite than the profiles use, with its own order of preference and its own
//! fallback, by setting a [`HopPolicy`] with [`AlgorithmPolicy::with_hop`]. Without one the hop
//! reuses the profile credential and any unretired suite is accepted, as in 0.1.0.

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

/// The signature suites a party signs and accepts on the hop layer, in order of preference.
///
/// The hop layer binds a data-key wrap to the party that wrapped it. It is checked by the next
/// hop only, so a switch can sign hops with a cheaper suite than the profiles use without
/// weakening the author or sender proofs, which stay third-party verifiable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopPolicy {
    suites: Vec<SigSuite>,
}

impl HopPolicy {
    /// A hop policy with `primary` first, then `fallbacks` in order.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a repeated suite.
    pub fn new(primary: SigSuite, fallbacks: &[SigSuite]) -> Result<Self> {
        let mut suites = vec![primary];
        for f in fallbacks {
            if suites.contains(f) {
                return Err(Error::Argument("hop suite listed twice"));
            }
            suites.push(*f);
        }
        Ok(Self { suites })
    }

    /// The suites, in order of preference.
    pub fn suites(&self) -> &[SigSuite] {
        &self.suites
    }

    /// The first suite that keeps at least one intact component.
    pub fn choose(&self, broken: &BTreeSet<Primitive>) -> Option<SigSuite> {
        self.suites
            .iter()
            .copied()
            .find(|s| secure(s.primitives(), broken))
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
    // The hop layer's own suite list, when the deployment pins one.
    hop: Option<HopPolicy>,
    // Retired before the newest notice takes effect.
    before: BTreeSet<Primitive>,
    // Retired once the newest notice takes effect (always a superset of `before`).
    latest: BTreeSet<Primitive>,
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
            hop: None,
            before: BTreeSet::new(),
            latest: BTreeSet::new(),
            sequence: 0,
            effective_at: 0,
        })
    }

    /// Pins the hop layer to a list of signature suites.
    ///
    /// With a hop policy set, this party signs hops with the first unretired suite in the list
    /// for which it holds a hop credential, and refuses an inbound hop signed under any other
    /// suite. Without one it accepts any unretired suite and signs hops with its profile
    /// credential, which is the 0.1.0 behaviour.
    pub fn with_hop(mut self, hop: HopPolicy) -> Self {
        self.hop = Some(hop);
        self
    }

    /// The pinned hop policy, when one is set.
    pub fn hop(&self) -> Option<&HopPolicy> {
        self.hop.as_ref()
    }

    /// Verifies and records a notice. It takes effect at its `effective_at` time: from then on
    /// every method that takes `now` treats its primitives as retired. Returns true when the
    /// active profile at the effective time differs from the one in force now (including the
    /// case where no profile survives, in which the participant stops at that time).
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] for a bad signature; [`Error::Policy`] for a stale notice, for a notice
    /// that drops a primitive an earlier one named, or for one that retires the root's suite.
    pub fn apply(&mut self, anchor: &VerifyingKey, n: &BreakNotice, now: u64) -> Result<bool> {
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
        if !self.latest.is_subset(&n.broken) {
            return Err(Error::Policy("a notice may not restore a broken primitive"));
        }
        if !secure(anchor.suite().primitives(), &n.broken) {
            return Err(Error::Policy(
                "the notice breaks the root suite itself; rotate the root",
            ));
        }
        let current = self.active(now).ok();
        if now >= self.effective_at {
            self.before = self.latest.clone();
        }
        self.latest = n.broken.clone();
        self.sequence = n.sequence;
        self.effective_at = n.effective_at;
        let after = self.active(n.effective_at.max(now)).ok();
        Ok(current != after)
    }

    /// The primitives retired at time `now`.
    pub fn broken(&self, now: u64) -> &BTreeSet<Primitive> {
        if now >= self.effective_at {
            &self.latest
        } else {
            &self.before
        }
    }

    /// The newest notice that has not taken effect yet: its effective time and its set.
    pub fn pending(&self, now: u64) -> Option<(u64, &BTreeSet<Primitive>)> {
        (now < self.effective_at).then_some((self.effective_at, &self.latest))
    }

    /// The profile to seal with at `now`: the first with no retired primitive; failing that,
    /// the first whose suites each keep one intact component (a hybrid survives one break).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when no profile is secure: the participant stops rather than use one.
    pub fn active(&self, now: u64) -> Result<Profile> {
        self.preference(now)
            .first()
            .copied()
            .ok_or(Error::Policy("every configured profile is broken"))
    }

    /// Profiles to try in order at `now`: those with no retired primitive first, then those
    /// whose suites each keep one intact component.
    pub fn preference(&self, now: u64) -> Vec<Profile> {
        let broken = self.broken(now);
        let mut v: Vec<Profile> = self
            .profiles
            .iter()
            .copied()
            .filter(|p| p.primitives().is_disjoint(broken))
            .collect();
        for p in self.usable(now) {
            if !v.contains(&p) {
                v.push(p);
            }
        }
        v
    }

    /// Profiles in preference order whose suites each keep one intact component at `now`.
    pub fn usable(&self, now: u64) -> Vec<Profile> {
        let broken = self.broken(now);
        self.profiles
            .iter()
            .copied()
            .filter(|p| {
                !broken.contains(&Primitive::Aes256Gcm)
                    && secure(p.kem.primitives(), broken)
                    && secure(p.sig.primitives(), broken)
            })
            .collect()
    }

    /// Checks the key establishment suite and the sender signature suite of an inbound
    /// message at `now`. A hybrid suite stays acceptable while one of its components is
    /// intact, which is the point of a hybrid. Each suite must appear in some configured
    /// profile, so a sender cannot pick a weaker suite than the receiver accepts.
    ///
    /// The two suites are checked separately, not as a configured pair: in route mode the
    /// switch chooses the key establishment suite for the next hop while the sender signature
    /// was chosen on the previous hop, so a legitimate message can combine suites from two of
    /// the receiver's profiles.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a retired or unconfigured suite.
    pub fn accept(&self, kem: KemSuite, sig: SigSuite, now: u64) -> Result<()> {
        let broken = self.broken(now);
        if !secure(kem.primitives(), broken)
            || !secure(sig.primitives(), broken)
            || broken.contains(&Primitive::Aes256Gcm)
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

    /// Checks a signature suite alone at `now` (hop, author, tokens, token issuers).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a retired suite.
    pub fn accept_sig(&self, sig: SigSuite, now: u64) -> Result<()> {
        if !secure(sig.primitives(), self.broken(now)) {
            return Err(Error::Policy("signature suite uses a broken primitive"));
        }
        Ok(())
    }

    /// Checks the signature suite of an inbound hop signature at `now`.
    ///
    /// A hop suite outside the pinned [`HopPolicy`] is refused even when it is unretired, so a
    /// sender cannot pick a cheaper hop than the receiver accepts. With no hop policy set, any
    /// unretired suite is accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a retired suite, or for a suite outside the pinned hop list.
    pub fn accept_hop_sig(&self, sig: SigSuite, now: u64) -> Result<()> {
        if !secure(sig.primitives(), self.broken(now)) {
            return Err(Error::Policy("hop signature suite uses a broken primitive"));
        }
        if let Some(hop) = &self.hop {
            if !hop.suites.contains(&sig) {
                return Err(Error::Policy("hop signature suite not pinned"));
            }
        }
        Ok(())
    }
}

/// A suite is secure while one of its components is intact.
fn secure(parts: &[Primitive], broken: &BTreeSet<Primitive>) -> bool {
    parts.iter().any(|p| !broken.contains(p))
}
