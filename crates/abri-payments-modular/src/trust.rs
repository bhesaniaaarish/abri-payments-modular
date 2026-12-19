// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The source of trust: one root key, certificates for every party, a revocation list.
//!
//! The trust root is an offline ML-DSA-87 key held by the scheme operator. It signs:
//! - a [`Certificate`] for each party key (issuer, SDK, central switch, party), naming the
//!   party, its [`Role`], its signature key, its key establishment key and a validity window;
//! - a [`Revocation`] list, by sequence number, that withdraws certificates by serial;
//! - break notices ([`crate::agility::BreakNotice`]) that retire algorithms.
//!
//! Every party pins the root verification key out of band. Nothing else is trusted by
//! default: a key is accepted only through a certificate that chains to the pinned root, is
//! inside its window, is not revoked, carries the role the operation needs, and uses suites
//! the algorithm policy has not retired.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::suite::{KemPublicKey, SigSuite, SigningKey, VerifyingKey};
use crate::wire::{check_id, Dec, Enc};

const CERT_CONTEXT: &[u8] = b"APM-CERT-v1";
const REVOCATION_CONTEXT: &[u8] = b"APM-REVOCATION-v1";
const CERT_MAGIC: &[u8; 4] = b"APMC";
const REVOCATION_MAGIC: &[u8; 4] = b"APMR";
/// Largest revocation list accepted.
pub const MAX_REVOKED: usize = 1 << 16;

/// What a party is allowed to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Role {
    /// A third-party token issuer: signs tokens and delegates token keys.
    Issuer = 1,
    /// An SDK instance at a party: authors and seals payment messages.
    Sdk = 2,
    /// The central switch: routes, re-wraps and translates messages.
    Switch = 3,
    /// A party endpoint (party A or party B): receives and opens messages.
    Party = 4,
}

impl Role {
    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Self::Issuer),
            2 => Ok(Self::Sdk),
            3 => Ok(Self::Switch),
            4 => Ok(Self::Party),
            _ => Err(Error::Format("unknown role")),
        }
    }
}

/// A certificate: the root binds a party identifier and role to its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    serial: u64,
    subject: String,
    role: Role,
    not_before: u64,
    not_after: u64,
    sig_key: VerifyingKey,
    kem_key: Option<KemPublicKey>,
    signature: Vec<u8>,
}

/// The fields of a certificate before signing.
#[derive(Clone, Debug)]
pub struct CertificateRequest {
    /// Unique serial number, chosen by the root operator.
    pub serial: u64,
    /// Participant identifier, 1 to 64 printable ASCII bytes.
    pub subject: String,
    /// Role granted.
    pub role: Role,
    /// Start of validity, Unix seconds.
    pub not_before: u64,
    /// End of validity, Unix seconds (exclusive).
    pub not_after: u64,
    /// Signature key of the party.
    pub sig_key: VerifyingKey,
    /// Key establishment key, for parties that receive sealed messages.
    pub kem_key: Option<KemPublicKey>,
}

impl Certificate {
    fn tbs(r: &CertificateRequest) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(CERT_MAGIC)
            .u64(r.serial)
            .bytes(r.subject.as_bytes())
            .u8(r.role as u8)
            .u64(r.not_before)
            .u64(r.not_after)
            .bytes(&r.sig_key.to_bytes())
            .bytes(&r.kem_key.as_ref().map(|k| k.to_bytes()).unwrap_or_default());
        e.finish()
    }

    fn request(&self) -> CertificateRequest {
        CertificateRequest {
            serial: self.serial,
            subject: self.subject.clone(),
            role: self.role,
            not_before: self.not_before,
            not_after: self.not_after,
            sig_key: self.sig_key.clone(),
            kem_key: self.kem_key.clone(),
        }
    }

    /// Serial number.
    pub fn serial(&self) -> u64 {
        self.serial
    }
    /// Participant identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Role.
    pub fn role(&self) -> Role {
        self.role
    }
    /// Validity window `[not_before, not_after)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.not_before, self.not_after)
    }
    /// Signature key.
    pub fn sig_key(&self) -> &VerifyingKey {
        &self.sig_key
    }
    /// Key establishment key.
    pub fn kem_key(&self) -> Option<&KemPublicKey> {
        self.kem_key.as_ref()
    }

    /// Encoding: the signed fields then `lp(root signature)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&Self::tbs(&self.request())).bytes(&self.signature);
        e.finish()
    }

    /// Strict decoding. The signature is checked by [`TrustStore::add_certificate`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut outer = Dec::new(b);
        let tbs = outer.bytes(1 << 16)?;
        let signature = outer.bytes(1 << 14)?.to_vec();
        outer.end()?;
        let mut d = Dec::new(tbs);
        if &d.array::<4>()? != CERT_MAGIC {
            return Err(Error::Format("not a certificate"));
        }
        let serial = d.u64()?;
        let subject = String::from_utf8(d.bytes(64)?.to_vec())
            .map_err(|_| Error::Format("subject is not ASCII"))?;
        check_id(subject.as_bytes()).map_err(|_| Error::Format("bad subject"))?;
        let role = Role::from_code(d.u8()?)?;
        let not_before = d.u64()?;
        let not_after = d.u64()?;
        let sig_key = VerifyingKey::from_bytes(d.bytes(1 << 13)?)?;
        let k = d.bytes(1 << 13)?;
        let kem_key = if k.is_empty() {
            None
        } else {
            Some(KemPublicKey::from_bytes(k)?)
        };
        d.end()?;
        Ok(Self {
            serial,
            subject,
            role,
            not_before,
            not_after,
            sig_key,
            kem_key,
            signature,
        })
    }
}

/// A signed list of revoked certificate serials. A higher sequence replaces a lower one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    sequence: u64,
    issued_at: u64,
    serials: BTreeSet<u64>,
    signature: Vec<u8>,
}

impl Revocation {
    fn tbs(sequence: u64, issued_at: u64, serials: &BTreeSet<u64>) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(REVOCATION_MAGIC)
            .u64(sequence)
            .u64(issued_at)
            .u32(serials.len() as u32);
        for s in serials {
            e.u64(*s);
        }
        e.finish()
    }

    /// Sequence number.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Encoding: the signed fields then `lp(root signature)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&Self::tbs(self.sequence, self.issued_at, &self.serials))
            .bytes(&self.signature);
        e.finish()
    }

    /// Strict decoding: serials strictly ascending, at most [`MAX_REVOKED`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut outer = Dec::new(b);
        let tbs = outer.bytes(16 + 8 * MAX_REVOKED + 8)?;
        let signature = outer.bytes(1 << 14)?.to_vec();
        outer.end()?;
        let mut d = Dec::new(tbs);
        if &d.array::<4>()? != REVOCATION_MAGIC {
            return Err(Error::Format("not a revocation list"));
        }
        let sequence = d.u64()?;
        let issued_at = d.u64()?;
        let n = d.u32()? as usize;
        if n > MAX_REVOKED {
            return Err(Error::Format("revocation list too long"));
        }
        let mut serials = BTreeSet::new();
        let mut last = None;
        for _ in 0..n {
            let s = d.u64()?;
            if last.is_some_and(|l| s <= l) {
                return Err(Error::Format("serials not strictly ascending"));
            }
            last = Some(s);
            serials.insert(s);
        }
        d.end()?;
        Ok(Self {
            sequence,
            issued_at,
            serials,
            signature,
        })
    }
}

/// The trust root: the scheme operator's offline signing key.
#[derive(Debug)]
pub struct TrustRoot {
    key: SigningKey,
}

impl TrustRoot {
    /// Wraps a root signing key. The root should use [`SigSuite::MlDsa87`] or a composite.
    pub fn new(key: SigningKey) -> Self {
        Self { key }
    }

    /// The root verification key every party pins.
    pub fn anchor(&self) -> &VerifyingKey {
        self.key.public()
    }

    /// Issues a certificate.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a bad subject or an empty window; [`Error::Crypto`] on signing.
    pub fn certify(&self, r: CertificateRequest) -> Result<Certificate> {
        check_id(r.subject.as_bytes())?;
        if r.not_after <= r.not_before {
            return Err(Error::Argument("empty validity window"));
        }
        if matches!(r.role, Role::Switch | Role::Party) && r.kem_key.is_none() {
            return Err(Error::Argument(
                "a switch or party certificate needs a key establishment key",
            ));
        }
        self.issue(r)
    }

    /// Issues a hop certificate: a signature key only, for an SDK or a switch to sign the hop
    /// layer with a suite of its own (see `docs/HOP-AXIS.md`).
    ///
    /// The encoding is the one [`TrustRoot::certify`] uses. A hop certificate carries no key
    /// establishment key, so a sender never selects it as the recipient of a data-key wrap.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a bad subject, an empty window, a role other than SDK or switch,
    /// or a request that carries a key establishment key; [`Error::Crypto`] on signing.
    pub fn certify_hop(&self, r: CertificateRequest) -> Result<Certificate> {
        check_id(r.subject.as_bytes())?;
        if r.not_after <= r.not_before {
            return Err(Error::Argument("empty validity window"));
        }
        if !matches!(r.role, Role::Sdk | Role::Switch) {
            return Err(Error::Argument(
                "a hop certificate is for an SDK or a switch",
            ));
        }
        if r.kem_key.is_some() {
            return Err(Error::Argument(
                "a hop certificate carries no key establishment key",
            ));
        }
        self.issue(r)
    }

    fn issue(&self, r: CertificateRequest) -> Result<Certificate> {
        let signature = self.key.sign(CERT_CONTEXT, &Certificate::tbs(&r))?;
        Ok(Certificate {
            serial: r.serial,
            subject: r.subject,
            role: r.role,
            not_before: r.not_before,
            not_after: r.not_after,
            sig_key: r.sig_key,
            kem_key: r.kem_key,
            signature,
        })
    }

    /// Issues a revocation list.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for too many serials; [`Error::Crypto`] on signing.
    pub fn revoke(
        &self,
        sequence: u64,
        issued_at: u64,
        serials: BTreeSet<u64>,
    ) -> Result<Revocation> {
        if serials.len() > MAX_REVOKED {
            return Err(Error::Argument("too many serials"));
        }
        let signature = self.key.sign(
            REVOCATION_CONTEXT,
            &Revocation::tbs(sequence, issued_at, &serials),
        )?;
        Ok(Revocation {
            sequence,
            issued_at,
            serials,
            signature,
        })
    }

    pub(crate) fn sign(&self, context: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.key.sign(context, msg)
    }
}

/// What a party knows: the pinned root, the certificates it accepted, the newest revocation.
#[derive(Clone, Debug)]
pub struct TrustStore {
    anchor: VerifyingKey,
    certs: BTreeMap<String, Vec<Certificate>>,
    revocation_sequence: u64,
    revoked: BTreeSet<u64>,
}

impl TrustStore {
    /// A store that trusts the given root verification key.
    pub fn new(anchor: VerifyingKey) -> Self {
        Self {
            anchor,
            certs: BTreeMap::new(),
            revocation_sequence: 0,
            revoked: BTreeSet::new(),
        }
    }

    /// The pinned root key.
    pub fn anchor(&self) -> &VerifyingKey {
        &self.anchor
    }

    /// Verifies a certificate against the root and stores it.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] for a bad root signature; [`Error::Trust`] for a revoked serial or a
    /// serial reused with other content.
    pub fn add_certificate(&mut self, cert: Certificate) -> Result<()> {
        self.anchor
            .verify(
                CERT_CONTEXT,
                &Certificate::tbs(&cert.request()),
                &cert.signature,
            )
            .map_err(|_| Error::Verify("certificate signature"))?;
        if self.revoked.contains(&cert.serial) {
            return Err(Error::Trust("certificate revoked"));
        }
        for list in self.certs.values() {
            if let Some(c) = list.iter().find(|c| c.serial == cert.serial) {
                if *c == cert {
                    return Ok(());
                }
                return Err(Error::Trust("serial reused"));
            }
        }
        self.certs
            .entry(cert.subject.clone())
            .or_default()
            .push(cert);
        Ok(())
    }

    /// Applies a newer revocation list. An older or equal sequence is refused, and so is a list
    /// that omits a serial an earlier list revoked.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] for a bad signature; [`Error::Trust`] for a stale sequence or a list
    /// that drops a revoked serial.
    pub fn apply_revocation(&mut self, r: &Revocation) -> Result<()> {
        self.anchor
            .verify(
                REVOCATION_CONTEXT,
                &Revocation::tbs(r.sequence, r.issued_at, &r.serials),
                &r.signature,
            )
            .map_err(|_| Error::Verify("revocation signature"))?;
        if r.sequence <= self.revocation_sequence {
            return Err(Error::Trust("stale revocation list"));
        }
        // Lists are cumulative: a revoked serial stays revoked. A newer list that omits one is
        // refused rather than allowed to widen trust silently.
        if !self.revoked.is_subset(&r.serials) {
            return Err(Error::Trust("revocation list drops a revoked serial"));
        }
        self.revocation_sequence = r.sequence;
        self.revoked = r.serials.clone();
        Ok(())
    }

    /// True when the serial is on the newest applied revocation list.
    pub fn is_revoked(&self, serial: u64) -> bool {
        self.revoked.contains(&serial)
    }

    /// The certificates of `subject` with `role`, valid at `now`, not revoked. Newest first.
    pub fn valid(&self, subject: &str, role: Role, now: u64) -> Vec<&Certificate> {
        let mut v: Vec<&Certificate> = self
            .certs
            .get(subject)
            .map(|l| {
                l.iter()
                    .filter(|c| {
                        c.role == role
                            && c.not_before <= now
                            && now < c.not_after
                            && !self.revoked.contains(&c.serial)
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|c| core::cmp::Reverse(c.not_before));
        v
    }

    /// The valid certificate of `subject` with `role` whose signature key has this fingerprint.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] when there is none.
    pub fn by_fingerprint(
        &self,
        subject: &str,
        role: Role,
        fp: &[u8; 32],
        now: u64,
    ) -> Result<&Certificate> {
        self.valid(subject, role, now)
            .into_iter()
            .find(|c| &c.sig_key.fingerprint() == fp)
            .ok_or(Error::Trust(
                "no valid certificate for this key, role and time",
            ))
    }

    /// Verifies a signature by `subject` in `role` at `now`, with the key named by `fp`.
    #[allow(clippy::too_many_arguments)]
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] or [`Error::Verify`].
    pub fn verify_by(
        &self,
        subject: &str,
        role: Role,
        fp: &[u8; 32],
        now: u64,
        context: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<&Certificate> {
        let c = self.by_fingerprint(subject, role, fp, now)?;
        c.sig_key.verify(context, msg, sig)?;
        Ok(c)
    }

    /// True when the anchor uses this suite. Used by the algorithm policy.
    pub fn anchor_suite(&self) -> SigSuite {
        self.anchor.suite()
    }
}
