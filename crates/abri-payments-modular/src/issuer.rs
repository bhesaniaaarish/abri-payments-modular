// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Third-party token issuers.
//!
//! An issuer holds a certificate with [`Role::Issuer`]. It does not sign tokens with that
//! certified key. It derives token keys from one master seed along BIP-44 style paths
//! ([`crate::derive`]) and delegates each with a [`Delegation`] signed by the certified key,
//! limited to a window. A token names its key by delegation, so the chain a verifier walks is:
//!
//! `pinned root -> issuer certificate -> delegation -> token`
//!
//! A compromised token key is cut off by letting its delegation expire (keep windows short)
//! or by revoking the issuer certificate, which cuts every delegation under it.

use crate::derive::{bip44, Node};
use crate::error::{Error, Result};
use crate::suite::{SigSuite, SigningKey, VerifyingKey};
use crate::trust::{Certificate, Role, TrustStore};
use crate::wire::{check_id, Dec, Enc};

const DELEGATION_CONTEXT: &[u8] = b"APM-DELEGATION-v1";
const TOKEN_CONTEXT: &[u8] = b"APM-TOKEN-v1";
/// Largest claims field of a token.
pub const MAX_CLAIMS: usize = 4096;

/// A token key delegated by an issuer for a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    issuer: String,
    issuer_key: [u8; 32],
    path: [u32; 5],
    not_before: u64,
    not_after: u64,
    key: VerifyingKey,
    signature: Vec<u8>,
}

impl Delegation {
    fn tbs(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(self.issuer.as_bytes()).raw(&self.issuer_key);
        for p in self.path {
            e.u32(p);
        }
        e.u64(self.not_before)
            .u64(self.not_after)
            .bytes(&self.key.to_bytes());
        e.finish()
    }

    fn encode(&self, e: &mut Enc) {
        e.bytes(&self.tbs()).bytes(&self.signature);
    }

    fn decode(d: &mut Dec<'_>) -> Result<Self> {
        let tbs = d.bytes(1 << 13)?;
        let signature = d.bytes(1 << 14)?.to_vec();
        let mut t = Dec::new(tbs);
        let issuer = ascii(t.bytes(64)?)?;
        let issuer_key = t.array::<32>()?;
        let mut path = [0u32; 5];
        for p in &mut path {
            *p = t.u32()?;
        }
        let not_before = t.u64()?;
        let not_after = t.u64()?;
        let key = VerifyingKey::from_bytes(t.bytes(1 << 13)?)?;
        t.end()?;
        Ok(Self {
            issuer,
            issuer_key,
            path,
            not_before,
            not_after,
            key,
            signature,
        })
    }

    /// The derivation path of the token key.
    pub fn path(&self) -> [u32; 5] {
        self.path
    }

    /// Verifies the delegation against a valid issuer certificate at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] or [`Error::Verify`].
    pub fn verify(&self, trust: &TrustStore, now: u64) -> Result<()> {
        if !(self.not_before <= now && now < self.not_after) {
            return Err(Error::Trust("delegation outside its window"));
        }
        trust.verify_by(
            &self.issuer,
            Role::Issuer,
            &self.issuer_key,
            now,
            DELEGATION_CONTEXT,
            &self.tbs(),
            &self.signature,
        )?;
        Ok(())
    }
}

/// A token signed by an issuer's delegated key. The claims are opaque to this crate: an
/// amount, a voucher, an entitlement, a consent; the application defines them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedToken {
    delegation: Delegation,
    token_id: [u8; 16],
    issued_at: u64,
    expires_at: u64,
    claims: Vec<u8>,
    signature: Vec<u8>,
}

impl IssuedToken {
    fn tbs(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(self.delegation.issuer.as_bytes())
            .raw(&self.delegation.key.fingerprint())
            .raw(&self.token_id)
            .u64(self.issued_at)
            .u64(self.expires_at)
            .bytes(&self.claims);
        e.finish()
    }

    /// The issuer identifier.
    pub fn issuer(&self) -> &str {
        &self.delegation.issuer
    }
    /// The token identifier.
    pub fn token_id(&self) -> &[u8; 16] {
        &self.token_id
    }
    /// The claims.
    pub fn claims(&self) -> &[u8] {
        &self.claims
    }
    /// Expiry, Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The signature suites the chain rests on: the issuer's certified key and the token key.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] when no valid issuer certificate names the delegating key.
    pub fn suites(&self, trust: &TrustStore, now: u64) -> Result<[SigSuite; 2]> {
        let cert = trust.by_fingerprint(
            &self.delegation.issuer,
            Role::Issuer,
            &self.delegation.issuer_key,
            now,
        )?;
        Ok([cert.sig_key().suite(), self.delegation.key.suite()])
    }

    /// Walks the chain root, issuer certificate, delegation, token, at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] or [`Error::Verify`] at the first link that fails.
    pub fn verify(&self, trust: &TrustStore, now: u64) -> Result<()> {
        self.delegation.verify(trust, now)?;
        if !(self.issued_at <= now && now < self.expires_at) {
            return Err(Error::Trust("token outside its window"));
        }
        if self.expires_at > self.delegation.not_after {
            return Err(Error::Trust("token outlives its delegation"));
        }
        self.delegation
            .key
            .verify(TOKEN_CONTEXT, &self.tbs(), &self.signature)
            .map_err(|_| Error::Verify("token signature"))
    }

    pub(crate) fn encode(&self, e: &mut Enc) {
        self.delegation.encode(e);
        e.raw(&self.token_id)
            .u64(self.issued_at)
            .u64(self.expires_at)
            .bytes(&self.claims)
            .bytes(&self.signature);
    }

    pub(crate) fn decode(d: &mut Dec<'_>) -> Result<Self> {
        Ok(Self {
            delegation: Delegation::decode(d)?,
            token_id: d.array::<16>()?,
            issued_at: d.u64()?,
            expires_at: d.u64()?,
            claims: d.bytes(MAX_CLAIMS)?.to_vec(),
            signature: d.bytes(1 << 14)?.to_vec(),
        })
    }

    /// Encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.encode(&mut e);
        e.finish()
    }

    /// Strict decoding. Verify with [`IssuedToken::verify`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let t = Self::decode(&mut d)?;
        d.end()?;
        Ok(t)
    }
}

/// An issuer: its certified key and the master node its token keys derive from.
#[derive(Debug)]
pub struct Issuer {
    id: String,
    certified: SigningKey,
    master: Node,
    coin: u32,
}

impl Issuer {
    /// An issuer with its certificate, the signing key that certificate names, a master seed
    /// and the BIP-44 coin type the scheme assigns to token keys.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when the certificate is not an issuer certificate, or names another
    /// key than `certified` (every delegation would then fail at the verifier), or for a bad
    /// seed.
    pub fn new(cert: &Certificate, certified: SigningKey, seed: &[u8], coin: u32) -> Result<Self> {
        if cert.role() != Role::Issuer {
            return Err(Error::Argument("not an issuer certificate"));
        }
        if cert.sig_key() != certified.public() {
            return Err(Error::Argument(
                "signing key does not match the issuer certificate",
            ));
        }
        let id = cert.subject();
        check_id(id.as_bytes())?;
        Ok(Self {
            id: id.to_owned(),
            certified,
            master: Node::master(seed)?,
            coin,
        })
    }

    /// Derives the token key at `account / change / index` and delegates it for a window.
    /// Returns the delegation and the token key.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for an empty window; [`Error::Crypto`] on derivation or signing.
    pub fn delegate(
        &self,
        suite: SigSuite,
        account: u32,
        index: u32,
        not_before: u64,
        not_after: u64,
    ) -> Result<(Delegation, SigningKey)> {
        if not_after <= not_before {
            return Err(Error::Argument("empty validity window"));
        }
        let path = bip44(self.coin, account, 0, index);
        let key = self.master.path(&path)?.signing_key(suite)?;
        let mut d = Delegation {
            issuer: self.id.clone(),
            issuer_key: self.certified.public().fingerprint(),
            path,
            not_before,
            not_after,
            key: key.public().clone(),
            signature: Vec::new(),
        };
        d.signature = self.certified.sign(DELEGATION_CONTEXT, &d.tbs())?;
        Ok((d, key))
    }

    /// Signs a token with a delegated key.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for oversized claims, a key that does not match the delegation or a
    /// window outside it; [`Error::Crypto`] on signing.
    pub fn issue(
        delegation: &Delegation,
        key: &SigningKey,
        issued_at: u64,
        expires_at: u64,
        claims: &[u8],
    ) -> Result<IssuedToken> {
        if claims.len() > MAX_CLAIMS {
            return Err(Error::Argument("claims too long"));
        }
        if key.public() != &delegation.key {
            return Err(Error::Argument("key does not match the delegation"));
        }
        if issued_at < delegation.not_before
            || expires_at > delegation.not_after
            || expires_at <= issued_at
        {
            return Err(Error::Argument("token window outside the delegation"));
        }
        let mut token_id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut token_id)?;
        let mut t = IssuedToken {
            delegation: delegation.clone(),
            token_id,
            issued_at,
            expires_at,
            claims: claims.to_vec(),
            signature: Vec::new(),
        };
        t.signature = key.sign(TOKEN_CONTEXT, &t.tbs())?;
        Ok(t)
    }
}

fn ascii(b: &[u8]) -> Result<String> {
    check_id(b).map_err(|_| Error::Format("bad identifier"))?;
    Ok(String::from_utf8_lossy(b).into_owned())
}
