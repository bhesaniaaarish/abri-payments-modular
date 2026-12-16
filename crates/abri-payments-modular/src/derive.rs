// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Hierarchical key derivation in the BIP-32 and BIP-44 style, for post-quantum keys.
//!
//! The path has the BIP-44 shape `m / 44' / coin' / account' / change' / index'`. Every level
//! is hardened, because ML-DSA has no public child derivation: a child seed is
//! `HMAC-SHA-512(chain code, 0x00 || parent key || index)`, left half the child key, right half
//! the child chain code, exactly as BIP-32 does for hardened children. The master node is
//! `HMAC-SHA-512("APM-HD-SEED-v1", seed)`. The 32-byte key of a node is the ML-DSA seed
//! (FIPS 204 key generation input), so one master seed recovers every **ML-DSA** key of a
//! participant. The classical half of a composite suite (ECDSA or Ed25519) is not derived from
//! the seed: back up its PKCS#8 encoding (`SigningKey::to_secret_bytes`) and pass it to
//! [`Node::composite_signing_key`] when restoring.
//!
//! HMAC-SHA-512 is an approved MAC (FIPS 198-1) and the construction is a key derivation in
//! the SP 800-108 family. The key tree itself is the BIP-32 layout, which NIST does not
//! specify; it only decides which approved seed feeds which ML-DSA key.

use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::suite::{SigSuite, SigningKey};

/// Bit set on a hardened index.
pub const HARDENED: u32 = 0x8000_0000;
/// Purpose level of the BIP-44 layout.
pub const PURPOSE: u32 = 44;

/// A node of the key tree: a 32-byte key and a 32-byte chain code.
pub struct Node {
    key: Zeroizing<[u8; 32]>,
    chain: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Node(..)")
    }
}

impl Node {
    /// The master node of a seed of 32 to 64 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a seed outside 32 to 64 bytes.
    pub fn master(seed: &[u8]) -> Result<Self> {
        if !(32..=64).contains(&seed.len()) {
            return Err(Error::Argument("a seed is 32 to 64 bytes"));
        }
        Ok(split(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, b"APM-HD-SEED-v1"),
            seed,
        )))
    }

    /// The hardened child at `index` (the hardened bit is set here).
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when `index` already has the hardened bit.
    pub fn child(&self, index: u32) -> Result<Self> {
        if index & HARDENED != 0 {
            return Err(Error::Argument("pass the index without the hardened bit"));
        }
        let mut data = Zeroizing::new([0u8; 37]);
        data[1..33].copy_from_slice(&self.key[..]);
        data[33..].copy_from_slice(&(index | HARDENED).to_be_bytes());
        Ok(split(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, &self.chain[..]),
            &data[..],
        )))
    }

    /// Follows a path of unhardened indexes, each taken as hardened.
    ///
    /// # Errors
    ///
    /// As [`Node::child`].
    pub fn path(&self, path: &[u32]) -> Result<Self> {
        let mut n = Node {
            key: self.key.clone(),
            chain: self.chain.clone(),
        };
        for i in path {
            n = n.child(*i)?;
        }
        Ok(n)
    }

    /// The 32-byte key of the node.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The ML-DSA signing key of this node. Deterministic: the same seed and path always give
    /// the same key.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a composite suite, whose classical half the seed cannot
    /// reproduce (use [`Node::composite_signing_key`]); [`Error::Crypto`] when the module refuses.
    pub fn signing_key(&self, suite: SigSuite) -> Result<SigningKey> {
        if suite.is_composite() {
            return Err(Error::Argument(
                "a composite key is not reproducible from the seed alone; use composite_signing_key",
            ));
        }
        SigningKey::from_seed(suite, &self.key, None)
    }

    /// A composite signing key: the ML-DSA half from this node, the classical half from its
    /// backed-up PKCS#8 encoding, or a fresh one when `classic_pkcs8` is `None` (back that one
    /// up before certifying it).
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for an ML-DSA-only suite; [`Error::Crypto`] for a rejected key.
    pub fn composite_signing_key(
        &self,
        suite: SigSuite,
        classic_pkcs8: Option<&[u8]>,
    ) -> Result<SigningKey> {
        if !suite.is_composite() {
            return Err(Error::Argument(
                "an ML-DSA-only suite has no classical half",
            ));
        }
        SigningKey::from_seed(suite, &self.key, classic_pkcs8)
    }
}

fn split(tag: hmac::Tag) -> Node {
    let t = tag.as_ref();
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&t[..32]);
    chain.copy_from_slice(&t[32..64]);
    Node { key, chain }
}

/// The BIP-44 style path `44' / coin' / account' / change' / index'`.
pub fn bip44(coin: u32, account: u32, change: u32, index: u32) -> [u32; 5] {
    [PURPOSE, coin, account, change, index]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_separated() {
        let seed = [7u8; 32];
        let m = Node::master(&seed).unwrap();
        let a = m.path(&bip44(1, 0, 0, 0)).unwrap();
        let b = m.path(&bip44(1, 0, 0, 0)).unwrap();
        let c = m.path(&bip44(1, 0, 0, 1)).unwrap();
        assert_eq!(a.key(), b.key());
        assert_ne!(a.key(), c.key());
        assert!(a.signing_key(SigSuite::MlDsa65EcdsaP384).is_err());
        let c1 = a
            .composite_signing_key(SigSuite::MlDsa65EcdsaP384, None)
            .unwrap();
        let backup = c1.to_secret_bytes();
        let c2 = SigningKey::from_secret_bytes(&backup).unwrap();
        assert_eq!(
            c1.public(),
            c2.public(),
            "restore from the backup reproduces the key"
        );
        let ka = a.signing_key(SigSuite::MlDsa65).unwrap();
        let kb = b.signing_key(SigSuite::MlDsa65).unwrap();
        assert_eq!(ka.public(), kb.public());
        assert!(m.child(HARDENED).is_err());
        assert!(Node::master(&[0u8; 16]).is_err());
    }

    #[test]
    fn fixed_vector() {
        // Computed independently with Python's hmac module from the construction in the
        // module documentation: seed of 32 zero bytes, path m/44'/0'/0'/0'/0'.
        let n = Node::master(&[0u8; 32])
            .unwrap()
            .path(&bip44(0, 0, 0, 0))
            .unwrap();
        let hex: String = n.key().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "428cf0d1bd044bf10a25b1b44e0489f2200b09b1b7a74147d78da37ca2073f1d"
        );
    }
}
