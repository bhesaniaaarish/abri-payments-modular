// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Hierarchical key derivation in the BIP-32 and BIP-44 style, for post-quantum keys.
//!
//! The path has the BIP-44 shape `m / 44' / coin' / account' / change' / index'`. Every level
//! is hardened, because ML-DSA has no public child derivation: a child seed is
//! `HMAC-SHA-512(chain code, 0x00 || parent key || index)`, left half the child key, right half
//! the child chain code, exactly as BIP-32 does for hardened children. The master node is
//! `HMAC-SHA-512("APM-HD-SEED-v1", seed)`. The 32-byte key of a node is the ML-DSA seed
//! (FIPS 204 key generation input), so one master seed recovers every signing key of a party.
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

    /// The signing key of this node for a suite. A composite suite takes a fresh ECDSA key,
    /// so store its secret encoding; the ML-DSA half alone is recoverable from the seed.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses.
    pub fn signing_key(&self, suite: SigSuite) -> Result<SigningKey> {
        SigningKey::from_seed(suite, &self.key, None)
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
