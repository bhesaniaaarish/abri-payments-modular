// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Algorithm suites: key establishment ([`KemSuite`]) and signatures ([`SigSuite`]), all on
//! AWS-LC through `aws-lc-rs`.
//!
//! | Suite | Algorithms | NIST status |
//! |---|---|---|
//! | [`KemSuite::MlKem768X25519`] | ML-KEM-768 and X25519, SHA3-256 combiner in the X-Wing style | ML-KEM-768 approved (FIPS 203); X25519 is not an approved key agreement, so the hybrid is approved only through its ML-KEM component |
//! | [`KemSuite::MlKem1024P384`] | ML-KEM-1024 and ECDH P-384, HKDF-SHA-384 combiner | every component approved (FIPS 203, SP 800-56A, SP 800-56C) |
//! | [`KemSuite::MlKem1024`] | ML-KEM-1024 alone | approved (FIPS 203) |
//! | [`KemSuite::MlKem768`] | ML-KEM-768 alone | approved (FIPS 203) |
//! | [`SigSuite::MlDsa65`], [`SigSuite::MlDsa87`] | ML-DSA alone | approved (FIPS 204) |
//! | [`SigSuite::MlDsa65EcdsaP384`], [`SigSuite::MlDsa87EcdsaP384`] | ML-DSA and ECDSA P-384, both must verify | both approved (FIPS 204, FIPS 186-5) |
//!
//! [`KemSuite::MlKem768X25519`] follows the structure of the X-Wing KEM (ML-KEM-768, X25519,
//! SHA3-256 over both shared secrets, the X25519 ciphertext and the X25519 public key) but uses
//! its own label and key format, so it does not interoperate with the IETF X-Wing draft.

use aws_lc_rs::agreement::{self, PrivateKey as AgreeKey, UnparsedPublicKey as AgreePublic};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin, EcPrivateKeyBin};
use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey};
use aws_lc_rs::{digest, hkdf};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::wire::{Dec, Enc};

/// Length of every shared secret and data key: 32 bytes.
pub const KEY_LEN: usize = 32;

/// One primitive, for the algorithm policy (break notices name primitives, not suites).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Primitive {
    /// ML-KEM-768 (FIPS 203).
    MlKem768 = 1,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024 = 2,
    /// X25519 key agreement (RFC 7748).
    X25519 = 3,
    /// ECDH on P-384 (SP 800-56A).
    EcdhP384 = 4,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65 = 5,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87 = 6,
    /// ECDSA on P-384 with SHA-384 (FIPS 186-5).
    EcdsaP384 = 7,
    /// AES-256-GCM (SP 800-38D).
    Aes256Gcm = 8,
}

impl Primitive {
    /// Every primitive.
    pub const ALL: [Primitive; 8] = [
        Self::MlKem768,
        Self::MlKem1024,
        Self::X25519,
        Self::EcdhP384,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::EcdsaP384,
        Self::Aes256Gcm,
    ];

    /// Wire code.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Parses a wire code.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for an unknown code.
    pub fn from_code(c: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.code() == c)
            .ok_or(Error::Format("unknown primitive"))
    }

    /// True for a post-quantum primitive (ML-KEM, ML-DSA). AES-256 counts as quantum-safe at
    /// this key size and is reported separately.
    pub fn post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlKem768 | Self::MlKem1024 | Self::MlDsa65 | Self::MlDsa87
        )
    }

    /// True when the primitive is a NIST-approved algorithm.
    pub fn nist_approved(self) -> bool {
        !matches!(self, Self::X25519)
    }
}

/// A key establishment suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum KemSuite {
    /// ML-KEM-768 with X25519 (X-Wing style). Hybrid: confidential while either holds.
    MlKem768X25519 = 1,
    /// ML-KEM-1024 with ECDH P-384. Hybrid, every component NIST-approved.
    MlKem1024P384 = 2,
    /// ML-KEM-1024 alone (pure NIST, post-quantum only).
    MlKem1024 = 3,
    /// ML-KEM-768 alone (pure NIST, post-quantum only).
    MlKem768 = 4,
}

impl KemSuite {
    /// Every suite.
    pub const ALL: [KemSuite; 4] = [
        Self::MlKem768X25519,
        Self::MlKem1024P384,
        Self::MlKem1024,
        Self::MlKem768,
    ];

    /// Wire code.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Parses a wire code.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for an unknown code.
    pub fn from_code(c: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|s| s.code() == c)
            .ok_or(Error::Format("unknown key establishment suite"))
    }

    /// Stable name used in configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem768X25519 => "mlkem768-x25519",
            Self::MlKem1024P384 => "mlkem1024-p384",
            Self::MlKem1024 => "mlkem1024",
            Self::MlKem768 => "mlkem768",
        }
    }

    /// The primitives the suite depends on.
    pub fn primitives(self) -> &'static [Primitive] {
        match self {
            Self::MlKem768X25519 => &[Primitive::MlKem768, Primitive::X25519],
            Self::MlKem1024P384 => &[Primitive::MlKem1024, Primitive::EcdhP384],
            Self::MlKem1024 => &[Primitive::MlKem1024],
            Self::MlKem768 => &[Primitive::MlKem768],
        }
    }

    /// True when every component is NIST-approved.
    pub fn all_nist_approved(self) -> bool {
        self.primitives().iter().all(|p| p.nist_approved())
    }

    fn mlkem(self) -> &'static kem::Algorithm {
        match self {
            Self::MlKem768X25519 | Self::MlKem768 => &kem::ML_KEM_768,
            Self::MlKem1024P384 | Self::MlKem1024 => &kem::ML_KEM_1024,
        }
    }

    fn classical(self) -> Option<&'static agreement::Algorithm> {
        match self {
            Self::MlKem768X25519 => Some(&agreement::X25519),
            Self::MlKem1024P384 => Some(&agreement::ECDH_P384),
            Self::MlKem1024 | Self::MlKem768 => None,
        }
    }
}

/// The public key of a key establishment suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey {
    suite: KemSuite,
    mlkem: Vec<u8>,
    classical: Vec<u8>,
}

impl KemPublicKey {
    /// The suite.
    pub fn suite(&self) -> KemSuite {
        self.suite
    }

    /// Canonical encoding: `suite || lp(ml-kem key) || lp(classical key)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(self.suite.code())
            .bytes(&self.mlkem)
            .bytes(&self.classical);
        e.finish()
    }

    /// Strict decoding; checks the key with the module.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] or [`Error::Crypto`] for a malformed or rejected key.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let k = Self::decode(&mut d)?;
        d.end()?;
        Ok(k)
    }

    pub(crate) fn decode(d: &mut Dec<'_>) -> Result<Self> {
        let suite = KemSuite::from_code(d.u8()?)?;
        let mlkem = d.bytes(4096)?.to_vec();
        let classical = d.bytes(256)?.to_vec();
        EncapsulationKey::new(suite.mlkem(), &mlkem)?;
        if suite.classical().is_none() != classical.is_empty() {
            return Err(Error::Format(
                "classical key presence does not match the suite",
            ));
        }
        Ok(Self {
            suite,
            mlkem,
            classical,
        })
    }

    /// Encapsulates a fresh 32-byte shared secret to this key. Returns the ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<[u8; KEY_LEN]>)> {
        let ek = EncapsulationKey::new(self.suite.mlkem(), &self.mlkem)?;
        let (ct_m, ss_m) = ek.encapsulate()?;
        let mut ct = Enc::new();
        ct.bytes(ct_m.as_ref());
        let ss = match self.suite.classical() {
            None => {
                let mut out = Zeroizing::new([0u8; KEY_LEN]);
                out.copy_from_slice(ss_m.as_ref());
                out
            }
            Some(alg) => {
                let eph = AgreeKey::generate(alg)?;
                let eph_pub = eph.compute_public_key()?;
                let z = agree(&eph, alg, &self.classical)?;
                ct.bytes(eph_pub.as_ref());
                combine(
                    self.suite,
                    ss_m.as_ref(),
                    &z,
                    eph_pub.as_ref(),
                    &self.classical,
                    ct_m.as_ref(),
                )?
            }
        };
        Ok((ct.finish(), ss))
    }
}

/// The secret key of a key establishment suite.
pub struct KemSecretKey {
    suite: KemSuite,
    mlkem: DecapsulationKey,
    classical: Option<AgreeKey>,
    public: KemPublicKey,
}

impl core::fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemSecretKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl KemSecretKey {
    /// Generates a key pair in the module.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses.
    pub fn generate(suite: KemSuite) -> Result<Self> {
        let mlkem = DecapsulationKey::generate(suite.mlkem())?;
        let classical = match suite.classical() {
            Some(alg) => Some(AgreeKey::generate(alg)?),
            None => None,
        };
        let ek = mlkem.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        Self::assemble(suite, mlkem, classical, ek)
    }

    /// `mlkem_public` is passed in: a decapsulation key restored from bytes does not carry it.
    fn assemble(
        suite: KemSuite,
        mlkem: DecapsulationKey,
        classical: Option<AgreeKey>,
        mlkem_public: Vec<u8>,
    ) -> Result<Self> {
        let public = KemPublicKey {
            suite,
            mlkem: mlkem_public,
            classical: match &classical {
                Some(k) => k.compute_public_key()?.as_ref().to_vec(),
                None => Vec::new(),
            },
        };
        Ok(Self {
            suite,
            mlkem,
            classical,
            public,
        })
    }

    /// The suite.
    pub fn suite(&self) -> KemSuite {
        self.suite
    }

    /// The public key.
    pub fn public(&self) -> &KemPublicKey {
        &self.public
    }

    /// Secret encoding (store it encrypted):
    /// `suite || lp(ml-kem key) || lp(classical key) || lp(ml-kem public key)`.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses to export.
    pub fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut e = Enc::new();
        e.u8(self.suite.code())
            .bytes(self.mlkem.key_bytes()?.as_ref());
        match (&self.classical, self.suite) {
            (Some(k), KemSuite::MlKem768X25519) => {
                let b: Curve25519SeedBin<'_> = k.as_be_bytes()?;
                e.bytes(b.as_ref());
            }
            (Some(k), _) => {
                let b: EcPrivateKeyBin<'_> = k.as_be_bytes()?;
                e.bytes(b.as_ref());
            }
            (None, _) => {
                e.bytes(&[]);
            }
        }
        e.bytes(&self.public.mlkem);
        Ok(Zeroizing::new(e.finish()))
    }

    /// Restores a key from [`KemSecretKey::to_secret_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] or [`Error::Crypto`] for malformed or rejected bytes.
    pub fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let suite = KemSuite::from_code(d.u8()?)?;
        let mlkem = DecapsulationKey::new(suite.mlkem(), d.bytes(8192)?)?;
        let c = d.bytes(256)?;
        let ek = d.bytes(4096)?.to_vec();
        d.end()?;
        EncapsulationKey::new(suite.mlkem(), &ek)?;
        let classical = match suite.classical() {
            Some(alg) => Some(AgreeKey::from_private_key(alg, c)?),
            None if c.is_empty() => None,
            None => return Err(Error::Format("unexpected classical key")),
        };
        let k = Self::assemble(suite, mlkem, classical, ek)?;
        // Pairing check: a key that cannot open a fresh encapsulation to the stored public key
        // is refused, so a mismatched public half cannot be smuggled in.
        let (ct, ss) = k.public.encapsulate()?;
        if *k.decapsulate(&ct)? != *ss {
            return Err(Error::Crypto("secret and public halves do not match"));
        }
        Ok(k)
    }

    /// Recovers the shared secret from a ciphertext of [`KemPublicKey::encapsulate`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for a malformed ciphertext, [`Error::Crypto`] when the module refuses.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut d = Dec::new(ct);
        let ct_m = d.bytes(4096)?;
        let ss_m = self.mlkem.decapsulate(Ciphertext::from(ct_m))?;
        let out = match (&self.classical, self.suite.classical()) {
            (None, None) => {
                d.end()?;
                let mut out = Zeroizing::new([0u8; KEY_LEN]);
                out.copy_from_slice(ss_m.as_ref());
                out
            }
            (Some(k), Some(alg)) => {
                let eph_pub = d.bytes(256)?;
                d.end()?;
                let z = agree(k, alg, eph_pub)?;
                combine(
                    self.suite,
                    ss_m.as_ref(),
                    &z,
                    eph_pub,
                    &self.public.classical,
                    ct_m,
                )?
            }
            _ => return Err(Error::Format("key does not match the suite")),
        };
        Ok(out)
    }
}

fn agree(
    key: &AgreeKey,
    alg: &'static agreement::Algorithm,
    peer: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    agreement::agree(
        key,
        AgreePublic::new(alg, peer),
        Error::Crypto("key agreement refused"),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )
}

/// Label of the X-Wing style combiner (not the IETF X-Wing label, on purpose).
const XWING_STYLE_LABEL: &[u8] = b"APM-KEM-MLKEM768-X25519-v1";
/// Salt of the ML-KEM-1024 and P-384 combiner.
const P384_HYBRID_LABEL: &[u8] = b"APM-KEM-MLKEM1024-P384-v1";

fn combine(
    suite: KemSuite,
    ss_m: &[u8],
    z: &[u8],
    eph_pub: &[u8],
    static_pub: &[u8],
    ct_m: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    match suite {
        KemSuite::MlKem768X25519 => {
            // X-Wing structure: SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
            let mut ctx = digest::Context::new(&digest::SHA3_256);
            ctx.update(ss_m);
            ctx.update(z);
            ctx.update(eph_pub);
            ctx.update(static_pub);
            ctx.update(XWING_STYLE_LABEL);
            out.copy_from_slice(ctx.finish().as_ref());
        }
        KemSuite::MlKem1024P384 => {
            // SP 800-56C two-step: HKDF-SHA-384 over Z = ss_M || Z_ecdh, with both ciphertexts
            // and the static key in the context.
            let mut ikm = Zeroizing::new(Vec::with_capacity(ss_m.len() + z.len()));
            ikm.extend_from_slice(ss_m);
            ikm.extend_from_slice(z);
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, P384_HYBRID_LABEL).extract(&ikm);
            let info = [ct_m, eph_pub, static_pub];
            prk.expand(&info, Len32)?.fill(&mut out[..])?;
        }
        KemSuite::MlKem1024 | KemSuite::MlKem768 => {
            return Err(Error::Argument(
                "a single-component suite needs no combiner",
            ))
        }
    }
    Ok(out)
}

/// HKDF output length marker for 32 bytes.
#[derive(Clone, Copy)]
pub(crate) struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// A signature suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SigSuite {
    /// ML-DSA-65.
    MlDsa65 = 1,
    /// ML-DSA-87.
    MlDsa87 = 2,
    /// ML-DSA-65 and ECDSA P-384; both must verify.
    MlDsa65EcdsaP384 = 3,
    /// ML-DSA-87 and ECDSA P-384; both must verify.
    MlDsa87EcdsaP384 = 4,
}

impl SigSuite {
    /// Every suite.
    pub const ALL: [SigSuite; 4] = [
        Self::MlDsa65,
        Self::MlDsa87,
        Self::MlDsa65EcdsaP384,
        Self::MlDsa87EcdsaP384,
    ];

    /// Wire code.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Parses a wire code.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for an unknown code.
    pub fn from_code(c: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|s| s.code() == c)
            .ok_or(Error::Format("unknown signature suite"))
    }

    /// Stable name used in configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
            Self::MlDsa65EcdsaP384 => "mldsa65-ecdsa-p384",
            Self::MlDsa87EcdsaP384 => "mldsa87-ecdsa-p384",
        }
    }

    /// The primitives the suite depends on.
    pub fn primitives(self) -> &'static [Primitive] {
        match self {
            Self::MlDsa65 => &[Primitive::MlDsa65],
            Self::MlDsa87 => &[Primitive::MlDsa87],
            Self::MlDsa65EcdsaP384 => &[Primitive::MlDsa65, Primitive::EcdsaP384],
            Self::MlDsa87EcdsaP384 => &[Primitive::MlDsa87, Primitive::EcdsaP384],
        }
    }

    pub(crate) fn mldsa_signing(self) -> &'static signature::PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 | Self::MlDsa65EcdsaP384 => &signature::ML_DSA_65_SIGNING,
            Self::MlDsa87 | Self::MlDsa87EcdsaP384 => &signature::ML_DSA_87_SIGNING,
        }
    }

    fn mldsa_verify(self) -> &'static signature::PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa65 | Self::MlDsa65EcdsaP384 => &signature::ML_DSA_65,
            Self::MlDsa87 | Self::MlDsa87EcdsaP384 => &signature::ML_DSA_87,
        }
    }

    fn composite(self) -> bool {
        matches!(self, Self::MlDsa65EcdsaP384 | Self::MlDsa87EcdsaP384)
    }
}

/// A signature verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    suite: SigSuite,
    mldsa: Vec<u8>,
    ecdsa: Vec<u8>,
}

impl VerifyingKey {
    /// The suite.
    pub fn suite(&self) -> SigSuite {
        self.suite
    }

    /// Canonical encoding: `suite || lp(ml-dsa key) || lp(ecdsa key)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(self.suite.code())
            .bytes(&self.mldsa)
            .bytes(&self.ecdsa);
        e.finish()
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let k = Self::decode(&mut d)?;
        d.end()?;
        Ok(k)
    }

    pub(crate) fn decode(d: &mut Dec<'_>) -> Result<Self> {
        let suite = SigSuite::from_code(d.u8()?)?;
        let mldsa = d.bytes(4096)?.to_vec();
        let ecdsa = d.bytes(256)?.to_vec();
        if suite.composite() == ecdsa.is_empty() {
            return Err(Error::Format("ECDSA key presence does not match the suite"));
        }
        Ok(Self {
            suite,
            mldsa,
            ecdsa,
        })
    }

    /// A 32-byte fingerprint: SHA3-256 of the encoding under a label.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut ctx = digest::Context::new(&digest::SHA3_256);
        ctx.update(b"APM-KEY-FINGERPRINT-v1");
        ctx.update(&self.to_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }

    /// Verifies a signature of [`SigningKey::sign`] made under `context`.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] when any component fails.
    pub fn verify(&self, context: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let m = framed(context, msg);
        let mut d = Dec::new(sig);
        let s1 = d.bytes(8192).map_err(|_| Error::Verify("signature"))?;
        let s2 = d.bytes(256).map_err(|_| Error::Verify("signature"))?;
        d.end().map_err(|_| Error::Verify("signature"))?;
        UnparsedPublicKey::new(self.suite.mldsa_verify(), &self.mldsa)
            .verify(&m, s1)
            .map_err(|_| Error::Verify("signature"))?;
        if self.suite.composite() {
            UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &self.ecdsa)
                .verify(&m, s2)
                .map_err(|_| Error::Verify("signature"))?;
        } else if !s2.is_empty() {
            return Err(Error::Verify("signature"));
        }
        Ok(())
    }
}

/// A signing key: ML-DSA, with ECDSA P-384 for a composite suite.
pub struct SigningKey {
    suite: SigSuite,
    mldsa: PqdsaKeyPair,
    mldsa_seed: Zeroizing<[u8; 32]>,
    ecdsa: Option<(EcdsaKeyPair, Zeroizing<Vec<u8>>)>,
    public: VerifyingKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("suite", &self.suite)
            .field("fingerprint", &self.public.fingerprint())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generates a key from fresh randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses.
    pub fn generate(suite: SigSuite) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(&mut seed[..])?;
        Self::from_seed(suite, &seed, None)
    }

    /// Builds a key from a 32-byte ML-DSA seed (FIPS 204 `KeyGen_internal` input), and for a
    /// composite suite an ECDSA P-384 key in PKCS#8 (a fresh one when `None`).
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module rejects the seed or the ECDSA key.
    pub fn from_seed(suite: SigSuite, seed: &[u8; 32], ecdsa_pkcs8: Option<&[u8]>) -> Result<Self> {
        let mldsa = PqdsaKeyPair::from_seed(suite.mldsa_signing(), seed)?;
        let ecdsa = if suite.composite() {
            let pkcs8 = match ecdsa_pkcs8 {
                Some(b) => Zeroizing::new(b.to_vec()),
                None => {
                    let rng = SystemRandom::new();
                    let doc = EcdsaKeyPair::generate_pkcs8(
                        &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                        &rng,
                    )?;
                    Zeroizing::new(doc.as_ref().to_vec())
                }
            };
            let kp = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)?;
            Some((kp, pkcs8))
        } else {
            if ecdsa_pkcs8.is_some() {
                return Err(Error::Argument("an ML-DSA-only suite takes no ECDSA key"));
            }
            None
        };
        let public = VerifyingKey {
            suite,
            mldsa: mldsa.public_key().as_ref().to_vec(),
            ecdsa: ecdsa
                .as_ref()
                .map(|(k, _)| k.public_key().as_ref().to_vec())
                .unwrap_or_default(),
        };
        Ok(Self {
            suite,
            mldsa,
            mldsa_seed: Zeroizing::new(*seed),
            ecdsa,
            public,
        })
    }

    /// The suite.
    pub fn suite(&self) -> SigSuite {
        self.suite
    }

    /// The verification key.
    pub fn public(&self) -> &VerifyingKey {
        &self.public
    }

    /// Secret encoding (store it encrypted): `suite || seed:32 || lp(ecdsa pkcs8)`.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Enc::new();
        e.u8(self.suite.code()).raw(&self.mldsa_seed[..]);
        e.bytes(self.ecdsa.as_ref().map(|(_, p)| &p[..]).unwrap_or(&[]));
        Zeroizing::new(e.finish())
    }

    /// Restores a key from [`SigningKey::to_secret_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Format`] or [`Error::Crypto`] for malformed or rejected bytes.
    pub fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let suite = SigSuite::from_code(d.u8()?)?;
        let seed = Zeroizing::new(d.array::<32>()?);
        let ec = d.bytes(1024)?;
        d.end()?;
        Self::from_seed(suite, &seed, if ec.is_empty() { None } else { Some(ec) })
    }

    /// Signs `msg` under `context` (a fixed label that separates uses). Returns
    /// `lp(ml-dsa signature) || lp(ecdsa signature or empty)`.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the module refuses.
    pub fn sign(&self, context: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let m = framed(context, msg);
        let mut s1 = vec![0u8; self.suite.mldsa_signing().signature_len()];
        let n = self.mldsa.sign(&m, &mut s1)?;
        s1.truncate(n);
        let s2 = match &self.ecdsa {
            Some((k, _)) => k.sign(&SystemRandom::new(), &m)?.as_ref().to_vec(),
            None => Vec::new(),
        };
        let mut e = Enc::new();
        e.bytes(&s1).bytes(&s2);
        Ok(e.finish())
    }
}

/// `lp(context) || msg`: binds a signature to its use.
fn framed(context: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut e = Enc::new();
    e.bytes(context).raw(msg);
    e.finish()
}

/// SHA-384 of the parts, each with a 32-bit length prefix, after a label.
pub(crate) fn hash384(label: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut ctx = digest::Context::new(&digest::SHA384);
    ctx.update(&(label.len() as u32).to_be_bytes());
    ctx.update(label);
    for p in parts {
        ctx.update(&(p.len() as u32).to_be_bytes());
        ctx.update(p);
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kem_suite_round_trips_and_restores() {
        for s in KemSuite::ALL {
            let sk = KemSecretKey::generate(s).unwrap();
            let pk = KemPublicKey::from_bytes(&sk.public().to_bytes()).unwrap();
            let (ct, ss) = pk.encapsulate().unwrap();
            assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss, "{}", s.name());
            let back = KemSecretKey::from_secret_bytes(&sk.to_secret_bytes().unwrap()).unwrap();
            assert_eq!(*back.decapsulate(&ct).unwrap(), *ss);
            assert_eq!(back.public(), sk.public());
            // A different key derives a different secret (implicit rejection for ML-KEM).
            let other = KemSecretKey::generate(s).unwrap();
            assert_ne!(*other.decapsulate(&ct).unwrap_or_default(), *ss);
        }
    }

    #[test]
    fn hybrid_secret_depends_on_both_components() {
        let sk = KemSecretKey::generate(KemSuite::MlKem1024P384).unwrap();
        let (ct, ss) = sk.public().encapsulate().unwrap();
        // Replace the ephemeral classical key: the combined secret changes.
        let mut d = Dec::new(&ct);
        let ct_m = d.bytes(4096).unwrap().to_vec();
        let eph = AgreeKey::generate(&agreement::ECDH_P384).unwrap();
        let mut e = Enc::new();
        e.bytes(&ct_m)
            .bytes(eph.compute_public_key().unwrap().as_ref());
        assert_ne!(*sk.decapsulate(&e.finish()).unwrap(), *ss);
    }

    #[test]
    fn every_sig_suite_signs_verifies_and_binds_its_context() {
        for s in SigSuite::ALL {
            let k = SigningKey::generate(s).unwrap();
            let sig = k.sign(b"ctx", b"msg").unwrap();
            let vk = VerifyingKey::from_bytes(&k.public().to_bytes()).unwrap();
            vk.verify(b"ctx", b"msg", &sig).unwrap();
            assert!(vk.verify(b"other", b"msg", &sig).is_err());
            assert!(vk.verify(b"ctx", b"msg2", &sig).is_err());
            let back = SigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap();
            assert_eq!(back.public(), k.public());
        }
    }

    #[test]
    fn a_composite_signature_needs_both_halves() {
        let k = SigningKey::generate(SigSuite::MlDsa65EcdsaP384).unwrap();
        let sig = k.sign(b"c", b"m").unwrap();
        let mut d = Dec::new(&sig);
        let s1 = d.bytes(8192).unwrap().to_vec();
        let mut e = Enc::new();
        e.bytes(&s1).bytes(&[]);
        assert!(k.public().verify(b"c", b"m", &e.finish()).is_err());
    }

    #[test]
    fn approval_table() {
        assert!(!KemSuite::MlKem768X25519.all_nist_approved());
        assert!(KemSuite::MlKem1024P384.all_nist_approved());
        assert!(KemSuite::MlKem1024.all_nist_approved());
    }
}
