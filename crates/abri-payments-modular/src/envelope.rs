// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The sealed envelope and its three signatures.
//!
//! ```text
//! envelope = "APM1" || lp(header) || lp(body) || lp(sender sig) || lp(wrap) || lp(hop)
//! header   = version, msg_id, created_at, expires_at, kind, author, destination,
//!            sender, sender key fingerprint, prior digest (optional)
//! body     = dek_commit:48 || nonce:12 || AES-256-GCM(dek, inner, aad = header)
//! inner    = author fields || lp(message) || lp(author sig)
//! wrap     = recipient, KEM suite, recipient key fingerprint, KEM ciphertext,
//!            nonce:12, AES-256-GCM(kek, dek, aad = content digest || recipient)
//! hop      = hop signer, hop key fingerprint, signature over (content digest, wrap)
//! ```
//!
//! - The author signature (inside the ciphertext) binds the author, message identifier,
//!   window, kind, final destination and message. It survives routing and translation, so the
//!   final party verifies the originating SDK end to end, and nobody can redirect the message.
//! - The sender signature covers the header and the body ciphertext (the content digest). In
//!   route mode it stays the originating SDK's; after translation it is the switch's.
//! - The hop signature covers the content digest and the wrap. Whoever wraps the data key
//!   signs it, so a recipient knows which certified party chose it as recipient.
//! - The DEK commitment (SHA-384 under a label) is inside the signed body, so a party that
//!   knows the data key cannot substitute another key that decrypts the same ciphertext to
//!   another plaintext (AES-GCM alone does not commit to its key).

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::issuer::IssuedToken;
use crate::suite::{hash384, KemPublicKey, KemSecretKey, KemSuite, Len32, KEY_LEN};
use crate::wire::{check_id, Dec, Enc, MAX_FIELD};

pub(crate) const SENDER_CONTEXT: &[u8] = b"APM-SENDER-v1";
pub(crate) const HOP_CONTEXT: &[u8] = b"APM-HOP-v1";
pub(crate) const AUTHOR_CONTEXT: &[u8] = b"APM-AUTHOR-v1";
const MAGIC: &[u8; 4] = b"APM1";
const VERSION: u8 = 1;
/// Largest number of issuer tokens in one message.
pub const MAX_TOKENS: usize = 16;
/// Largest envelope accepted (payload plus overhead).
pub const MAX_ENVELOPE: usize = MAX_FIELD + (1 << 18);
/// Largest body accepted.
const MAX_BODY: usize = MAX_FIELD + (1 << 17);
/// Smallest body: commitment, nonce and tag.
const MIN_BODY: usize = 48 + NONCE_LEN + 16;

/// Application content: issuer tokens and an opaque payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Tokens from third-party issuers that the message relies on.
    pub tokens: Vec<IssuedToken>,
    /// The application payload, opaque to this crate.
    pub payload: Vec<u8>,
}

impl Message {
    /// Encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for more than [`MAX_TOKENS`] tokens or an encoding above
    /// [`MAX_FIELD`], which no receiver would accept.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.tokens.len() > MAX_TOKENS {
            return Err(Error::Argument("too many tokens"));
        }
        if self.payload.len() > MAX_FIELD {
            return Err(Error::Argument("payload above the 16 MiB limit"));
        }
        let mut e = Enc::new();
        e.u8(self.tokens.len() as u8);
        for t in &self.tokens {
            t.encode(&mut e);
        }
        e.bytes(&self.payload);
        let out = e.finish();
        if out.len() > MAX_FIELD {
            return Err(Error::Argument("message above the 16 MiB limit"));
        }
        Ok(out)
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes or too many tokens.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let n = d.u8()? as usize;
        if n > MAX_TOKENS {
            return Err(Error::Format("too many tokens"));
        }
        let mut tokens = Vec::with_capacity(n);
        for _ in 0..n {
            tokens.push(IssuedToken::decode(&mut d)?);
        }
        let payload = d.bytes(MAX_FIELD)?.to_vec();
        d.end()?;
        Ok(Self { tokens, payload })
    }
}

/// The cleartext header, covered by the sender signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Message identifier chosen by the author (random).
    pub msg_id: [u8; 16],
    /// Creation time, Unix seconds.
    pub created_at: u64,
    /// Expiry, Unix seconds (exclusive).
    pub expires_at: u64,
    /// Application message kind (for example payment, return, status).
    pub kind: u16,
    /// The authoring SDK.
    pub author: String,
    /// The final destination party.
    pub destination: String,
    /// The party that sealed this body: the author, or a switch after translation.
    pub sender: String,
    /// Fingerprint of the sender's signature key.
    pub sender_key: [u8; 32],
    /// Content digest of the inbound envelope this one translates, if any.
    pub prior: Option<[u8; 48]>,
}

impl Header {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(VERSION)
            .raw(&self.msg_id)
            .u64(self.created_at)
            .u64(self.expires_at)
            .u16(self.kind)
            .bytes(self.author.as_bytes())
            .bytes(self.destination.as_bytes())
            .bytes(self.sender.as_bytes())
            .raw(&self.sender_key);
        match &self.prior {
            Some(p) => e.u8(1).raw(p),
            None => e.u8(0),
        };
        e.finish()
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        if d.u8()? != VERSION {
            return Err(Error::Format("unsupported envelope version"));
        }
        let h = Self {
            msg_id: d.array::<16>()?,
            created_at: d.u64()?,
            expires_at: d.u64()?,
            kind: d.u16()?,
            author: id(d.bytes(64)?)?,
            destination: id(d.bytes(64)?)?,
            sender: id(d.bytes(64)?)?,
            sender_key: d.array::<32>()?,
            prior: match d.u8()? {
                0 => None,
                1 => Some(d.array::<48>()?),
                _ => return Err(Error::Format("bad prior flag")),
            },
        };
        d.end()?;
        Ok(h)
    }
}

/// The author part, sealed inside the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Inner {
    pub author_key: [u8; 32],
    pub message: Vec<u8>,
    pub author_sig: Vec<u8>,
}

/// The bytes the author signs.
pub(crate) fn author_tbs(h: &Header, author_key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut e = Enc::new();
    e.raw(&h.msg_id)
        .u64(h.created_at)
        .u64(h.expires_at)
        .u16(h.kind)
        .bytes(h.author.as_bytes())
        .raw(author_key)
        .bytes(h.destination.as_bytes())
        .bytes(message);
    e.finish()
}

impl Inner {
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Enc::new();
        e.raw(&self.author_key)
            .bytes(&self.message)
            .bytes(&self.author_sig);
        Zeroizing::new(e.finish())
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let i = Self {
            author_key: d.array::<32>()?,
            message: d.bytes(MAX_FIELD)?.to_vec(),
            author_sig: d.bytes(1 << 14)?.to_vec(),
        };
        d.end()?;
        Ok(i)
    }
}

/// The data key wrapped to one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrap {
    /// Recipient identifier.
    pub recipient: String,
    /// KEM suite used.
    pub kem: KemSuite,
    /// Fingerprint of the recipient's key establishment key.
    pub recipient_key: [u8; 32],
    pub(crate) kem_ct: Vec<u8>,
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: Vec<u8>,
}

impl Wrap {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(self.recipient.as_bytes())
            .u8(self.kem.code())
            .raw(&self.recipient_key)
            .bytes(&self.kem_ct)
            .raw(&self.nonce)
            .bytes(&self.wrapped);
        e.finish()
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let w = Self {
            recipient: id(d.bytes(64)?)?,
            kem: KemSuite::from_code(d.u8()?)?,
            recipient_key: d.array::<32>()?,
            kem_ct: d.bytes(8192)?.to_vec(),
            nonce: d.array::<NONCE_LEN>()?,
            wrapped: d.bytes(64)?.to_vec(),
        };
        d.end()?;
        Ok(w)
    }
}

/// The hop signature over the content digest and the wrap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    /// The party that wrapped the data key.
    pub signer: String,
    /// Fingerprint of its signature key.
    pub signer_key: [u8; 32],
    pub(crate) signature: Vec<u8>,
}

impl Hop {
    fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(self.signer.as_bytes())
            .raw(&self.signer_key)
            .bytes(&self.signature);
        e.finish()
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Dec::new(b);
        let h = Self {
            signer: id(d.bytes(64)?)?,
            signer_key: d.array::<32>()?,
            signature: d.bytes(1 << 14)?.to_vec(),
        };
        d.end()?;
        Ok(h)
    }
}

/// A sealed envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The header.
    pub header: Header,
    pub(crate) header_bytes: Vec<u8>,
    pub(crate) body: Vec<u8>,
    pub(crate) sender_sig: Vec<u8>,
    /// The wrap.
    pub wrap: Wrap,
    /// The hop signature.
    pub hop: Hop,
}

impl Envelope {
    /// Encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(MAGIC)
            .bytes(&self.header_bytes)
            .bytes(&self.body)
            .bytes(&self.sender_sig)
            .bytes(&self.wrap.to_bytes())
            .bytes(&self.hop.to_bytes());
        e.finish()
    }

    /// Strict decoding. Nothing is verified here; use the party APIs.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for malformed bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_ENVELOPE {
            return Err(Error::Format("envelope too large"));
        }
        let mut d = Dec::new(b);
        if &d.array::<4>()? != MAGIC {
            return Err(Error::Format("not an envelope"));
        }
        let header_bytes = d.bytes(1024)?.to_vec();
        let body = d.bytes(MAX_BODY)?.to_vec();
        let sender_sig = d.bytes(1 << 14)?.to_vec();
        let wrap = Wrap::from_bytes(d.bytes(1 << 14)?)?;
        let hop = Hop::from_bytes(d.bytes(1 << 14)?)?;
        d.end()?;
        let header = Header::from_bytes(&header_bytes)?;
        if header.to_bytes() != header_bytes {
            return Err(Error::Format("non-canonical header"));
        }
        if body.len() < MIN_BODY {
            return Err(Error::Format("body too short"));
        }
        Ok(Self {
            header,
            header_bytes,
            body,
            sender_sig,
            wrap,
            hop,
        })
    }

    /// The content digest: SHA-384 over the header and the body ciphertext.
    pub fn content_digest(&self) -> [u8; 48] {
        content_digest(&self.header_bytes, &self.body)
    }

    pub(crate) fn hop_tbs(&self) -> [u8; 48] {
        hop_tbs(
            &self.content_digest(),
            &self.wrap,
            &self.hop.signer,
            &self.hop.signer_key,
        )
    }
}

pub(crate) fn content_digest(header: &[u8], body: &[u8]) -> [u8; 48] {
    hash384(b"APM-CONTENT-v1", &[header, body])
}

pub(crate) fn hop_tbs(digest: &[u8; 48], wrap: &Wrap, signer: &str, key: &[u8; 32]) -> [u8; 48] {
    hash384(
        b"APM-HOP-v1",
        &[digest, &wrap.to_bytes(), signer.as_bytes(), key],
    )
}

fn dek_commit(dek: &[u8; KEY_LEN]) -> [u8; 48] {
    hash384(b"APM-DEK-COMMIT-v1", &[dek])
}

fn aes(key: &[u8]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key)?))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    aws_lc_rs::rand::fill(&mut b)?;
    Ok(b)
}

/// Encrypts the inner part under a fresh data key. Returns the body and the data key.
pub(crate) fn seal_body(
    header_bytes: &[u8],
    inner: &Inner,
) -> Result<(Vec<u8>, Zeroizing<[u8; KEY_LEN]>)> {
    let dek = Zeroizing::new(random::<KEY_LEN>()?);
    let nonce = random::<NONCE_LEN>()?;
    let mut buf = inner.to_bytes().to_vec();
    aes(&dek[..])?.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(header_bytes),
        &mut buf,
    )?;
    let mut body = Vec::with_capacity(48 + NONCE_LEN + buf.len());
    body.extend_from_slice(&dek_commit(&dek));
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&buf);
    Ok((body, dek))
}

/// Checks the commitment and decrypts the inner part.
pub(crate) fn open_body(header_bytes: &[u8], body: &[u8], dek: &[u8; KEY_LEN]) -> Result<Inner> {
    check_commit(body, dek)?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&body[48..48 + NONCE_LEN]);
    let mut buf = Zeroizing::new(body[48 + NONCE_LEN..].to_vec());
    let pt = aes(&dek[..])?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header_bytes),
            &mut buf,
        )
        .map_err(|_| Error::Verify("body authentication"))?;
    Inner::from_bytes(pt)
}

/// Checks the commitment alone (route mode, where the switch does not decrypt).
pub(crate) fn check_commit(body: &[u8], dek: &[u8; KEY_LEN]) -> Result<()> {
    if body.len() < MIN_BODY {
        return Err(Error::Format("body too short"));
    }
    aws_lc_rs::constant_time::verify_slices_are_equal(&body[..48], &dek_commit(dek))
        .map_err(|_| Error::Verify("data key commitment"))
}

fn kek(
    ss: &[u8; KEY_LEN],
    digest: &[u8; 48],
    recipient: &str,
    kem_ct: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, b"APM-KEK-v1").extract(ss);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let ct_digest = hash384(b"APM-KEM-CT-v1", &[kem_ct]);
    prk.expand(&[digest, recipient.as_bytes(), &ct_digest], Len32)?
        .fill(&mut out[..])?;
    Ok(out)
}

fn wrap_aad(digest: &[u8; 48], recipient: &str) -> Vec<u8> {
    let mut e = Enc::new();
    e.raw(digest).bytes(recipient.as_bytes());
    e.finish()
}

/// Wraps the data key to a recipient key.
pub(crate) fn wrap_dek(
    digest: &[u8; 48],
    recipient: &str,
    key: &KemPublicKey,
    dek: &[u8; KEY_LEN],
) -> Result<Wrap> {
    check_id(recipient.as_bytes())?;
    let (kem_ct, ss) = key.encapsulate()?;
    let k = kek(&ss, digest, recipient, &kem_ct)?;
    let nonce = random::<NONCE_LEN>()?;
    let mut buf = dek.to_vec();
    aes(&k[..])?.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(wrap_aad(digest, recipient)),
        &mut buf,
    )?;
    Ok(Wrap {
        recipient: recipient.to_owned(),
        kem: key.suite(),
        recipient_key: kem_fingerprint(key),
        kem_ct,
        nonce,
        wrapped: buf,
    })
}

/// Unwraps the data key with the recipient's secret key.
pub(crate) fn unwrap_dek(
    digest: &[u8; 48],
    wrap: &Wrap,
    key: &KemSecretKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if key.suite() != wrap.kem || kem_fingerprint(key.public()) != wrap.recipient_key {
        return Err(Error::Argument("wrap is for another key"));
    }
    let ss = key.decapsulate(&wrap.kem_ct)?;
    let k = kek(&ss, digest, &wrap.recipient, &wrap.kem_ct)?;
    let mut buf = Zeroizing::new(wrap.wrapped.clone());
    let pt = aes(&k[..])?
        .open_in_place(
            Nonce::assume_unique_for_key(wrap.nonce),
            Aad::from(wrap_aad(digest, &wrap.recipient)),
            &mut buf,
        )
        .map_err(|_| Error::Verify("data key unwrap"))?;
    if pt.len() != KEY_LEN {
        return Err(Error::Verify("data key length"));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(pt);
    Ok(dek)
}

/// Fingerprint of a key establishment key.
pub fn kem_fingerprint(k: &KemPublicKey) -> [u8; 32] {
    let d = hash384(b"APM-KEM-FINGERPRINT-v1", &[&k.to_bytes()]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

/// Assembles an envelope from its parts, refusing one that no receiver would decode.
pub(crate) fn assemble(
    header: Header,
    header_bytes: Vec<u8>,
    body: Vec<u8>,
    sender_sig: Vec<u8>,
    wrap: Wrap,
    hop: Hop,
) -> Result<Envelope> {
    if body.len() > MAX_BODY {
        return Err(Error::Argument("body above the limit a receiver accepts"));
    }
    let env = Envelope {
        header,
        header_bytes,
        body,
        sender_sig,
        wrap,
        hop,
    };
    if env.to_bytes().len() > MAX_ENVELOPE {
        return Err(Error::Argument(
            "envelope above the limit a receiver accepts",
        ));
    }
    Ok(env)
}

pub(crate) fn new_inner(author_key: [u8; 32], message: Vec<u8>, author_sig: Vec<u8>) -> Inner {
    Inner {
        author_key,
        message,
        author_sig,
    }
}

pub(crate) fn new_msg_id() -> Result<[u8; 16]> {
    random::<16>()
}

fn id(b: &[u8]) -> Result<String> {
    check_id(b).map_err(|_| Error::Format("bad identifier"))?;
    Ok(String::from_utf8_lossy(b).into_owned())
}
