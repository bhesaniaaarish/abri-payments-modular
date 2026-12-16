// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! # abri-payments-modular
//!
//! Post-quantum payment messaging between a sending party, a central switch and a receiving
//! party, with tokens from third-party issuers, on the FIPS 140-3 validated AWS-LC module.
//!
//! - [`trust`]: the source of trust. One root key certifies every party by role.
//! - [`issuer`]: third-party issuers, BIP-44 style token keys, delegations, tokens.
//! - [`party`]: the [`party::Sdk`] that authors and seals, the [`party::Switch`] that routes
//!   or translates, the [`party::ReceivingParty`] that opens.
//! - [`agility`]: primary and fallback profiles, signed break notices, automatic switch-over.
//! - [`suite`]: ML-KEM-512/768/1024, ML-DSA-44/65/87, ECDH and ECDSA on P-256, P-384 and
//!   P-521, Ed25519, and X25519 (hybrid only), through `aws-lc-rs`.
//! - [`envelope`]: the wire format and its three signatures.
//! - [`replay`]: once-only acceptance with a MAC-chained journal.
//! - [`runtime`]: refuse to start unless the module is in FIPS mode.
//!
//! Every approved primitive comes from AWS-LC. The crate adds no cryptographic code of its
//! own beyond the combiners and the key tree, each built from approved primitives (SHA3-256,
//! SHA-384, HKDF-SHA-384, HMAC-SHA-512). X25519 is the one non-approved algorithm; it is used
//! only inside a hybrid next to ML-KEM-768, never alone, and can be left out by choosing a
//! NIST-only profile.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod agility;
pub mod derive;
pub mod envelope;
pub mod error;
pub mod issuer;
pub mod party;
pub mod replay;
pub mod runtime;
pub mod sandbox;
pub mod suite;
pub mod trust;
mod wire;

pub use error::{Error, Result};
pub use wire::MAX_FIELD;

#[cfg(all(not(feature = "fips"), not(feature = "non-fips")))]
compile_error!("enable the `fips` feature (default) or, for development only, `non-fips`");
