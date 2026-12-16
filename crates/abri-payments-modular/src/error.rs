// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The error type of the crate.

use core::fmt;

/// Every failure of this crate. Messages are fixed strings, so an error never echoes secret
/// or attacker-chosen bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The cryptographic module refused an operation or a key.
    Crypto(&'static str),
    /// Input bytes are malformed, truncated or carry trailing data.
    Format(&'static str),
    /// A signature, tag or certificate did not verify.
    Verify(&'static str),
    /// The trust chain refuses the party, the role or the time.
    Trust(&'static str),
    /// The algorithm policy refuses the suite (unknown, not enabled, or broken).
    Policy(&'static str),
    /// The record identifier was already accepted.
    Replayed,
    /// The replay store cannot be read or written.
    Store(&'static str),
    /// The caller passed an invalid argument.
    Argument(&'static str),
    /// The runtime was asked for FIPS mode and the module is not in FIPS mode.
    NotFips,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(m) => write!(f, "cryptographic operation failed: {m}"),
            Self::Format(m) => write!(f, "malformed input: {m}"),
            Self::Verify(m) => write!(f, "verification failed: {m}"),
            Self::Trust(m) => write!(f, "trust refused: {m}"),
            Self::Policy(m) => write!(f, "algorithm policy refused: {m}"),
            Self::Replayed => f.write_str("record already accepted"),
            Self::Store(m) => write!(f, "replay store: {m}"),
            Self::Argument(m) => write!(f, "invalid argument: {m}"),
            Self::NotFips => f.write_str("the cryptographic module is not in FIPS mode"),
        }
    }
}

impl std::error::Error for Error {}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto("refused by the module")
    }
}

impl From<aws_lc_rs::error::KeyRejected> for Error {
    fn from(_: aws_lc_rs::error::KeyRejected) -> Self {
        Self::Crypto("key rejected")
    }
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;
