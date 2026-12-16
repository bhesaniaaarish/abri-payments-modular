// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Start-up check of the cryptographic module.

use crate::error::{Error, Result};

/// What the runtime demands of the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Refuse to start unless AWS-LC reports FIPS mode. The production setting.
    RequireFips,
    /// Start either way and report the state. For development on platforms where the FIPS
    /// module does not build.
    ReportOnly,
}

/// The state of the module, as reported at start-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runtime {
    fips: bool,
    version: &'static str,
}

impl Runtime {
    /// Checks the module. Call once at process start, before any other call of this crate.
    ///
    /// # Errors
    ///
    /// [`Error::NotFips`] under [`Mode::RequireFips`] when the module is not in FIPS mode.
    pub fn new(mode: Mode) -> Result<Self> {
        let fips = aws_lc_rs::try_fips_mode().is_ok();
        if mode == Mode::RequireFips && !fips {
            return Err(Error::NotFips);
        }
        Ok(Self {
            fips,
            version: aws_lc_rs::awslc_version(),
        })
    }

    /// True when the module runs in FIPS mode.
    pub fn fips(&self) -> bool {
        self.fips
    }

    /// The AWS-LC release linked into the process.
    pub fn version(&self) -> &'static str {
        self.version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_module() {
        let r = Runtime::new(Mode::ReportOnly).unwrap();
        assert!(!r.version().is_empty());
        #[cfg(feature = "fips")]
        {
            assert!(r.fips());
            Runtime::new(Mode::RequireFips).unwrap();
        }
    }
}
