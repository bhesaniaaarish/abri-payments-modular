// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Canonical encoding: big-endian integers and byte strings with a 32-bit length prefix.
//! Every decoder is strict: it refuses truncation, oversized lengths and trailing bytes.

use crate::error::{Error, Result};

/// Largest byte string any field may carry (16 MiB). Payloads above it are refused.
pub const MAX_FIELD: usize = 16 << 20;

/// Builds an encoding.
#[derive(Default)]
pub(crate) struct Enc(Vec<u8>);

impl Enc {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }
    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub(crate) fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// A byte string with a 32-bit length prefix. Callers keep fields below [`MAX_FIELD`].
    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Self {
        let n = u32::try_from(b.len()).unwrap_or(u32::MAX);
        self.u32(n).raw(b)
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads an encoding.
pub(crate) struct Dec<'a> {
    b: &'a [u8],
}

impl<'a> Dec<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(Error::Format("truncated"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    /// A byte string with a 32-bit length prefix, at most `max` bytes.
    pub(crate) fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Format("field too long"));
        }
        self.take(n)
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Format("trailing bytes"))
        }
    }
}

/// Checks an identifier: 1 to 64 bytes of printable ASCII.
pub(crate) fn check_id(id: &[u8]) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.iter().all(|c| c.is_ascii_graphic()) {
        return Err(Error::Argument(
            "an identifier is 1 to 64 printable ASCII bytes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strictness() {
        let mut e = Enc::new();
        e.u8(1).u16(2).u32(3).u64(4).bytes(b"abc");
        let v = e.finish();
        let mut d = Dec::new(&v);
        assert_eq!(d.u8().unwrap(), 1);
        assert_eq!(d.u16().unwrap(), 2);
        assert_eq!(d.u32().unwrap(), 3);
        assert_eq!(d.u64().unwrap(), 4);
        assert_eq!(d.bytes(3).unwrap(), b"abc");
        d.end().unwrap();
        let mut d = Dec::new(&v[..v.len() - 1]);
        d.u8().unwrap();
        d.u16().unwrap();
        d.u32().unwrap();
        d.u64().unwrap();
        assert_eq!(d.bytes(3).unwrap_err(), Error::Format("truncated"));
        let mut d = Dec::new(&v);
        d.u8().unwrap();
        d.u16().unwrap();
        d.u32().unwrap();
        d.u64().unwrap();
        assert_eq!(d.bytes(2).unwrap_err(), Error::Format("field too long"));
    }

    #[test]
    fn identifiers() {
        assert!(check_id(b"party-a").is_ok());
        assert!(check_id(b"").is_err());
        assert!(check_id(b"has space").is_err());
        assert!(check_id(&[b'a'; 65]).is_err());
    }
}
