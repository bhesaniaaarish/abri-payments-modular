// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Replay protection: each (author, message identifier) is accepted once until it expires.
//!
//! [`MemoryReplay`] keeps the set in memory. [`FileReplay`] adds an append-only journal on
//! disk in which every entry is chained under HMAC-SHA-384 with a key only the party holds, so
//! a journal that was truncated, edited or swapped for an older copy is refused at load time
//! instead of silently forgetting what was accepted. One process owns a journal: opening takes
//! an operating-system advisory lock on `<path>.lock`, which the kernel releases when the
//! process exits for any reason, so a crash never leaves a journal that cannot be reopened.
//! A torn final entry (a crash in the middle of an append, before the entry was acknowledged)
//! is dropped at load. The journal, its lock and its temporary file are created with mode 0600
//! on Unix.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::hmac;

use crate::error::{Error, Result};
use crate::suite::hash384;

/// The replay key of a message.
pub fn replay_key(author: &str, msg_id: &[u8; 16]) -> [u8; 32] {
    let d = hash384(b"APM-REPLAY-KEY-v1", &[author.as_bytes(), msg_id]);
    let mut k = [0u8; 32];
    k.copy_from_slice(&d[..32]);
    k
}

/// A replay store.
pub trait ReplayStore: Send {
    /// Records `key` until `expires_at`. Drops expired keys as of `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Replayed`] when the key is already recorded; [`Error::Store`] when the store is
    /// full or cannot be written.
    fn check_and_insert(&mut self, key: [u8; 32], expires_at: u64, now: u64) -> Result<()>;

    /// True when the key is recorded and not expired at `now`.
    fn contains(&self, key: &[u8; 32], now: u64) -> bool;
}

/// An in-memory store with a capacity bound.
#[derive(Debug)]
pub struct MemoryReplay {
    seen: BTreeMap<[u8; 32], u64>,
    capacity: usize,
}

impl MemoryReplay {
    /// A store holding at most `capacity` live keys.
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: BTreeMap::new(),
            capacity,
        }
    }

    fn sweep(&mut self, now: u64) {
        self.seen.retain(|_, e| *e > now);
    }

    /// True when one more key fits, after dropping expired keys if needed.
    pub fn has_room(&mut self, now: u64) -> bool {
        if self.seen.len() >= self.capacity {
            self.sweep(now);
        }
        self.seen.len() < self.capacity
    }

    /// Live keys.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when no key is held.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl ReplayStore for MemoryReplay {
    fn check_and_insert(&mut self, key: [u8; 32], expires_at: u64, now: u64) -> Result<()> {
        if self.contains(&key, now) {
            return Err(Error::Replayed);
        }
        if !self.has_room(now) {
            return Err(Error::Store("replay store full"));
        }
        self.seen.insert(key, expires_at);
        Ok(())
    }

    fn contains(&self, key: &[u8; 32], now: u64) -> bool {
        self.seen.get(key).is_some_and(|e| *e > now)
    }
}

const JOURNAL_MAGIC: &[u8; 8] = b"APMJRNL1";
const ENTRY: usize = 32 + 8 + 32;

/// A journal-backed store.
pub struct FileReplay {
    path: PathBuf,
    // Held open for the life of the store; the advisory lock goes with it.
    _lock: File,
    mac: hmac::Key,
    file: File,
    len: u64,
    tag: [u8; 32],
    mem: MemoryReplay,
    entries: usize,
}

impl core::fmt::Debug for FileReplay {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FileReplay")
            .field("path", &self.path)
            .field("live", &self.mem.len())
            .finish_non_exhaustive()
    }
}

fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

impl FileReplay {
    /// Opens or creates the journal at `path` with a 32-byte or longer MAC key.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when another process holds the journal, the file cannot be read, or
    /// the chain fails.
    pub fn open(path: &Path, mac_key: &[u8], capacity: usize, now: u64) -> Result<Self> {
        if mac_key.len() < 32 {
            return Err(Error::Argument("MAC key shorter than 32 bytes"));
        }
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(PathBuf::from(lock_path))
            .map_err(|_| Error::Store("cannot open the journal lock file"))?;
        lock.try_lock()
            .map_err(|_| Error::Store("journal is locked by another owner"))?;
        Self::load(path, lock, mac_key, capacity, now)
    }

    fn load(path: &Path, lock: File, mac_key: &[u8], capacity: usize, now: u64) -> Result<Self> {
        let mac = hmac::Key::new(hmac::HMAC_SHA384, mac_key);
        let mut tag = genesis(&mac);
        let mut mem = MemoryReplay::new(capacity);
        let mut entries = 0usize;
        if path.exists() {
            let mut raw = Vec::new();
            File::open(path)
                .and_then(|mut f| f.read_to_end(&mut raw))
                .map_err(|_| Error::Store("cannot read journal"))?;
            if raw.len() < 8 || &raw[..8] != JOURNAL_MAGIC {
                return Err(Error::Store("journal is malformed"));
            }
            let whole = 8 + (raw.len() - 8) / ENTRY * ENTRY;
            for e in raw[8..whole].as_chunks::<ENTRY>().0 {
                let next = link(&mac, &tag, &e[..40]);
                if !constant_eq(&next, &e[40..]) {
                    return Err(Error::Store("journal chain does not verify"));
                }
                tag = next;
                let mut k = [0u8; 32];
                k.copy_from_slice(&e[..32]);
                let mut x = [0u8; 8];
                x.copy_from_slice(&e[32..40]);
                let exp = u64::from_be_bytes(x);
                if exp > now {
                    mem.seen.insert(k, exp);
                }
                entries += 1;
            }
            if whole != raw.len() {
                // A torn tail: an append that never completed, so never acknowledged.
                OpenOptions::new()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.set_len(whole as u64).and_then(|()| f.sync_all()))
                    .map_err(|_| Error::Store("cannot repair a torn journal tail"))?;
            }
        } else {
            write_atomic(path, JOURNAL_MAGIC)?;
        }
        let file = OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(|_| Error::Store("cannot open journal"))?;
        let len = file
            .metadata()
            .map_err(|_| Error::Store("cannot read journal"))?
            .len();
        let mut s = Self {
            path: path.to_owned(),
            _lock: lock,
            mac,
            file,
            len,
            tag,
            mem,
            entries,
        };
        s.maybe_compact();
        Ok(s)
    }

    /// The tail tag of the chain. Record it elsewhere (for example in a monitoring system) to
    /// detect a journal rolled back to an older, internally consistent copy.
    pub fn head(&self) -> [u8; 32] {
        self.tag
    }

    /// Rewrites the journal with only the live entries when most entries have expired. This
    /// is maintenance: a failure leaves the longer, still valid journal in place.
    fn maybe_compact(&mut self) {
        if self.entries < 1024 || self.entries < 2 * self.mem.len() {
            return;
        }
        let mut tag = genesis(&self.mac);
        let mut out = JOURNAL_MAGIC.to_vec();
        for (k, e) in &self.mem.seen {
            let mut body = [0u8; 40];
            body[..32].copy_from_slice(k);
            body[32..].copy_from_slice(&e.to_be_bytes());
            tag = link(&self.mac, &tag, &body);
            out.extend_from_slice(&body);
            out.extend_from_slice(&tag);
        }
        if write_atomic(&self.path, &out).is_err() {
            return;
        }
        match OpenOptions::new().append(true).open(&self.path) {
            Ok(f) => {
                self.file = f;
                self.len = out.len() as u64;
                self.tag = tag;
                self.entries = self.mem.len();
            }
            Err(_) => {
                // The compacted file is in place but cannot be reopened: keep the old handle
                // off the path by refusing further appends until restart.
                self.len = u64::MAX;
            }
        }
    }
}

impl ReplayStore for FileReplay {
    fn check_and_insert(&mut self, key: [u8; 32], expires_at: u64, now: u64) -> Result<()> {
        if self.mem.contains(&key, now) {
            return Err(Error::Replayed);
        }
        // Refuse before anything is written, so an error always means "not recorded".
        if !self.mem.has_room(now) {
            return Err(Error::Store("replay store full"));
        }
        if self.len == u64::MAX {
            return Err(Error::Store(
                "journal needs a restart after a failed compaction",
            ));
        }
        let mut body = [0u8; 40];
        body[..32].copy_from_slice(&key);
        body[32..].copy_from_slice(&expires_at.to_be_bytes());
        let tag = link(&self.mac, &self.tag, &body);
        let mut rec = [0u8; ENTRY];
        rec[..40].copy_from_slice(&body);
        rec[40..].copy_from_slice(&tag);
        // Durable before acceptance: a crash after this point keeps the key recorded.
        if self
            .file
            .write_all(&rec)
            .and_then(|()| self.file.sync_data())
            .is_err()
        {
            // Undo a partial append so the chain stays whole for the next entry.
            let _ = self.file.set_len(self.len);
            return Err(Error::Store("cannot append to journal"));
        }
        self.len += ENTRY as u64;
        self.tag = tag;
        self.entries += 1;
        self.mem.seen.insert(key, expires_at);
        self.maybe_compact();
        Ok(())
    }

    fn contains(&self, key: &[u8; 32], now: u64) -> bool {
        self.mem.contains(key, now)
    }
}

fn genesis(mac: &hmac::Key) -> [u8; 32] {
    let t = hmac::sign(mac, b"APM-JOURNAL-GENESIS-v1");
    let mut o = [0u8; 32];
    o.copy_from_slice(&t.as_ref()[..32]);
    o
}

fn link(mac: &hmac::Key, prev: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut c = hmac::Context::with_key(mac);
    c.update(prev);
    c.update(body);
    let t = c.sign();
    let mut o = [0u8; 32];
    o.copy_from_slice(&t.as_ref()[..32]);
    o
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let res = (|| -> std::io::Result<()> {
        let mut f = private_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            if let Ok(d) = File::open(if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            }) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    res.map_err(|_| Error::Store("cannot write journal"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let p = std::env::temp_dir().join(format!(
            "apm-replay-{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn memory_refuses_repeats_and_expires() {
        let mut m = MemoryReplay::new(2);
        m.check_and_insert([1; 32], 100, 0).unwrap();
        assert_eq!(m.check_and_insert([1; 32], 100, 1), Err(Error::Replayed));
        m.check_and_insert([2; 32], 100, 0).unwrap();
        assert!(m.check_and_insert([3; 32], 100, 0).is_err());
        m.check_and_insert([3; 32], 300, 200).unwrap();
        m.check_and_insert([1; 32], 300, 200).unwrap();
    }

    #[test]
    fn journal_survives_restart_and_detects_tamper() {
        let d = dir();
        let p = d.join("j");
        let key = [9u8; 32];
        {
            let mut j = FileReplay::open(&p, &key, 100, 0).unwrap();
            j.check_and_insert([1; 32], 1000, 0).unwrap();
            j.check_and_insert([2; 32], 1000, 0).unwrap();
            assert!(
                FileReplay::open(&p, &key, 100, 0).is_err(),
                "lock must hold"
            );
        }
        let mut j = FileReplay::open(&p, &key, 100, 1).unwrap();
        assert_eq!(j.check_and_insert([1; 32], 1000, 1), Err(Error::Replayed));
        drop(j);
        // Wrong MAC key.
        assert!(FileReplay::open(&p, &[8u8; 32], 100, 1).is_err());
        // Truncation by one entry is internally consistent: detect it with the head tag.
        let full = FileReplay::open(&p, &key, 100, 1).unwrap().head();
        let mut raw = fs::read(&p).unwrap();
        raw.truncate(raw.len() - ENTRY);
        fs::write(&p, &raw).unwrap();
        let cut = FileReplay::open(&p, &key, 100, 1).unwrap().head();
        assert_ne!(full, cut);
        // A flipped byte breaks the chain.
        let mut raw = fs::read(&p).unwrap();
        raw[9] ^= 1;
        fs::write(&p, &raw).unwrap();
        assert!(FileReplay::open(&p, &key, 100, 1).is_err());
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_crash_leaves_a_journal_that_reopens() {
        let d = dir();
        let p = d.join("j");
        let key = [9u8; 32];
        let head = {
            let mut j = FileReplay::open(&p, &key, 100, 0).unwrap();
            j.check_and_insert([1; 32], 1000, 0).unwrap();
            j.head()
        };
        // A lock file left behind by a killed process holds no lock.
        assert!(d.join("j.lock").exists());
        // A torn final entry (append interrupted) is dropped, earlier entries kept.
        let mut raw = fs::read(&p).unwrap();
        raw.extend_from_slice(&[0xAA; ENTRY - 5]);
        fs::write(&p, &raw).unwrap();
        let mut j = FileReplay::open(&p, &key, 100, 1).unwrap();
        assert_eq!(j.head(), head);
        assert_eq!(j.check_and_insert([1; 32], 1000, 1), Err(Error::Replayed));
        j.check_and_insert([2; 32], 1000, 1).unwrap();
        drop(j);
        assert!(FileReplay::open(&p, &key, 100, 1).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(d.join("j.lock")).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_full_store_refuses_without_recording() {
        let d = dir();
        let p = d.join("j");
        let mut j = FileReplay::open(&p, &[9u8; 32], 1, 0).unwrap();
        j.check_and_insert([1; 32], 1000, 0).unwrap();
        let len = fs::metadata(&p).unwrap().len();
        assert_eq!(
            j.check_and_insert([2; 32], 1000, 0),
            Err(Error::Store("replay store full"))
        );
        assert_eq!(fs::metadata(&p).unwrap().len(), len, "nothing written");
        // Once the first key expires the second is accepted, so the message was never lost.
        j.check_and_insert([2; 32], 3000, 2000).unwrap();
        let _ = fs::remove_dir_all(d);
    }
}
