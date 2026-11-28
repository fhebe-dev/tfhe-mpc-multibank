//! Fail-closed, no-overwrite local state. Administrator rollback is out of scope.
use crate::{auth::BankId, codec::hex, Error};
use std::{fs::{self, File, OpenOptions, DirBuilder}, io::{Read, Write}, path::{Path, PathBuf}, sync::Arc};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

pub(crate) struct PrivateDir { path: PathBuf, fd: File, #[cfg(test)] hooks: crate::stage04_hooks::Hooks }
impl PrivateDir {
    pub(crate) fn create(path: &Path) -> Result<Self, Error> {
        DirBuilder::new().mode(0o700).create(path).map_err(|_| Error::Storage)?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(parent).and_then(|f| f.sync_all()).map_err(|_| Error::Storage)?;
        Self::open(path)
    }
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        let meta = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
        if !meta.is_dir() || meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
            return Err(Error::Permissions);
        }
        let fd = OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(path).map_err(|_| Error::Storage)?;
        let dir = Self { path: path.to_path_buf(), fd, #[cfg(test)] hooks: Default::default() };
        dir.check()?;
        Ok(dir)
    }
    pub(crate) fn check(&self) -> Result<(), Error> {
        let m = fs::symlink_metadata(&self.path).map_err(|_| Error::Storage)?;
        let f = self.fd.metadata().map_err(|_| Error::Storage)?;
        if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o7777 != 0o700 ||
            m.dev() != f.dev() || m.ino() != f.ino() { return Err(Error::Permissions); }
        Ok(())
    }
    pub(crate) fn write_new(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.check()?;
        #[cfg(test)] self.hooks.point("before_create")?;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32).open(self.path.join(name))
            .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { Error::Replay } else { Error::Storage })?;
        #[cfg(test)] {
            self.hooks.point(if name.starts_with("r-") { "r_created" } else { "q_created" })?;
            if self.hooks.partial.load(std::sync::atomic::Ordering::SeqCst) {
                use std::io::{Seek, SeekFrom};
                f.write_all(&bytes[..bytes.len()/2]).map_err(|_| Error::Storage)?;
                self.hooks.point("partial_write")?;
                f.seek(SeekFrom::Start(0)).map_err(|_| Error::Storage)?;
            }
            self.hooks.point("before_write")?;
        }
        f.write_all(bytes).and_then(|_| {
            #[cfg(test)] self.hooks.point("before_file_sync").map_err(|_| std::io::Error::from(std::io::ErrorKind::Other))?;
            f.sync_all()
        }).map_err(|_| Error::Storage)?;
        #[cfg(test)] self.hooks.point("after_file_sync")?;
        self.fd.sync_all().map_err(|_| Error::Storage)?;
        #[cfg(test)] self.hooks.point("after_dir_sync")?;
        self.check()
    }
    pub(crate) fn read_exact_file(&self, name: &str, size: usize) -> Result<Vec<u8>, Error> {
        self.check()?;
        let p = self.path.join(name);
        #[cfg(test)] self.hooks.point("before_read")?;
        let m = fs::symlink_metadata(&p).map_err(|_| Error::Storage)?;
        #[cfg(test)] if m.len() != size as u64 { self.hooks.saw_short(); }
        if !m.is_file() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o7777 != 0o600 ||
            m.nlink() != 1 || m.len() != size as u64 { return Err(Error::CorruptState); }
        let mut f = OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(p).map_err(|_| Error::Storage)?;
        let opened = f.metadata().map_err(|_| Error::Storage)?;
        if opened.dev() != m.dev() || opened.ino() != m.ino() { return Err(Error::CorruptState); }
        let mut v = vec![0; size]; f.read_exact(&mut v).map_err(|_| Error::CorruptState)?;
        let mut extra = [0; 1];
        if f.read(&mut extra).map_err(|_| Error::Storage)? != 0 { return Err(Error::CorruptState); }
        Ok(v)
    }
}

pub struct QueryLedger { dir: Arc<PrivateDir>, bank: BankId }
pub(crate) struct Reservation { ledger: Arc<QueryLedger>, query: [u8; 32], session: [u8; 32] }
impl QueryLedger {
    pub fn create(path: impl AsRef<Path>, bank: BankId) -> Result<Self, Error> {
        let dir = Arc::new(PrivateDir::create(path.as_ref())?);
        dir.write_new("LEDGER", &[b'S', b'0', b'3', 1, bank as u8])?;
        Ok(Self { dir, bank })
    }
    /// Never creates missing state. Reopening an unfinished reservation does not resume it.
    pub fn open(path: impl AsRef<Path>, bank: BankId) -> Result<Self, Error> {
        let ledger = Self { dir: Arc::new(PrivateDir::open(path.as_ref())?), bank };
        ledger.validate()?; Ok(ledger)
    }
    pub fn bank(&self) -> BankId { self.bank }
    #[cfg(test)] pub(crate) fn test_hooks(&self) -> &crate::stage04_hooks::Hooks { &self.dir.hooks }
    #[cfg(test)] pub(crate) fn test_existing(self: &Arc<Self>, query: [u8;32], session: [u8;32]) -> Result<Reservation,Error> {
        self.validate()?;
        if self.dir.read_exact_file(&format!("q-{}",hex(&query)),69)? != self.record(&query,&session) { return Err(Error::CorruptState); }
        Ok(Reservation{ledger:self.clone(),query,session})
    }
    fn record(&self, query: &[u8; 32], session: &[u8; 32]) -> Vec<u8> {
        let mut v = vec![b'S', b'0', b'3', 1, self.bank as u8];
        v.extend_from_slice(query); v.extend_from_slice(session); v
    }
    fn validate(&self) -> Result<(), Error> {
        if self.dir.read_exact_file("LEDGER", 5)? != [b'S', b'0', b'3', 1, self.bank as u8] { return Err(Error::CorruptState); }
        for entry in fs::read_dir(&self.dir.path).map_err(|_| Error::Storage)? {
            let e = entry.map_err(|_| Error::Storage)?;
            let name = e.file_name().into_string().map_err(|_| Error::CorruptState)?;
            if name == "LEDGER" { continue; }
            if !name.is_ascii() || name.len() != 66 || !matches!(&name[..2], "q-" | "r-") ||
                !name.as_bytes()[2..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
                return Err(Error::CorruptState);
            }
            let bytes = self.dir.read_exact_file(&name, 69)?;
            if bytes[..5] != [b'S', b'0', b'3', 1, self.bank as u8] || hex(&bytes[5..37]) != name[2..] { return Err(Error::CorruptState); }
            if name.starts_with("r-") {
                if self.bank != BankId::A || self.dir.read_exact_file(&format!("q-{}", &name[2..]), 69)? != bytes {
                    return Err(Error::CorruptState);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn reserve(self: &Arc<Self>, query: [u8; 32], session: [u8; 32]) -> Result<Reservation, Error> {
        self.validate()?;
        self.dir.write_new(&format!("q-{}", hex(&query)), &self.record(&query, &session))?;
        Ok(Reservation { ledger: self.clone(), query, session })
    }
}
impl Reservation {
    pub(crate) fn consume_reconstruction(&self) -> Result<(), Error> {
        if self.ledger.bank != BankId::A { return Err(Error::WrongRole); }
        self.ledger.validate()?;
        let bytes = self.ledger.record(&self.query, &self.session);
        if self.ledger.dir.read_exact_file(&format!("q-{}", hex(&self.query)), 69)? != bytes { return Err(Error::CorruptState); }
        self.ledger.dir.write_new(&format!("r-{}", hex(&self.query)), &bytes)
    }
}
