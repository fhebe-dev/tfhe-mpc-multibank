use crate::Error;
use std::{sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

#[derive(Clone, Copy)]
pub struct Time { pub unix_seconds: u64, pub monotonic: Duration }
pub trait Clock: Send + Sync { fn now(&self) -> Result<Time, Error>; }
pub struct SystemClock { origin: Instant }
impl SystemClock { pub fn new() -> Self { Self { origin: Instant::now() } } }
impl Default for SystemClock { fn default() -> Self { Self::new() } }
impl Clock for SystemClock {
    fn now(&self) -> Result<Time, Error> {
        Ok(Time { unix_seconds: SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Error::Clock)?.as_secs(), monotonic: self.origin.elapsed() })
    }
}
pub(crate) struct Deadline {
    #[cfg(test)] pub(crate) hooks: crate::stage04_hooks::Hooks,
    clock: Arc<dyn Clock>, expires: u64, start: Duration, end: Duration,
    last: Mutex<Time>, invalid: AtomicBool,
}
impl Deadline {
    pub(crate) fn new(clock: Arc<dyn Clock>, issued: u64, expires: u64) -> Result<Arc<Self>, Error> {
        let now = clock.now()?;
        if now.unix_seconds < issued || now.unix_seconds >= expires { return Err(Error::Expired); }
        let end = now.monotonic.checked_add(Duration::from_secs(expires - now.unix_seconds)).ok_or(Error::Clock)?;
        Ok(Arc::new(Self { clock, expires, start: now.monotonic, end, last: Mutex::new(now), invalid: AtomicBool::new(false), #[cfg(test)] hooks: Default::default() }))
    }
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.invalid.load(Ordering::Acquire) { return Err(Error::Expired); }
        let mut last = self.last.lock().map_err(|_| Error::Clock)?;
        if self.invalid.load(Ordering::Acquire) { return Err(Error::Expired); }
        let now = match self.clock.now() { Ok(t) => t, Err(e) => { self.invalid.store(true, Ordering::Release); return Err(e); } };
        if now.unix_seconds < last.unix_seconds || now.monotonic < last.monotonic || now.monotonic < self.start {
            self.invalid.store(true, Ordering::Release); return Err(Error::Clock);
        }
        if now.unix_seconds >= self.expires || now.monotonic >= self.end {
            self.invalid.store(true, Ordering::Release); return Err(Error::Expired);
        }
        *last = now; Ok(())
    }
}
