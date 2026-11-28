//! Instance-local instrumentation; this module does not exist in normal builds.
use crate::Error;
use std::sync::{Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}};
type Handler = Box<dyn FnMut(&str) -> Result<(), Error> + Send>;
#[derive(Default)]
pub(crate) struct Hooks {
    handler: Mutex<Option<Handler>>,
    pub(crate) short_records: AtomicUsize,
    pub(crate) partial: AtomicBool,
}
impl Hooks {
    pub(crate) fn set(&self, f: impl FnMut(&str) -> Result<(), Error> + Send + 'static) {
        *self.handler.lock().expect("test hook lock") = Some(Box::new(f));
    }
    pub(crate) fn clear(&self) { *self.handler.lock().expect("test hook lock") = None; }
    pub(crate) fn point(&self, event: &str) -> Result<(), Error> {
        if let Some(f) = self.handler.lock().map_err(|_| Error::Storage)?.as_mut() { f(event)?; }
        Ok(())
    }
    pub(crate) fn saw_short(&self) { self.short_records.fetch_add(1, Ordering::SeqCst); }
}
