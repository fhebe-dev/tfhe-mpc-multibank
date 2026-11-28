//! Stage 03 trusted-local authenticated masked-OR sessions.
//! No public raw shares, unguarded computation, or arbitrary signing API.
//! Role types do not isolate a shared address space. See README security boundaries.
//!
//! Valid imports (positive control for compile-fail examples):
//! ```
//! use stage03_collaboration::{EvidenceBit, SignedMaskDelivery, SignedMaskedDelivery, BankASession};
//! let _ = EvidenceBit::new(false);
//! fn accepts(_: Option<SignedMaskDelivery>, _: Option<SignedMaskedDelivery>, _: Option<BankASession>) {}
//! ```
//!
//! ```compile_fail
//! use stage03_collaboration::EvidenceBit;
//! println!("{:?}", EvidenceBit::new(true));
//! ```
//!
//! ```compile_fail
//! use stage03_collaboration::{BankASession, SignedMaskedDelivery};
//! fn swapped(a: &mut BankASession, c: SignedMaskedDelivery) { a.accept_mask(c); }
//! ```
//!
//! ```compile_fail
//! use stage03_collaboration::SignedMaskDelivery;
//! fn expose(b: SignedMaskDelivery) { let _ = b.packet; }
//! ```
//!
//! ```compile_fail
//! use stage03_collaboration::SignedMaskedDelivery;
//! fn expose(c: SignedMaskedDelivery) { let _ = c.packet; }
//! ```
//! ```compile_fail
//! use stage03_collaboration::BankA; // raw computation is not exported
//! ```

#![forbid(unsafe_code)]
#![doc = include_str!("stage04/api.md")]

#[cfg(not(unix))]
compile_error!("Stage 03 currently requires trusted local Unix IPC");
mod codec;
mod ot;
mod protocol;
mod transport;
pub mod auth;
pub mod clock;
pub mod error;
pub mod evidence;
pub mod manifest;
pub mod session;
pub mod store;
pub use auth::{BankId, InstitutionKey, PinnedIdentity, SignedRequest, TrustStore};
pub use clock::{Clock, SystemClock, Time};
pub use error::{CollabError, Error, Role};
pub use manifest::{AuthorizationGrant, ManifestV1, Policy, QueryScope};
pub use protocol::{Corroboration, EvidenceBit};
pub(crate) use protocol::{BankA, BankB, BankC, MaskShare, MaskedShare};
pub use session::{BankContext, BankASession, BankBSession, BankCSession, SignedMaskDelivery, SignedMaskedDelivery};
pub use store::QueryLedger;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
#[cfg(test)]
mod stage04_hooks;
