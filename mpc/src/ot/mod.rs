//! Trusted OT adapter boundary. The sender gets a pair; the receiver gets a
//! choice. No combined transfer API accepts both. Adapter implementations are
//! trusted code and necessarily handle their role's private inputs.

pub mod dummy;
#[cfg(unix)]
pub mod swanky;

use crate::{CollabError, EvidenceBit};

/// Boolean OT payload. Its contents are visible only inside this crate's
/// trusted protocol/adapters. No formatting, cloning or serialization API.
pub struct OtBit(pub(crate) bool);

pub trait OtSender {
    /// Send one pair once. Equal messages are valid.
    fn send(&mut self, messages: [OtBit; 2]) -> Result<(), CollabError>;
}

pub trait OtReceiver {
    /// Receive exactly one selected Boolean message once.
    fn receive(&mut self, choice: EvidenceBit) -> Result<OtBit, CollabError>;
}
