use std::fmt;
use std::io;

/// Public operational metadata; contains no private protocol values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    BankB,
    BankC,
}

/// Backend payloads and panic payloads are deliberately not retained: upstream
/// formatting may contain protocol data. Errors report operation/category only.
#[derive(Debug, PartialEq, Eq)]
pub enum CollabError {
    EntropyUnavailable,
    Io { operation: &'static str, kind: io::ErrorKind },
    OtBackend { role: Role, operation: &'static str },
    InvalidOutputCount { expected: usize, actual: usize },
    InvalidBitEncoding,
    EndpointAlreadyUsed,
    DummyPeerDisconnected,
    DummyReceiveTimeout,
    SenderThreadPanicked,
}

impl fmt::Display for CollabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyUnavailable => f.write_str("OS entropy unavailable"),
            Self::Io { operation, kind } => write!(f, "I/O failure during {operation}: {kind:?}"),
            Self::OtBackend { role, operation } => write!(f, "OT failure at {role:?} during {operation}"),
            Self::InvalidOutputCount { expected, actual } => {
                write!(f, "invalid OT output count: expected {expected}, got {actual}")
            }
            Self::InvalidBitEncoding => f.write_str("non-canonical Boolean OT output"),
            Self::EndpointAlreadyUsed => f.write_str("OT endpoint already used"),
            Self::DummyPeerDisconnected => f.write_str("dummy OT peer disconnected"),
            Self::DummyReceiveTimeout => f.write_str("dummy OT receive timed out"),
            Self::SenderThreadPanicked => f.write_str("sender worker panicked"),
        }
    }
}

impl std::error::Error for CollabError {}

/// Deliberately category-only: rejected frames and backend payloads are absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Encoding, Identity, Signature, Unauthorized, Context, Expired, Clock,
    Replay, DuplicateShare, MissingShare, AlreadyCompleted, Storage,
    CorruptState, Permissions, Entropy, Transport, Computation, WrongRole,
    /// Fixed operation tag and OS metadata only; never carries payloads or io::Error text.
    TransportIo { operation: TransportOperation, kind: io::ErrorKind, os_code: Option<i32> },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportOperation {
    SetReadTimeout, SetWriteTimeout, WriteFrameLength, WriteFrameBody,
    ReadFrameLength, ReadFrameBody, ReadDeliveryFrame, CloneDeadlineStream, SpawnDeadlineWorker,
}
impl Error {
    pub(crate) fn transport_io(operation: TransportOperation, error: io::Error) -> Self {
        Self::TransportIo { operation, kind: error.kind(), os_code: error.raw_os_error() }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Stage 03 {:?}", self) }
}
impl std::error::Error for Error {}
impl From<CollabError> for Error {
    fn from(_: CollabError) -> Self { Self::Computation }
}
