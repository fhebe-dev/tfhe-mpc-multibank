//! PLAINTEXT ONLY: the internal receiver sees both messages. This adapter is a
//! correctness mirror, never a cryptographic privacy demonstration.

use super::{OtBit, OtReceiver, OtSender};
use crate::{CollabError, EvidenceBit};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

pub struct DummySender {
    endpoint: Option<Sender<[OtBit; 2]>>,
}

pub struct DummyReceiver {
    endpoint: Option<Receiver<[OtBit; 2]>>,
}

/// Fresh, one-pair endpoints. No inputs, outputs or transcript are persisted.
pub fn pair() -> (DummySender, DummyReceiver) {
    let (sender, receiver) = mpsc::channel();
    (
        DummySender { endpoint: Some(sender) },
        DummyReceiver { endpoint: Some(receiver) },
    )
}

impl OtSender for DummySender {
    fn send(&mut self, messages: [OtBit; 2]) -> Result<(), CollabError> {
        let endpoint = self.endpoint.take().ok_or(CollabError::EndpointAlreadyUsed)?;
        // Do not retain the SendError: it owns the private message pair.
        endpoint.send(messages).map_err(|_| CollabError::DummyPeerDisconnected)
    }
}

impl OtReceiver for DummyReceiver {
    fn receive(&mut self, choice: EvidenceBit) -> Result<OtBit, CollabError> {
        let endpoint = self.endpoint.take().ok_or(CollabError::EndpointAlreadyUsed)?;
        let [zero, one] = endpoint.recv_timeout(Duration::from_secs(10)).map_err(|error| {
            match error {
                RecvTimeoutError::Timeout => CollabError::DummyReceiveTimeout,
                RecvTimeoutError::Disconnected => CollabError::DummyPeerDisconnected,
            }
        })?;
        Ok(if choice.0 { one } else { zero })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_allow_only_one_operation() {
        let (mut sender, mut receiver) = pair();
        assert!(sender.send([OtBit(false), OtBit(true)]).is_ok());
        assert!(receiver.receive(EvidenceBit::new(false)).is_ok());
        assert!(matches!(sender.send([OtBit(false), OtBit(true)]),
            Err(CollabError::EndpointAlreadyUsed)));
        assert!(matches!(receiver.receive(EvidenceBit::new(true)),
            Err(CollabError::EndpointAlreadyUsed)));
    }

    #[test]
    fn disconnected_peer_is_an_error_without_pair_in_error() {
        let (mut sender, receiver) = pair();
        drop(receiver);
        assert!(matches!(sender.send([OtBit(true), OtBit(true)]),
            Err(CollabError::DummyPeerDisconnected)));
    }
}
