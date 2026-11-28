//! Pinned Swanky/Ocelot Chou-Orlandi, following Stage 01's initialized
//! chosen-message API. The local Unix transport is unauthenticated.

use super::{OtBit, OtReceiver, OtSender};
use crate::{CollabError, EvidenceBit, Role};
use ocelot::ot::{
    ChouOrlandiReceiver, ChouOrlandiSender,
    Receiver as BackendReceiver, Sender as BackendSender,
};
use scuttlebutt::{AesRng, Block, Channel};
use std::io::{BufReader, BufWriter};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub struct SwankySender {
    stream: Option<UnixStream>,
    #[cfg(test)] hooks: crate::stage04_hooks::Hooks,
}

pub struct SwankyReceiver {
    stream: Option<UnixStream>,
    #[cfg(test)] hooks: crate::stage04_hooks::Hooks,
}

fn io_error(operation: &'static str, error: std::io::Error) -> CollabError {
    CollabError::Io { operation, kind: error.kind() }
}

fn configure(stream: &UnixStream) -> Result<(), CollabError> {
    // Inactivity bounds for this local prototype, not an absolute session
    // deadline or a production cancellation/recovery mechanism.
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout).map_err(|e| io_error("set read timeout", e))?;
    stream.set_write_timeout(timeout).map_err(|e| io_error("set write timeout", e))
}

impl SwankySender {
    pub fn new(stream: UnixStream) -> Result<Self, CollabError> {
        configure(&stream)?;
        Ok(Self { stream: Some(stream), #[cfg(test)] hooks: Default::default() })
    }
}

impl SwankyReceiver {
    pub fn new(stream: UnixStream) -> Result<Self, CollabError> {
        configure(&stream)?;
        Ok(Self { stream: Some(stream), #[cfg(test)] hooks: Default::default() })
    }
}

/// Transport setup only: accepts no evidence, mask or choice.
pub fn pair() -> Result<(SwankySender, SwankyReceiver), CollabError> {
    let (sender, receiver) = UnixStream::pair().map_err(|e| io_error("stream pair", e))?;
    Ok((SwankySender::new(sender)?, SwankyReceiver::new(receiver)?))
}

fn encode(bit: OtBit) -> Block {
    Block::from(if bit.0 { 1u128 } else { 0u128 })
}

fn decode(block: Block) -> Result<OtBit, CollabError> {
    if block == Block::from(0u128) {
        Ok(OtBit(false))
    } else if block == Block::from(1u128) {
        Ok(OtBit(true))
    } else {
        Err(CollabError::InvalidBitEncoding)
    }
}

fn decode_single(outputs: Vec<Block>) -> Result<OtBit, CollabError> {
    if outputs.len() != 1 {
        return Err(CollabError::InvalidOutputCount { expected: 1, actual: outputs.len() });
    }
    let block = outputs.into_iter().next().ok_or(CollabError::InvalidOutputCount {
        expected: 1, actual: 0,
    })?;
    decode(block)
}

impl OtSender for SwankySender {
    fn send(&mut self, messages: [OtBit; 2]) -> Result<(), CollabError> {
        let stream = self.stream.take().ok_or(CollabError::EndpointAlreadyUsed)?;
        let reader = BufReader::new(stream.try_clone().map_err(|e| io_error("B stream clone", e))?);
        let writer = BufWriter::new(stream);
        let mut channel = Channel::new(reader, writer);
        // Independent, fresh OT RNG per sender invocation; seeding remains
        // the pinned library's responsibility. No seeded fallback here.
        let mut rng = AesRng::new();
        let mut sender = ChouOrlandiSender::init(&mut channel, &mut rng).map_err(|_| {
            CollabError::OtBackend { role: Role::BankB, operation: "initialization" }
        })?;
        #[cfg(test)] self.hooks.point("initialized").map_err(|_|CollabError::OtBackend{role:Role::BankB,operation:"test checkpoint"})?;
        let [zero, one] = messages;
        sender.send(&mut channel, &[(encode(zero), encode(one))], &mut rng).map_err(|_| {
            CollabError::OtBackend { role: Role::BankB, operation: "send" }
        })
        // Channel/stream are dropped on every return path, including errors.
    }
}

impl OtReceiver for SwankyReceiver {
    fn receive(&mut self, choice: EvidenceBit) -> Result<OtBit, CollabError> {
        let stream = self.stream.take().ok_or(CollabError::EndpointAlreadyUsed)?;
        let reader = BufReader::new(stream.try_clone().map_err(|e| io_error("C stream clone", e))?);
        let writer = BufWriter::new(stream);
        let mut channel = Channel::new(reader, writer);
        let mut rng = AesRng::new();
        let mut receiver = ChouOrlandiReceiver::init(&mut channel, &mut rng).map_err(|_| {
            CollabError::OtBackend { role: Role::BankC, operation: "initialization" }
        })?;
        #[cfg(test)] self.hooks.point("initialized").map_err(|_|CollabError::OtBackend{role:Role::BankC,operation:"test checkpoint"})?;
        let outputs = receiver.receive(&mut channel, &[choice.0], &mut rng).map_err(|_| {
            CollabError::OtBackend { role: Role::BankC, operation: "receive" }
        })?;
        decode_single(outputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn stage04_d09_extended_codec_values() {
        for value in [3u128,255,u128::MAX] { assert!(matches!(decode(Block::from(value)),Err(CollabError::InvalidBitEncoding))); }
        for count in [3,4,16] { assert!(matches!(decode_single(vec![Block::from(0u128);count]),Err(CollabError::InvalidOutputCount{expected:1,actual}) if actual==count)); }
    }

    #[test]
    fn stage04_c05_disconnect_after_real_initialization()->Result<(),CollabError>{
        use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
        for kill_sender in [false,true]{let (sb,sc)=UnixStream::pair().map_err(|e|io_error("test pair",e))?;
            let shutdown=if kill_sender{sb.try_clone()}else{sc.try_clone()}.map_err(|e|io_error("test clone",e))?;
            let mut sender=SwankySender::new(sb)?;let mut receiver=SwankyReceiver::new(sc)?;let hits=Arc::new(AtomicUsize::new(0));let seen=hits.clone();
            let hook=move|_:&str|{seen.fetch_add(1,Ordering::SeqCst);shutdown.shutdown(std::net::Shutdown::Both).map_err(|_|crate::Error::Transport)};
            if kill_sender{sender.hooks.set(hook);}else{receiver.hooks.set(hook);}
            let work=thread::spawn(move||{let result=sender.send([OtBit(false),OtBit(true)]);assert!(matches!(sender.send([OtBit(false),OtBit(true)]),Err(CollabError::EndpointAlreadyUsed)));result});
            let cr=receiver.receive(EvidenceBit::new(false));assert!(matches!(receiver.receive(EvidenceBit::new(false)),Err(CollabError::EndpointAlreadyUsed)));let br=work.join().map_err(|_|CollabError::SenderThreadPanicked)?;
            assert_eq!(hits.load(Ordering::SeqCst),1);assert!(matches!(br,Err(CollabError::OtBackend{..}))||matches!(cr,Err(CollabError::OtBackend{..})),"interrupted OT must not complete on both sides");
        }Ok(())
    }

    #[test]
    fn canonical_boolean_round_trips() {
        for bit in [false, true] {
            let decoded = decode(encode(OtBit(bit))).expect("canonical bit must decode");
            assert!(decoded.0 == bit, "Boolean round trip mismatch");
        }
    }

    #[test]
    fn non_canonical_block_is_rejected() {
        assert!(matches!(decode(Block::from(2u128)), Err(CollabError::InvalidBitEncoding)));
    }

    #[test]
    fn cardinality_must_be_exactly_one() {
        assert!(matches!(decode_single(vec![]),
            Err(CollabError::InvalidOutputCount { expected: 1, actual: 0 })));
        assert!(matches!(decode_single(vec![Block::from(0u128), Block::from(1u128)]),
            Err(CollabError::InvalidOutputCount { expected: 1, actual: 2 })));
        assert!(decode_single(vec![Block::from(1u128)]).is_ok());
    }

    fn equal_pair(bit: bool) -> Result<(), CollabError> {
        for choice in [false, true] {
            let (mut sender, mut receiver) = pair()?;
            let worker = thread::spawn(move || {
                sender.send([OtBit(bit), OtBit(bit)])?;
                assert!(matches!(sender.send([OtBit(bit), OtBit(bit)]),
                    Err(CollabError::EndpointAlreadyUsed)));
                Ok::<(), CollabError>(())
            });
            // Join even if receive fails. No '?' between spawning and joining.
            let received = receiver.receive(EvidenceBit::new(choice));
            let sent = worker.join().map_err(|_| CollabError::SenderThreadPanicked);
            sent??;
            let received = received?;
            assert!(received.0 == bit, "equal-message selection mismatch");
            assert!(matches!(receiver.receive(EvidenceBit::new(choice)),
                Err(CollabError::EndpointAlreadyUsed)));
        }
        Ok(())
    }

    #[test]
    fn identical_zero_messages_both_choices() -> Result<(), CollabError> {
        equal_pair(false)
    }

    #[test]
    fn identical_one_messages_both_choices() -> Result<(), CollabError> {
        equal_pair(true)
    }
}
