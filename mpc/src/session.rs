use crate::{auth::{Envelope, Kind}, clock::Deadline, codec::{hash, Reader}, ot::{OtSender, OtReceiver},
    store::Reservation, transport::{self, Watchdog}, BankId, InstitutionKey, TrustStore, SignedRequest,
    ManifestV1, Policy, QueryLedger, Clock, Error, EvidenceBit, Corroboration, BankA, BankB, BankC, MaskShare, MaskedShare};
use rand::{rngs::OsRng, RngCore};
use std::{os::unix::net::UnixStream, sync::Arc};
use zeroize::Zeroizing;

/// Trusted application context for exactly one institution; never populated from a request.
#[derive(Clone)]
pub struct BankContext { pub(crate) inner: Arc<Context> }
pub(crate) struct Context {
    pub(crate) key: InstitutionKey, pub(crate) trust: TrustStore, pub(crate) policy: Policy,
    pub(crate) ledger: Arc<QueryLedger>, pub(crate) clock: Arc<dyn Clock>,
    #[cfg(test)] pub(crate) hooks: crate::stage04_hooks::Hooks,
}
impl BankContext {
    pub fn new(key: InstitutionKey, trust: TrustStore, policy: Policy, ledger: QueryLedger, clock: Arc<dyn Clock>) -> Result<Self, Error> {
        if key.bank() != ledger.bank() || key.public_identity().key_id() != trust.key_id(key.bank()) { return Err(Error::Identity); }
        Ok(Self { inner: Arc::new(Context { key, trust, policy, ledger: Arc::new(ledger), clock, #[cfg(test)] hooks: Default::default() }) })
    }
}
struct Admitted {
    context: Arc<Context>, request: SignedRequest, deadline: Arc<Deadline>, reservation: Reservation,
}
impl Admitted {
    fn new(context: &BankContext, request: SignedRequest, bank: BankId) -> Result<Self, Error> {
        let c = &context.inner;
        if c.key.bank() != bank { return Err(Error::WrongRole); }
        request.verify(&c.trust)?;
        c.policy.authorize(request.manifest(), c.clock.now()?.unix_seconds)?;
        let deadline = Deadline::new(c.clock.clone(), request.manifest().issued_at, request.manifest().expires_at)?;
        let reservation = c.ledger.reserve(request.manifest().query_key()?, request.manifest().session_id()?)?;
        #[cfg(test)] c.hooks.point("admitted_reserved")?;
        deadline.check()?;
        Ok(Self { context: c.clone(), request, deadline, reservation })
    }
}

pub struct BankASession {
    // `completed` is the existing terminal latch: successful/failing finalization
    // OR aborted delivery I/O. AlreadyCompleted never implies successful release.
    admitted: Admitted, mask: Option<(MaskShare, [u8; 32])>, masked: Option<(MaskedShare, [u8; 32])>, completed: bool,
}
pub struct BankBSession { admitted: Admitted }
pub struct BankCSession { admitted: Admitted }

struct Binding { ready_b: Vec<u8>, ready_c: Vec<u8>, execution: [u8; 32] }
fn receipt(bytes: &[u8]) -> [u8; 32] { hash(b"", &[bytes]) }
fn validate_binding(request: &SignedRequest, trust: &TrustStore, ready_b: &[u8], ready_c: &[u8]) -> Result<[u8; 32], Error> {
    let b = Envelope::decode(ready_b)?; let c = Envelope::decode(ready_c)?;
    b.verify(request, trust, Kind::ReadyB, BankId::B, BankId::C)?;
    c.verify(request, trust, Kind::ReadyC, BankId::C, BankId::B)?;
    if b.execution != [0; 32] || c.execution != [0; 32] || c.payload[..32] != receipt(ready_b) { return Err(Error::Context); }
    Ok(hash(b"TFHE-MPC/execution/v1", &[&request.manifest().session_id()?, &receipt(ready_b), &receipt(ready_c)]))
}
fn challenge() -> Result<[u8; 32], Error> {
    let mut v = [0; 32]; OsRng.try_fill_bytes(&mut v).map_err(|_| Error::Entropy)?; Ok(v)
}
fn bind_b(a: &Admitted, stream: &mut UnixStream) -> Result<Binding, Error> {
    a.deadline.check()?;
    #[cfg(test)] a.context.hooks.point("b_entropy")?;
    let b = Envelope::signed(&a.request, Kind::ReadyB, &a.context.key, BankId::C, [0; 32], &challenge()?)?;
    let ready_b = b.encode()?.to_vec();
    a.deadline.check()?; transport::send(stream, &ready_b)?;
    let ready_c = transport::receive(stream)?.to_vec();
    a.deadline.check()?;
    let execution = validate_binding(&a.request, &a.context.trust, &ready_b, &ready_c)?;
    Ok(Binding { ready_b, ready_c, execution })
}
fn bind_c(a: &Admitted, stream: &mut UnixStream) -> Result<Binding, Error> {
    a.deadline.check()?;
    let ready_b = transport::receive(stream)?.to_vec();
    let b = Envelope::decode(&ready_b)?;
    b.verify(&a.request, &a.context.trust, Kind::ReadyB, BankId::B, BankId::C)?;
    if b.execution != [0; 32] { return Err(Error::Context); }
    a.deadline.check()?;
    #[cfg(test)] a.context.hooks.point("c_entropy")?;
    let mut payload = receipt(&ready_b).to_vec(); payload.extend_from_slice(&challenge()?);
    let c = Envelope::signed(&a.request, Kind::ReadyC, &a.context.key, BankId::B, [0; 32], &payload)?;
    let ready_c = c.encode()?.to_vec();
    a.deadline.check()?; transport::send(stream, &ready_c)?;
    let execution = validate_binding(&a.request, &a.context.trust, &ready_b, &ready_c)?;
    Ok(Binding { ready_b, ready_c, execution })
}

struct SharePacket { binding: Binding, message: Envelope }
impl SharePacket {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let message = self.message.encode()?;
        let mut v = Zeroizing::new(Vec::new());
        for bytes in [&self.binding.ready_b[..], &self.binding.ready_c[..], &message[..]] {
            if bytes.len() > 2048 { return Err(Error::Encoding); }
            v.extend_from_slice(&(bytes.len() as u16).to_be_bytes()); v.extend_from_slice(bytes);
        }
        Ok(v)
    }
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, transport::MAX_FRAME)?;
        fn part<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Error> {
            let n = r.u16()? as usize; if n > 2048 { return Err(Error::Encoding); } r.take(n)
        }
        let ready_b = part(&mut r)?.to_vec(); let ready_c = part(&mut r)?.to_vec();
        let message = Envelope::decode(part(&mut r)?)?; r.end()?;
        let execution = message.execution;
        Ok(Self { binding: Binding { ready_b, ready_c, execution }, message })
    }
    fn verify(&self, a: &Admitted, kind: Kind, sender: BankId) -> Result<[u8; 32], Error> {
        a.deadline.check()?;
        self.message.verify(&a.request, &a.context.trust, kind, sender, BankId::A)?;
        let execution = validate_binding(&a.request, &a.context.trust, &self.binding.ready_b, &self.binding.ready_c)?;
        if self.message.execution != execution || self.binding.execution != execution { return Err(Error::Context); }
        a.deadline.check()?; Ok(execution)
    }
}

/// Secret-bearing transient delivery: no formatting, cloning, raw bytes, or persistence API.
pub struct SignedMaskDelivery { packet: SharePacket, deadline: Arc<Deadline> }
/// C's delivery remains a separate type from B's delivery.
pub struct SignedMaskedDelivery { packet: SharePacket, deadline: Arc<Deadline> }
fn send_delivery(packet: SharePacket, deadline: Arc<Deadline>, stream: &mut UnixStream) -> Result<(), Error> {
    transport::configure(stream)?; let _watch = Watchdog::arm(stream, deadline.clone())?;
    deadline.check()?; let bytes = packet.encode()?;
    deadline.check()?;
    #[cfg(test)] deadline.hooks.point("before_delivery_write")?;
    transport::send(stream, &bytes)?; deadline.check()
}
impl SignedMaskDelivery {
    /// The trusted caller must supply B's private, dedicated B->A channel.
    pub fn send_to(self, stream: &mut UnixStream) -> Result<(), Error> { send_delivery(self.packet, self.deadline, stream) }
}
impl SignedMaskedDelivery {
    /// The trusted caller must supply C's private, dedicated C->A channel.
    pub fn send_to(self, stream: &mut UnixStream) -> Result<(), Error> { send_delivery(self.packet, self.deadline, stream) }
}

impl BankASession {
    pub fn start(context: &BankContext, manifest: ManifestV1) -> Result<(Self, SignedRequest), Error> {
        if context.inner.key.bank() != BankId::A { return Err(Error::WrongRole); }
        context.inner.policy.authorize(&manifest, context.inner.clock.now()?.unix_seconds)?;
        context.inner.trust.manifest_keys(&manifest)?;
        let request = SignedRequest::sign(manifest, &context.inner.key)?;
        let admitted = Admitted::new(context, request.clone(), BankId::A)?;
        Ok((Self { admitted, mask: None, masked: None, completed: false }, request))
    }
    fn accept(&mut self, packet: SharePacket, kind: Kind) -> Result<(), Error> {
        if self.completed { return Err(Error::AlreadyCompleted); }
        let sender = if kind == Kind::Mask { BankId::B } else { BankId::C };
        let execution = packet.verify(&self.admitted, kind, sender)?;
        match kind {
            Kind::Mask => {
                if self.mask.is_some() { return Err(Error::DuplicateShare); }
                if self.masked.as_ref().is_some_and(|(_, id)| *id != execution) { return Err(Error::Context); }
                let share = MaskShare::from_verified_wire(&packet.message.payload)?;
                #[cfg(test)] self.admitted.context.hooks.point("b_accept")?;
                self.admitted.deadline.check()?; self.mask = Some((share, execution));
            },
            Kind::Masked => {
                if self.masked.is_some() { return Err(Error::DuplicateShare); }
                if self.mask.as_ref().is_some_and(|(_, id)| *id != execution) { return Err(Error::Context); }
                let share = MaskedShare::from_verified_wire(&packet.message.payload)?;
                #[cfg(test)] self.admitted.context.hooks.point("c_accept")?;
                self.admitted.deadline.check()?; self.masked = Some((share, execution));
            },
            _ => return Err(Error::Context),
        }
        Ok(())
    }
    pub fn accept_mask(&mut self, delivery: SignedMaskDelivery) -> Result<(), Error> { self.accept(delivery.packet, Kind::Mask) }
    pub fn accept_masked(&mut self, delivery: SignedMaskedDelivery) -> Result<(), Error> { self.accept(delivery.packet, Kind::Masked) }
    fn abort_delivery(&mut self) {
        self.completed = true;
        self.mask = None;
        self.masked = None;
        // Keep the durable reservation consumed. No retry or reconstruction marker
        // is needed: a reopened ledger already rejects re-admission of this query.
    }
    /// Receive exactly one delivery frame; no receive path exposes its raw share bytes.
    pub fn receive_from(&mut self, stream: &mut UnixStream) -> Result<(), Error> {
        if self.completed { return Err(Error::AlreadyCompleted); }
        let bytes = match transport::receive_delivery(stream, self.admitted.deadline.clone()) {
            Ok(bytes) => bytes,
            Err(error) => {
                // Failed delivery I/O (including guard setup), or an unusable
                // deadline, ends this session. Encoding rejects an invalid frame
                // length, not an I/O failure; an unrelated invalid packet must
                // not be able to poison an otherwise valid admitted session.
                if matches!(error, Error::Transport | Error::TransportIo { .. } | Error::Expired | Error::Clock) {
                    self.abort_delivery();
                }
                return Err(error);
            },
        };
        let packet = SharePacket::decode(&bytes)?;
        let kind = packet.message.kind;
        if kind != Kind::Mask && kind != Kind::Masked { return Err(Error::Context); }
        self.accept(packet, kind)
    }
    pub fn reconstruct(&mut self) -> Result<Corroboration, Error> {
        if self.completed { return Err(Error::AlreadyCompleted); }
        self.admitted.deadline.check()?;
        if self.mask.is_none() || self.masked.is_none() { return Err(Error::MissingShare); }
        self.completed = true; // Any finalization attempt is terminal, even on storage/expiry failure.
        let (mask, b_id) = self.mask.take().ok_or(Error::MissingShare)?;
        let (masked, c_id) = self.masked.take().ok_or(Error::MissingShare)?;
        if b_id != c_id { return Err(Error::Context); }
        self.admitted.reservation.consume_reconstruction()?;
        #[cfg(test)] self.admitted.context.hooks.point("marker_synced")?;
        self.admitted.deadline.check()?;
        let result = BankA::reconstruct(mask, masked);
        #[cfg(test)] self.admitted.context.hooks.point("result_computed")?;
        self.admitted.deadline.check()?; Ok(result)
    }
}
impl BankBSession {
    pub fn admit(context: &BankContext, request: &SignedRequest) -> Result<Self, Error> {
        Ok(Self { admitted: Admitted::new(context, request.clone(), BankId::B)? })
    }
    pub fn contribute(self, stream: UnixStream, source: impl FnOnce(&ManifestV1) -> Result<EvidenceBit, Error>) -> Result<SignedMaskDelivery, Error> {
        self.with_sender(stream, source, |s| Ok(crate::ot::swanky::SwankySender::new(s)?))
    }
    fn with_sender<S: OtSender>(self, mut stream: UnixStream, source: impl FnOnce(&ManifestV1) -> Result<EvidenceBit, Error>, make: impl FnOnce(UnixStream) -> Result<S, Error>) -> Result<SignedMaskDelivery, Error> {
        let a = self.admitted;
        transport::configure(&stream)?; let _watch = Watchdog::arm(&stream, a.deadline.clone())?;
        let binding = bind_b(&a, &mut stream)?;
        #[cfg(test)] a.context.hooks.point("b_ready")?;
        a.deadline.check()?; let evidence = source(a.request.manifest())?;
        #[cfg(test)] a.context.hooks.point("b_evidence")?;
        a.deadline.check()?; let mut sender = make(stream)?;
        let share = BankB::contribute(evidence, &mut sender)?;
        #[cfg(test)] a.context.hooks.point("b_ot")?;
        a.deadline.check()?;
        let bytes = share.into_wire();
        let message = Envelope::signed(&a.request, Kind::Mask, &a.context.key, BankId::A, binding.execution, &bytes)?;
        #[cfg(test)] a.context.hooks.point("b_signed")?;
        a.deadline.check()?;
        Ok(SignedMaskDelivery { packet: SharePacket { binding, message }, deadline: a.deadline })
    }
}
impl BankCSession {
    pub fn admit(context: &BankContext, request: &SignedRequest) -> Result<Self, Error> {
        Ok(Self { admitted: Admitted::new(context, request.clone(), BankId::C)? })
    }
    pub fn contribute(self, stream: UnixStream, source: impl FnOnce(&ManifestV1) -> Result<EvidenceBit, Error>) -> Result<SignedMaskedDelivery, Error> {
        self.with_receiver(stream, source, |s| Ok(crate::ot::swanky::SwankyReceiver::new(s)?))
    }
    fn with_receiver<R: OtReceiver>(self, mut stream: UnixStream, source: impl FnOnce(&ManifestV1) -> Result<EvidenceBit, Error>, make: impl FnOnce(UnixStream) -> Result<R, Error>) -> Result<SignedMaskedDelivery, Error> {
        let a = self.admitted;
        transport::configure(&stream)?; let _watch = Watchdog::arm(&stream, a.deadline.clone())?;
        #[cfg(test)] a.context.hooks.point("c_readiness_io_ready")?;
        let binding = bind_c(&a, &mut stream)?;
        #[cfg(test)] a.context.hooks.point("c_ready")?;
        a.deadline.check()?; let evidence = source(a.request.manifest())?;
        #[cfg(test)] a.context.hooks.point("c_evidence")?;
        a.deadline.check()?; let mut receiver = make(stream)?;
        let share = BankC::contribute(evidence, &mut receiver)?;
        #[cfg(test)] a.context.hooks.point("c_ot")?;
        a.deadline.check()?;
        let bytes = share.into_wire();
        let message = Envelope::signed(&a.request, Kind::Masked, &a.context.key, BankId::A, binding.execution, &bytes)?;
        #[cfg(test)] a.context.hooks.point("c_signed")?;
        a.deadline.check()?;
        Ok(SignedMaskedDelivery { packet: SharePacket { binding, message }, deadline: a.deadline })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    pub(crate) fn occupancy(a: &BankASession) -> (bool, bool, bool) { (a.completed, a.mask.is_some(), a.masked.is_some()) }
    pub(crate) fn raw(b: &SignedMaskDelivery) -> Result<Zeroizing<Vec<u8>>, Error> { b.packet.encode() }
    pub(crate) fn raw_c(c: &SignedMaskedDelivery) -> Result<Zeroizing<Vec<u8>>, Error> { c.packet.encode() }
    pub(crate) fn delivery_clock_fault(b:&SignedMaskDelivery,c:&SignedMaskedDelivery,c_role:bool,hook:impl FnMut(&str)->Result<(),Error>+Send+'static){
        if c_role{c.deadline.hooks.set(hook);}else{b.deadline.hooks.set(hook);}
    }
    pub(crate) fn decode_packet(b: &[u8]) -> Result<(), Error> { SharePacket::decode(b).map(|_| ()) }
    pub(crate) fn readiness_packet(b: &SignedMaskDelivery) -> Result<Zeroizing<Vec<u8>>,Error> {
        let mut p=SharePacket::decode(&b.packet.encode()?)?;p.message=Envelope::decode(&p.binding.ready_b)?;p.encode()
    }
    pub(crate) fn readiness(b: &SignedMaskDelivery) -> (Vec<u8>, Vec<u8>) { (b.packet.binding.ready_b.clone(), b.packet.binding.ready_c.clone()) }
    pub(crate) fn envelopes(b:&SignedMaskDelivery,c:&SignedMaskedDelivery)->Result<(Zeroizing<Vec<u8>>,Zeroizing<Vec<u8>>),Error>{Ok((b.packet.message.encode()?,c.packet.message.encode()?))}
    pub(crate) fn mutate_c(c: &mut SignedMaskedDelivery, ctx: &BankContext, variant: usize, resign: bool) -> Result<(), Error> {
        match variant {
            0 => c.packet.message.payload[0] ^= 1,
            1 => c.packet.message.execution[0] ^= 1,
            2 => c.packet.message.recipient = BankId::B,
            3 => c.packet.message.context[10] ^= 1,
            4 => c.packet.message.payload[0] = 2,
            5 => c.packet.message.payload[0] = 255,
            _ => c.packet.message.signature[0] ^= 1,
        }
        if resign { c.packet.message.signature = ctx.inner.key.sign_for_test(b"TFHE-MPC/sign-masked/v1", &c.packet.message.body_for_test()?); }
        Ok(())
    }
    pub(crate) fn mutate_b(b: &mut SignedMaskDelivery, ctx: &BankContext, variant: usize, resign: bool) -> Result<(), Error> {
        match variant {
            0 => b.packet.message.payload[0] ^= 1,
            1 => b.packet.message.execution[0] ^= 1,
            2 => b.packet.message.recipient = BankId::B,
            3 => b.packet.message.context[10] ^= 1,
            4 => b.packet.message.payload[0] = 2,
            5 => b.packet.message.payload[0] = 255,
            _ => b.packet.message.signature[0] ^= 1,
        }
        if resign { b.packet.message.signature = ctx.inner.key.sign_for_test(b"TFHE-MPC/sign-mask/v1", &b.packet.message.body_for_test()?); }
        Ok(())
    }
    pub(crate) fn rebind_b(b: &mut SignedMaskDelivery, req: &SignedRequest, owner_b: &BankContext, c: &BankContext) -> Result<(), Error> {
        let rb = Envelope::signed(req, Kind::ReadyB, &owner_b.inner.key, BankId::C, [0; 32], &challenge()?)?.encode()?.to_vec();
        let mut payload = receipt(&rb).to_vec(); payload.extend_from_slice(&challenge()?);
        let rc = Envelope::signed(req, Kind::ReadyC, &c.inner.key, BankId::B, [0; 32], &payload)?.encode()?.to_vec();
        let execution = validate_binding(req, &c.inner.trust, &rb, &rc)?;
        let message = Envelope::signed(req, Kind::Mask, &owner_b.inner.key, BankId::A, execution, &b.packet.message.payload)?;
        b.packet = SharePacket { binding: Binding { ready_b: rb, ready_c: rc, execution }, message }; Ok(())
    }
    pub(crate) fn mixed_readiness(c:&mut SignedMaskedDelivery,req:&SignedRequest,b:&BankContext,owner_c:&BankContext,swap_b:bool)->Result<(),Error>{
        let rb=c.packet.binding.ready_b.clone();let rc=c.packet.binding.ready_c.clone();rebind_c(c,req,b,owner_c)?;if swap_b{c.packet.binding.ready_b=rb;}else{c.packet.binding.ready_c=rc;}Ok(())
    }
    pub(crate) fn a_terminal_and_empty(a: &BankASession) -> bool {
        a.completed && a.mask.is_none() && a.masked.is_none()
    }
    pub(crate) fn duplicate_c(c: &SignedMaskedDelivery) -> Result<SignedMaskedDelivery, Error> {
        Ok(SignedMaskedDelivery { packet: SharePacket::decode(&c.packet.encode()?)?, deadline: c.deadline.clone() })
    }
    pub(crate) fn dummy_b(b: BankBSession, s: UnixStream, bit: bool, sender: crate::ot::dummy::DummySender) -> Result<SignedMaskDelivery, Error> {
        b.with_sender(s, |_| Ok(EvidenceBit::new(bit)), |_| Ok(sender))
    }
    pub(crate) fn dummy_c(c: BankCSession, s: UnixStream, bit: bool, receiver: crate::ot::dummy::DummyReceiver) -> Result<SignedMaskedDelivery, Error> {
        c.with_receiver(s, |_| Ok(EvidenceBit::new(bit)), |_| Ok(receiver))
    }
    pub(crate) fn failed_factory_b(b:BankBSession,s:UnixStream)->Result<SignedMaskDelivery,Error>{b.with_sender::<crate::ot::dummy::DummySender>(s,|_|Ok(EvidenceBit::new(false)),|_|Err(Error::Computation))}
    pub(crate) fn failed_factory_c(c:BankCSession,s:UnixStream)->Result<SignedMaskedDelivery,Error>{c.with_receiver::<crate::ot::dummy::DummyReceiver>(s,|_|Ok(EvidenceBit::new(false)),|_|Err(Error::Computation))}
    pub(crate) fn duplicate_b(b: &SignedMaskDelivery) -> Result<SignedMaskDelivery, Error> {
        Ok(SignedMaskDelivery { packet: SharePacket::decode(&b.packet.encode()?)?, deadline: b.deadline.clone() })
    }
    pub(crate) fn alter_b(b: &mut SignedMaskDelivery, change: u8) {
        match change {
            0 => b.packet.message.payload[0] ^= 1,
            1 => b.packet.message.execution[0] ^= 1,
            2 => b.packet.message.recipient = BankId::C,
            3 => b.packet.message.sender = BankId::C,
            4 => b.packet.binding.ready_c[0] ^= 1,
            _ => b.packet.message.signature[0] ^= 1,
        }
    }
    pub(crate) fn resign_b(b: &mut SignedMaskDelivery, context: &BankContext, value: u8, wrong_execution: bool) -> Result<(), Error> {
        b.packet.message.payload[0] = value;
        if wrong_execution { b.packet.message.execution[0] ^= 1; }
        // Signing here is test-only; production never exposes arbitrary share signing.
        let body = b.packet.message.body_for_test()?;
        b.packet.message.signature = context.inner.key.sign_for_test(b"TFHE-MPC/sign-mask/v1", &body);
        Ok(())
    }
    pub(crate) fn rebind_c(c: &mut SignedMaskedDelivery, req: &SignedRequest, b: &BankContext, owner_c: &BankContext) -> Result<(), Error> {
        let rb = Envelope::signed(req, Kind::ReadyB, &b.inner.key, BankId::C, [0; 32], &challenge()?)?.encode()?.to_vec();
        let mut payload = receipt(&rb).to_vec(); payload.extend_from_slice(&challenge()?);
        let rc = Envelope::signed(req, Kind::ReadyC, &owner_c.inner.key, BankId::B, [0; 32], &payload)?.encode()?.to_vec();
        let execution = validate_binding(req, &owner_c.inner.trust, &rb, &rc)?;
        let message = Envelope::signed(req, Kind::Masked, &owner_c.inner.key, BankId::A, execution, &c.packet.message.payload)?;
        c.packet = SharePacket { binding: Binding { ready_b: rb, ready_c: rc, execution }, message };
        Ok(())
    }
}
