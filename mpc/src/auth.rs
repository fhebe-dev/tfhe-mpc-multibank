use crate::{codec::{hash, text, Reader}, manifest::{ManifestV1, MAX_MANIFEST, PROTOCOL, SCHEMA}, store::PrivateDir, Error};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey, Signature};
use rand::{rngs::OsRng, RngCore};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BankId { A = 1, B = 2, C = 3 }
impl BankId {
    pub(crate) fn decode(b: u8) -> Result<Self, Error> {
        match b { 1 => Ok(Self::A), 2 => Ok(Self::B), 3 => Ok(Self::C), _ => Err(Error::Identity) }
    }
}
#[derive(Clone)]
pub struct PinnedIdentity { pub bank: BankId, pub public_key: [u8; 32], pub enabled: bool }
impl PinnedIdentity { pub fn key_id(&self) -> [u8; 32] { hash(b"TFHE-MPC/key/v1", &[&self.public_key]) } }

/// Holds one institution's secret, with no seed export, formatting, or public arbitrary signing API.
pub struct InstitutionKey { bank: BankId, signing: SigningKey }
impl InstitutionKey {
    pub fn generate(bank: BankId) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *seed).map_err(|_| Error::Entropy)?;
        Ok(Self { bank, signing: SigningKey::from_bytes(&seed) })
    }
    pub fn public_identity(&self) -> PinnedIdentity {
        PinnedIdentity { bank: self.bank, public_key: self.signing.verifying_key().to_bytes(), enabled: true }
    }
    /// Explicit opt-in local custody. Directory must already be private, owner-controlled mode 0700.
    pub fn save_private(&self, directory: impl AsRef<Path>) -> Result<(), Error> {
        let dir = PrivateDir::open(directory.as_ref())?;
        let mut v = Zeroizing::new(vec![b'S', b'K', 1, self.bank as u8]);
        let seed = Zeroizing::new(self.signing.to_bytes());
        v.extend_from_slice(&*seed); dir.write_new("signing.key", &v)
    }
    pub fn load_private(directory: impl AsRef<Path>, bank: BankId) -> Result<Self, Error> {
        let dir = PrivateDir::open(directory.as_ref())?;
        let v = Zeroizing::new(dir.read_exact_file("signing.key", 36)?);
        if v[..4] != [b'S', b'K', 1, bank as u8] { return Err(Error::Identity); }
        let mut seed = Zeroizing::new([0; 32]); seed.copy_from_slice(&v[4..]);
        Ok(Self { bank, signing: SigningKey::from_bytes(&seed) })
    }
    pub(crate) fn bank(&self) -> BankId { self.bank }
    fn sign(&self, domain: &[u8], body: &[u8]) -> [u8; 64] {
        let mut bytes = Zeroizing::new(Vec::with_capacity(domain.len() + body.len()));
        bytes.extend_from_slice(domain); bytes.extend_from_slice(body);
        self.signing.sign(&bytes).to_bytes()
    }
    #[cfg(test)]
    pub(crate) fn sign_for_test(&self, domain: &[u8], body: &[u8]) -> [u8; 64] { self.sign(domain, body) }
}
#[derive(Clone)]
pub struct TrustStore { identities: [PinnedIdentity; 3],
    #[cfg(test)] pub(crate) fail_nonce: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl TrustStore {
    pub fn new(identities: [PinnedIdentity; 3]) -> Result<Self, Error> {
        for (i, p) in identities.iter().enumerate() {
            if p.bank as usize != i + 1 { return Err(Error::Identity); }
            let key = VerifyingKey::from_bytes(&p.public_key).map_err(|_| Error::Identity)?;
            if key.is_weak() || identities[..i].iter().any(|q| q.public_key == p.public_key) { return Err(Error::Identity); }
        }
        Ok(Self { identities, #[cfg(test)] fail_nonce: Default::default() })
    }
    pub fn key_id(&self, bank: BankId) -> [u8; 32] { self.identities[bank as usize - 1].key_id() }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![b'T', b'S', 1];
        for p in &self.identities { v.push(p.bank as u8); v.push(u8::from(p.enabled)); v.extend_from_slice(&p.public_key); }
        v
    }
    /// Public bytes must be provisioned through a trusted, out-of-band path, never a request.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, 105)?;
        if r.take(3)? != b"TS\x01" { return Err(Error::Encoding); }
        fn one(r: &mut Reader<'_>) -> Result<PinnedIdentity, Error> {
            let bank = BankId::decode(r.u8()?)?;
            let enabled = match r.u8()? { 0 => false, 1 => true, _ => return Err(Error::Encoding) };
            Ok(PinnedIdentity { bank, public_key: r.array()?, enabled })
        }
        let identities = [one(&mut r)?, one(&mut r)?, one(&mut r)?]; r.end()?;
        Self::new(identities)
    }
    pub(crate) fn verify(&self, bank: BankId, id: &[u8; 32], domain: &[u8], body: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        let p = &self.identities[bank as usize - 1];
        if !p.enabled || p.key_id() != *id { return Err(Error::Identity); }
        let mut bytes = Zeroizing::new(Vec::with_capacity(domain.len() + body.len()));
        bytes.extend_from_slice(domain); bytes.extend_from_slice(body);
        VerifyingKey::from_bytes(&p.public_key).map_err(|_| Error::Identity)?
            .verify_strict(&bytes, &Signature::from_bytes(signature)).map_err(|_| Error::Signature)
    }
    pub(crate) fn manifest_keys(&self, m: &ManifestV1) -> Result<(), Error> {
        m.structure()?;
        for (b, id) in [(BankId::A, m.requester_key), (BankId::B, m.contributors[0].key_id), (BankId::C, m.contributors[1].key_id)] {
            let p = &self.identities[b as usize - 1];
            if !p.enabled || id != p.key_id() { return Err(Error::Identity); }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct SignedRequest { pub(crate) manifest: ManifestV1, pub(crate) signature: [u8; 64] }
impl SignedRequest {
    pub(crate) fn sign(manifest: ManifestV1, key: &InstitutionKey) -> Result<Self, Error> {
        if key.bank != BankId::A { return Err(Error::WrongRole); }
        let signature = key.sign(b"TFHE-MPC/sign-request/v1", &manifest.encode()?);
        Ok(Self { manifest, signature })
    }
    pub fn manifest(&self) -> &ManifestV1 { &self.manifest }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let m = self.manifest.encode()?;
        let mut v = Vec::with_capacity(m.len() + 68);
        v.extend_from_slice(&(m.len() as u32).to_be_bytes()); v.extend_from_slice(&m); v.extend_from_slice(&self.signature); Ok(v)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, MAX_MANIFEST + 68)?;
        let n = r.u32()? as usize;
        if n > MAX_MANIFEST { return Err(Error::Encoding); }
        let manifest = ManifestV1::decode(r.take(n)?)?;
        let signature = r.array()?; r.end()?; Ok(Self { manifest, signature })
    }
    pub(crate) fn verify(&self, trust: &TrustStore) -> Result<(), Error> {
        trust.manifest_keys(&self.manifest)?;
        trust.verify(BankId::A, &self.manifest.requester_key, b"TFHE-MPC/sign-request/v1", &self.manifest.encode()?, &self.signature)
    }
    pub(crate) fn attestation_hash(&self) -> Result<[u8; 32], Error> {
        Ok(hash(b"TFHE-MPC/request/v1", &[&self.manifest.encode()?, &self.signature]))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind { ReadyB = 1, ReadyC = 2, Mask = 3, Masked = 4 }
impl Kind {
    fn decode(v: u8) -> Result<Self, Error> { match v { 1 => Ok(Self::ReadyB), 2 => Ok(Self::ReadyC), 3 => Ok(Self::Mask), 4 => Ok(Self::Masked), _ => Err(Error::Encoding) } }
    fn domain(self) -> &'static [u8] {
        match self { Self::ReadyB => b"TFHE-MPC/sign-ready-B/v1", Self::ReadyC => b"TFHE-MPC/sign-ready-C/v1",
            Self::Mask => b"TFHE-MPC/sign-mask/v1", Self::Masked => b"TFHE-MPC/sign-masked/v1" }
    }
    fn payload_len(self) -> usize { match self { Self::ReadyB => 32, Self::ReadyC => 64, Self::Mask | Self::Masked => 1 } }
}

pub(crate) struct Envelope {
    pub(crate) kind: Kind,
    pub(crate) sender: BankId,
    pub(crate) recipient: BankId,
    pub(crate) key_id: [u8; 32],
    pub(crate) context: Vec<u8>,
    pub(crate) execution: [u8; 32],
    pub(crate) payload: Zeroizing<Vec<u8>>,
    pub(crate) signature: [u8; 64],
}
impl Drop for Envelope { fn drop(&mut self) { self.signature.zeroize(); } }
impl Envelope {
    #[cfg(test)]
    pub(crate) fn body_for_test(&self) -> Result<Zeroizing<Vec<u8>>, Error> { self.body() }
    fn context(req: &SignedRequest) -> Result<Vec<u8>, Error> {
        let m = &req.manifest; let mut v = Vec::new();
        v.extend_from_slice(&SCHEMA.to_be_bytes()); v.extend_from_slice(&PROTOCOL.to_be_bytes());
        text(&mut v, &m.partnership)?;
        v.extend_from_slice(&m.session_id()?); v.extend_from_slice(&req.attestation_hash()?);
        text(&mut v, &m.function)?; v.extend_from_slice(&m.function_version.to_be_bytes());
        v.extend_from_slice(&m.expires_at.to_be_bytes()); Ok(v)
    }
    fn body(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.payload.len() != self.kind.payload_len() { return Err(Error::Encoding); }
        let mut v = Zeroizing::new(vec![self.kind as u8]);
        v.extend_from_slice(&self.context);
        v.push(self.sender as u8); v.push(self.sender as u8); v.extend_from_slice(&self.key_id);
        v.push(self.recipient as u8); v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&self.execution); v.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.payload); Ok(v)
    }
    pub(crate) fn signed(req: &SignedRequest, kind: Kind, key: &InstitutionKey, recipient: BankId,
        execution: [u8; 32], payload: &[u8]) -> Result<Self, Error> {
        let mut e = Self { kind, sender: key.bank, recipient, key_id: key.public_identity().key_id(),
            context: Self::context(req)?, execution, payload: Zeroizing::new(payload.to_vec()), signature: [0; 64] };
        e.signature = key.sign(kind.domain(), &e.body()?); Ok(e)
    }
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut v = self.body()?; v.extend_from_slice(&self.signature); Ok(v)
    }
    pub(crate) fn decode(input: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(input, 2048)?;
        let kind = Kind::decode(r.u8()?)?;
        let mut context = Vec::new();
        let schema = r.u16()?; let protocol = r.u16()?;
        if schema != SCHEMA || protocol != PROTOCOL { return Err(Error::Context); }
        context.extend_from_slice(&schema.to_be_bytes()); context.extend_from_slice(&protocol.to_be_bytes());
        text(&mut context, &r.text()?)?;
        context.extend_from_slice(&r.array::<32>()?); context.extend_from_slice(&r.array::<32>()?);
        text(&mut context, &r.text()?)?; context.extend_from_slice(&r.u16()?.to_be_bytes()); context.extend_from_slice(&r.u64()?.to_be_bytes());
        let sender = BankId::decode(r.u8()?)?;
        if r.u8()? != sender as u8 { return Err(Error::WrongRole); }
        let key_id = r.array()?; let recipient = BankId::decode(r.u8()?)?;
        if r.u32()? != 0 { return Err(Error::Context); }
        let execution = r.array()?;
        if r.u16()? as usize != kind.payload_len() { return Err(Error::Encoding); }
        let payload = Zeroizing::new(r.take(kind.payload_len())?.to_vec()); let signature = r.array()?; r.end()?;
        Ok(Self { kind, sender, recipient, key_id, context, execution, payload, signature })
    }
    pub(crate) fn verify(&self, req: &SignedRequest, trust: &TrustStore, kind: Kind, sender: BankId, recipient: BankId) -> Result<(), Error> {
        if self.kind != kind || self.sender != sender || self.recipient != recipient ||
            self.context != Self::context(req)? || self.key_id != trust.key_id(sender) { return Err(Error::Context); }
        trust.verify(sender, &self.key_id, kind.domain(), &self.body()?, &self.signature)
    }
}
