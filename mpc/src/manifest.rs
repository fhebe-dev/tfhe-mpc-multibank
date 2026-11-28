use crate::{auth::{BankId, TrustStore}, codec::{hash, text, Reader}, Error};
use rand::{rngs::OsRng, RngCore};

pub const SCHEMA: u16 = 1;
pub const PROTOCOL: u16 = 3;
pub const SUITE: u16 = 1;
pub const FUNCTION: &str = "THRESHOLD:2:1";
pub const PROFILE: &str = "synthetic-utc-day-v1";
pub const INDICATOR: &str = "synthetic-evidence-v1";
pub const MAX_MANIFEST: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contributor {
    pub bank: BankId,
    pub role: u8,
    pub key_id: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestV1 {
    pub schema: u16,
    pub protocol: u16,
    pub suite: u16,
    pub partnership: String,
    pub policy_profile: String,
    pub requester: BankId,
    pub requester_key: [u8; 32],
    pub contributors: Vec<Contributor>,
    pub entity_namespace: String,
    pub entity: [u8; 32],
    pub purpose: String,
    pub risk_basis: String,
    pub authoriser: String,
    pub indicator: String,
    pub function: String,
    pub function_version: u16,
    pub window_start: u64,
    pub window_end: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: [u8; 32],
}

impl ManifestV1 {
    /// Caller supplies public scope; identity fields are copied from pinned configuration.
    pub fn new(scope: QueryScope, trust: &TrustStore, issued_at: u64, lifetime: u64) -> Result<Self, Error> {
        let mut nonce = [0; 32];
        #[cfg(test)] if trust.fail_nonce.load(std::sync::atomic::Ordering::SeqCst) { return Err(Error::Entropy); }
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| Error::Entropy)?;
        let m = Self {
            schema: SCHEMA, protocol: PROTOCOL, suite: SUITE,
            partnership: scope.partnership, policy_profile: PROFILE.into(),
            requester: BankId::A, requester_key: trust.key_id(BankId::A),
            contributors: vec![
                Contributor { bank: BankId::B, role: 2, key_id: trust.key_id(BankId::B) },
                Contributor { bank: BankId::C, role: 3, key_id: trust.key_id(BankId::C) },
            ],
            entity_namespace: scope.entity_namespace, entity: scope.entity,
            purpose: scope.purpose, risk_basis: scope.risk_basis, authoriser: scope.authoriser,
            indicator: INDICATOR.into(), function: FUNCTION.into(), function_version: 1,
            window_start: scope.window_start, window_end: scope.window_end,
            issued_at, expires_at: issued_at.checked_add(lifetime).ok_or(Error::Encoding)?, nonce,
        };
        m.encode()?;
        Ok(m)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.structure()?;
        let mut v = Vec::new();
        for n in [self.schema, self.protocol, self.suite] { v.extend_from_slice(&n.to_be_bytes()); }
        text(&mut v, &self.partnership)?; text(&mut v, &self.policy_profile)?;
        v.push(self.requester as u8); v.extend_from_slice(&self.requester_key);
        v.push(self.contributors.len() as u8);
        for c in &self.contributors { v.push(c.bank as u8); v.push(c.role); v.extend_from_slice(&c.key_id); }
        text(&mut v, &self.entity_namespace)?; v.extend_from_slice(&self.entity);
        for s in [&self.purpose, &self.risk_basis, &self.authoriser, &self.indicator, &self.function] { text(&mut v, s)?; }
        v.extend_from_slice(&self.function_version.to_be_bytes());
        for n in [self.window_start, self.window_end, self.issued_at, self.expires_at] { v.extend_from_slice(&n.to_be_bytes()); }
        v.extend_from_slice(&self.nonce);
        if v.len() > MAX_MANIFEST { return Err(Error::Encoding); }
        Ok(v)
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(input, MAX_MANIFEST)?;
        let schema = r.u16()?; let protocol = r.u16()?; let suite = r.u16()?;
        let partnership = r.text()?; let policy_profile = r.text()?;
        let requester = BankId::decode(r.u8()?)?; let requester_key = r.array()?;
        if r.u8()? != 2 { return Err(Error::Context); }
        let mut contributors = Vec::with_capacity(2);
        for _ in 0..2 { contributors.push(Contributor { bank: BankId::decode(r.u8()?)?, role: r.u8()?, key_id: r.array()? }); }
        let m = Self {
            schema, protocol, suite, partnership, policy_profile, requester, requester_key, contributors,
            entity_namespace: r.text()?, entity: r.array()?, purpose: r.text()?, risk_basis: r.text()?,
            authoriser: r.text()?, indicator: r.text()?, function: r.text()?, function_version: r.u16()?,
            window_start: r.u64()?, window_end: r.u64()?, issued_at: r.u64()?, expires_at: r.u64()?, nonce: r.array()?,
        };
        r.end()?; m.structure()?;
        Ok(m)
    }
    pub(crate) fn structure(&self) -> Result<(), Error> {
        if self.schema != SCHEMA || self.protocol != PROTOCOL || self.suite != SUITE ||
            self.requester != BankId::A || self.contributors.len() != 2 ||
            self.contributors[0].bank != BankId::B || self.contributors[0].role != 2 ||
            self.contributors[1].bank != BankId::C || self.contributors[1].role != 3 {
            return Err(Error::Context);
        }
        Ok(())
    }
    pub fn session_id(&self) -> Result<[u8; 32], Error> { Ok(hash(b"TFHE-MPC/manifest/v1", &[&self.encode()?])) }
    pub fn query_key(&self) -> Result<[u8; 32], Error> {
        let mut v = Vec::new();
        text(&mut v, &self.partnership)?; text(&mut v, &self.entity_namespace)?;
        v.extend_from_slice(&self.entity);
        v.extend_from_slice(&self.window_start.to_be_bytes()); v.extend_from_slice(&self.window_end.to_be_bytes());
        text(&mut v, &self.function)?; v.extend_from_slice(&self.function_version.to_be_bytes());
        Ok(hash(b"TFHE-MPC/query/v1", &[&v]))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryScope {
    pub partnership: String,
    pub entity_namespace: String,
    pub entity: [u8; 32],
    pub purpose: String,
    pub risk_basis: String,
    pub authoriser: String,
    pub window_start: u64,
    pub window_end: u64,
}
impl QueryScope {
    pub fn of(m: &ManifestV1) -> Self {
        Self { partnership: m.partnership.clone(), entity_namespace: m.entity_namespace.clone(), entity: m.entity,
            purpose: m.purpose.clone(), risk_basis: m.risk_basis.clone(), authoriser: m.authoriser.clone(),
            window_start: m.window_start, window_end: m.window_end }
    }
}

#[derive(Clone)]
pub struct AuthorizationGrant { pub scope: QueryScope, pub valid_from: u64, pub valid_until: u64 }

/// Trusted immutable synthetic profile. Grants are provisioned separately at each institution.
#[derive(Clone)]
pub struct Policy { pub partnership: String, pub grants: Vec<AuthorizationGrant> }
impl Policy {
    pub(crate) fn authorize(&self, m: &ManifestV1, now: u64) -> Result<(), Error> {
        m.structure()?;
        if now < m.issued_at || now >= m.expires_at { return Err(Error::Expired); }
        let life = m.expires_at.checked_sub(m.issued_at).ok_or(Error::Expired)?;
        if life == 0 || life > 600 || m.window_start % 86400 != 0 ||
            m.window_end.checked_sub(m.window_start) != Some(86400) || m.window_end > m.issued_at {
            return Err(Error::Unauthorized);
        }
        if m.partnership != self.partnership || m.policy_profile != PROFILE || m.indicator != INDICATOR ||
            m.function != FUNCTION || m.function_version != 1 {
            return Err(Error::Unauthorized);
        }
        let scope = QueryScope::of(m);
        if !self.grants.iter().any(|g| g.scope == scope && g.valid_from <= m.issued_at &&
            g.valid_from <= now && m.expires_at <= g.valid_until && now < g.valid_until) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
