//! Synthetic local application contract, not validated AML evidence.
use crate::{manifest::INDICATOR, Error, EvidenceBit, ManifestV1};

pub struct SyntheticRecord {
    pub entity: [u8; 32], pub timestamp: u64, pub qualifying: bool,
}
pub struct SyntheticEvidence { pub namespace: String, pub records: Vec<SyntheticRecord> }
impl SyntheticEvidence {
    /// Call from the contributor's evidence closure, after admission and readiness.
    pub fn derive(&self, request: &ManifestV1) -> Result<EvidenceBit, Error> {
        if request.indicator != INDICATOR || self.namespace != request.entity_namespace { return Err(Error::Unauthorized); }
        Ok(EvidenceBit::new(self.records.iter().any(|r| r.entity == request.entity && r.qualifying &&
            request.window_start <= r.timestamp && r.timestamp < request.window_end)))
    }
}
