use stage03_collaboration::*;
use stage03_collaboration::evidence::{SyntheticEvidence, SyntheticRecord};
use std::{error::Error, fs, os::unix::{fs::DirBuilderExt, net::UnixStream}, path::Path,
    sync::Arc, thread, time::Instant};

fn execute() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 8 { return Err("usage: stage06_mpc STATE RUN_ID ENTITY_HEX B_BIT C_BIT MODE synthetic-v1".into()); }
    if !a[2].bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-') || a[2].is_empty() {
        return Err("invalid run id".into());
    }
    let entity_text = &a[3];
    if entity_text.len() != 64 || !entity_text.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("entity encoding".into()); }
    let mut entity = [0u8;32];
    for (i, v) in entity.iter_mut().enumerate() { *v = u8::from_str_radix(&entity_text[2*i..2*i+2],16)?; }
    let bits: Vec<bool> = a[4..6].iter().map(|s| match s.as_str() {
        "0" => Ok(false), "1" => Ok(true), _ => Err("non-bit input") }).collect::<Result<_,_>>()?;
    let mode = a[6].as_str();
    // Final argument is a fixed fixture version, preventing accidental invocation drift.
    if a[7] != "synthetic-v1" || !["ok","missing","expired","unauthorized","before","end","nonqualifying","other-entity"].contains(&mode) { return Err("unsupported fixture mode".into()); }
    let provision = Instant::now();
    let root = Path::new(&a[1]);
    if !root.exists() { fs::DirBuilder::new().mode(0o700).create(root)?; }
    let mut keys = Vec::new();
    for bank in [BankId::A, BankId::B, BankId::C] {
        let dir = root.join(format!("key-{}",bank as u8));
        let key = if dir.exists() { InstitutionKey::load_private(&dir, bank)? } else {
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let k = InstitutionKey::generate(bank)?; k.save_private(&dir)?; k
        };
        keys.push(key);
    }
    let trust = TrustStore::new([keys[0].public_identity(),keys[1].public_identity(),keys[2].public_identity()])?;
    let clock = Arc::new(SystemClock::new());
    let now = clock.now()?.unix_seconds;
    let end = now / 86400 * 86400;
    let scope = QueryScope { partnership:"stage06".into(),entity_namespace:"synthetic".into(),entity,
        purpose:"demo-corroboration".into(),risk_basis:"synthetic-fixture-not-score-triggered".into(),
        authoriser:"fixture-owner".into(),window_start:end.checked_sub(86400).ok_or("clock too early")?,window_end:end };
    let issued = if mode == "expired" { now.checked_sub(120).ok_or("clock too early")? } else { now };
    let manifest = ManifestV1::new(scope.clone(), &trust, issued, 60)?;
    let mut contexts = Vec::new();
    for (i,key) in keys.into_iter().enumerate() {
        let bank = [BankId::A,BankId::B,BankId::C][i];
        let path = root.join(format!("ledger-{}",bank as u8));
        let ledger = if path.exists() { QueryLedger::open(&path,bank)? } else { QueryLedger::create(&path,bank)? };
        let grants = if mode == "unauthorized" && bank == BankId::C { vec![] } else {
            vec![AuthorizationGrant { scope:scope.clone(), valid_from:0,valid_until:now+600 }]
        };
        contexts.push(BankContext::new(key,trust.clone(),Policy { partnership:"stage06".into(),grants },ledger,clock.clone())?);
    }
    let provisioning_seconds = provision.elapsed().as_secs_f64();
    let start = Instant::now();
    let (mut bank_a,request) = BankASession::start(&contexts[0],manifest)?;
    let b = BankBSession::admit(&contexts[1],&request)?;
    let c = BankCSession::admit(&contexts[2],&request)?;
    let timestamp = match mode { "before"=>scope.window_start-1,"end"=>scope.window_end,_=>scope.window_start };
    let mut record_entity = entity;
    if mode == "other-entity" { record_entity[0] ^= 1; }
    let records = |qualifying| SyntheticEvidence { namespace:"synthetic".into(),records:vec![
        SyntheticRecord { entity:record_entity,timestamp,qualifying:qualifying && mode != "nonqualifying" }] };
    let eb = records(bits[0]); let ec = records(bits[1]);
    let (sb,sc) = UnixStream::pair()?;
    let worker = thread::spawn(move || b.contribute(sb,|m| eb.derive(m)));
    let cr = c.contribute(sc,|m| ec.derive(m));
    let br = worker.join().map_err(|_| "B worker failed")?;
    let from_b = br?; let from_c = cr?;
    let (mut bs,mut ba) = UnixStream::pair()?;
    let bw = thread::spawn(move || from_b.send_to(&mut bs));
    let read_b = bank_a.receive_from(&mut ba);
    let sent_b = bw.join().map_err(|_| "B delivery worker failed")?;
    read_b?; sent_b?;
    if mode != "missing" {
        let (mut cs,mut ca) = UnixStream::pair()?;
        let cw = thread::spawn(move || from_c.send_to(&mut cs));
        let read_c = bank_a.receive_from(&mut ca);
        let sent_c = cw.join().map_err(|_| "C delivery worker failed")?;
        read_c?; sent_c?;
    }
    let result = bank_a.reconstruct()?.is_corroborated();
    if !matches!(bank_a.reconstruct(),Err(stage03_collaboration::Error::AlreadyCompleted)) { return Err("second release accepted".into()); }
    println!("{{\"schema\":1,\"run_id\":\"{}\",\"corroborated\":{},\"provisioning_seconds\":{},\"session_seconds\":{}}}",
        a[2],result,provisioning_seconds,start.elapsed().as_secs_f64());
    Ok(())
}
fn main() {
    // Do not print panic payloads from upstream cryptographic dependencies.
    std::panic::set_hook(Box::new(|_| eprintln!("MPC process panic (payload suppressed)")));
    if let Err(e) = execute() { eprintln!("MPC failed: {}",e); std::process::exit(1); }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest() -> ManifestV1 {
        let keys = [InstitutionKey::generate(BankId::A).unwrap(), InstitutionKey::generate(BankId::B).unwrap(), InstitutionKey::generate(BankId::C).unwrap()];
        let trust = TrustStore::new([keys[0].public_identity(),keys[1].public_identity(),keys[2].public_identity()]).unwrap();
        ManifestV1::new(QueryScope { partnership:"stage06".into(),entity_namespace:"synthetic".into(),entity:[9;32],
            purpose:"demo".into(),risk_basis:"fixture".into(),authoriser:"owner".into(),window_start:86400,window_end:172800 },&trust,172900,60).unwrap()
    }
    #[test]
    fn wrong_namespace_rejected() {
        let source=SyntheticEvidence { namespace:"other".into(),records:vec![] };
        assert!(matches!(source.derive(&manifest()),Err(stage03_collaboration::Error::Unauthorized)));
    }
}
