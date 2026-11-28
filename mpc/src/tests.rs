//! Synthetic fixtures only. No embedded private keys or persisted share artifacts.
#[path = "stage04/core.rs"]
mod stage04;
use crate::*;
use crate::{auth::{Envelope, Kind}, codec::hex, session::test_support as support};
use std::{fs, io::Write, os::unix::{fs::PermissionsExt, net::UnixStream}, sync::{Arc, Mutex}, thread, time::Duration};
use tempfile::TempDir;

const NOW: u64 = 172900;
struct FakeClock(Mutex<Time>);
impl FakeClock {
    fn new() -> Arc<Self> { Arc::new(Self(Mutex::new(Time { unix_seconds: NOW, monotonic: Duration::ZERO }))) }
    fn set(&self, wall: u64, mono: u64) { *self.0.lock().unwrap() = Time { unix_seconds: wall, monotonic: Duration::from_secs(mono) }; }
}
impl Clock for FakeClock { fn now(&self) -> Result<Time, Error> { self.0.lock().map(|v| *v).map_err(|_| Error::Clock) } }

struct Fixture {
    _directory: TempDir, paths: [std::path::PathBuf; 3], contexts: [BankContext; 3], manifest: ManifestV1, clock: Arc<FakeClock>,
}
impl Fixture {
    fn new() -> Result<Self, Error> {
        let directory = tempfile::tempdir().map_err(|_| Error::Storage)?;
        let clock = FakeClock::new();
        let keys = [InstitutionKey::generate(BankId::A)?, InstitutionKey::generate(BankId::B)?, InstitutionKey::generate(BankId::C)?];
        let trust = TrustStore::new([keys[0].public_identity(), keys[1].public_identity(), keys[2].public_identity()])?;
        let scope = QueryScope { partnership: "partnership".into(), entity_namespace: "synthetic".into(), entity: [9; 32],
            purpose: "corroboration".into(), risk_basis: "synthetic-risk".into(), authoriser: "fixture-1".into(), window_start: 86400, window_end: 172800 };
        let manifest = ManifestV1::new(scope.clone(), &trust, NOW, 60)?;
        let policy = Policy { partnership: scope.partnership.clone(), grants: vec![AuthorizationGrant { scope, valid_from: 172800, valid_until: 173600 }] };
        let paths = [directory.path().join("A"), directory.path().join("B"), directory.path().join("C")];
        let mut built = Vec::new();
        for (i, key) in keys.into_iter().enumerate() {
            let bank = [BankId::A, BankId::B, BankId::C][i];
            built.push(BankContext::new(key, trust.clone(), policy.clone(), QueryLedger::create(&paths[i], bank)?, clock.clone())?);
        }
        let contexts: [BankContext; 3] = built.try_into().map_err(|_| Error::Context)?;
        Ok(Self { _directory: directory, paths, contexts, manifest, clock })
    }
    fn request(&self) -> Result<SignedRequest, Error> { SignedRequest::sign(self.manifest.clone(), &self.contexts[0].inner.key) }
    fn flow(&self, eb: bool, ec: bool, real: bool) -> Result<(BankASession, SignedMaskDelivery, SignedMaskedDelivery), Error> {
        let (a, request) = BankASession::start(&self.contexts[0], self.manifest.clone())?;
        let b = BankBSession::admit(&self.contexts[1], &request)?;
        let c = BankCSession::admit(&self.contexts[2], &request)?;
        let (sb, sc) = UnixStream::pair().map_err(|_| Error::Transport)?;
        let (from_b, from_c) = if real {
            let worker = thread::spawn(move || b.contribute(sb, |_| Ok(EvidenceBit::new(eb))));
            let cr = c.contribute(sc, |_| Ok(EvidenceBit::new(ec)));
            let br = worker.join().map_err(|_| Error::Computation)?;
            (br?, cr?)
        } else {
            let (sender, receiver) = crate::ot::dummy::pair();
            let worker = thread::spawn(move || support::dummy_b(b, sb, eb, sender));
            let cr = support::dummy_c(c, sc, ec, receiver);
            let br = worker.join().map_err(|_| Error::Computation)?;
            (br?, cr?)
        };
        Ok((a, from_b, from_c))
    }
}
fn row(eb: bool, ec: bool, expected: bool, real: bool) -> Result<(), Error> {
    let f = Fixture::new()?;
    let (mut a, b, c) = f.flow(eb, ec, real)?;
    // Deliver on two different private Unix streams; C may arrive first.
    let (mut bs, mut ba) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let (mut cs, mut ca) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let bw = thread::spawn(move || b.send_to(&mut bs));
    let cw = thread::spawn(move || c.send_to(&mut cs));
    let cr = a.receive_from(&mut ca); let br = a.receive_from(&mut ba);
    let sent_b = bw.join().map_err(|_| Error::Computation)?;
    let sent_c = cw.join().map_err(|_| Error::Computation)?;
    cr?; br?; sent_b?; sent_c?;
    assert!(a.reconstruct()?.is_corroborated() == expected, "authorized OR mismatch");
    assert!(matches!(a.reconstruct(), Err(Error::AlreadyCompleted)));
    Ok(())
}
macro_rules! row_test { ($name:ident, $b:expr, $c:expr, $z:expr, $real:expr) => {
    #[test] fn $name() -> Result<(), Error> { row($b, $c, $z, $real) }
}; }
row_test!(authenticated_dummy_00, false, false, false, false);
row_test!(authenticated_dummy_01, false, true, true, false);
row_test!(authenticated_dummy_10, true, false, true, false);
row_test!(authenticated_dummy_11, true, true, true, false);
row_test!(authenticated_real_00, false, false, false, true);
row_test!(authenticated_real_01, false, true, true, true);
row_test!(authenticated_real_10, true, false, true, true);
row_test!(authenticated_real_11, true, true, true, true);

fn closed_delivery_peers(real: bool) -> Result<(), Error> {
    let f = Fixture::new()?;
    let (mut a, b, c) = f.flow(false, true, real)?;
    let (mut bs, mut ba) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let (mut cs, mut ca) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let bw = thread::spawn(move || b.send_to(&mut bs));
    let cw = thread::spawn(move || c.send_to(&mut cs));
    let br = bw.join().map_err(|_| Error::Computation)?;
    let cr = cw.join().map_err(|_| Error::Computation)?;
    br?; cr?; // Both writer endpoints are fully closed BEFORE either receiver starts.
    a.receive_from(&mut ca)?;
    a.receive_from(&mut ba)?;
    assert!(a.reconstruct()?.is_corroborated());
    assert!(matches!(a.reconstruct(), Err(Error::AlreadyCompleted)));
    Ok(())
}
#[test]
fn authenticated_dummy_delivery_after_both_senders_close() -> Result<(), Error> { closed_delivery_peers(false) }
#[test]
fn authenticated_real_delivery_after_both_senders_close() -> Result<(), Error> { closed_delivery_peers(true) }

#[derive(Clone, Copy)]
enum DeliveryFailure { Eof, PartialPrefix, PartialBody, SocketTimeout, WholeFrameBudget }
fn r2_terminal_delivery_case(failure: DeliveryFailure, b_first: bool) -> Result<(), Error> {
    let f = Fixture::new()?;
    let (mut a, b, c) = f.flow(false, true, false)?;
    let b_later = support::duplicate_b(&b)?;
    let c_later = support::duplicate_c(&c)?;
    // Preserve a genuine signed copy for the stream path as well as typed paths.
    let mut remaining = if b_first {
        a.accept_mask(b)?;
        let (mut s, r) = UnixStream::pair().map_err(|_| Error::Transport)?;
        c.send_to(&mut s)?; drop(s); r
    } else {
        a.accept_masked(c)?;
        let (mut s, r) = UnixStream::pair().map_err(|_| Error::Transport)?;
        b.send_to(&mut s)?; drop(s); r
    };
    assert!(matches!(a.reconstruct(), Err(Error::MissingShare)));
    let (mut writer, mut receiver) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let expected_op = match failure {
        DeliveryFailure::PartialBody => error::TransportOperation::ReadFrameBody,
        DeliveryFailure::WholeFrameBudget => error::TransportOperation::ReadDeliveryFrame,
        _ => error::TransportOperation::ReadFrameLength,
    };
    let result = match failure {
        DeliveryFailure::Eof => { drop(writer); a.receive_from(&mut receiver) },
        DeliveryFailure::PartialPrefix => {
            writer.write_all(&[0, 0]).map_err(|_| Error::Transport)?;
            drop(writer); a.receive_from(&mut receiver)
        },
        DeliveryFailure::PartialBody => {
            writer.write_all(&10u32.to_be_bytes()).map_err(|_| Error::Transport)?;
            writer.write_all(&[0, 0]).map_err(|_| Error::Transport)?;
            drop(writer); a.receive_from(&mut receiver)
        },
        DeliveryFailure::SocketTimeout => {
            // Set while the peer is still open; do not reintroduce Darwin's late
            // setsockopt defect. Keep the writer alive throughout the receive.
            receiver.set_read_timeout(Some(Duration::from_millis(30))).map_err(|_| Error::Transport)?;
            let result = a.receive_from(&mut receiver); drop(writer); result
        },
        DeliveryFailure::WholeFrameBudget => {
            // Exercise the exact production ten-second budget, not a shortened
            // test reader. FakeClock stays before expiry; no kernel read timeout.
            let result = a.receive_from(&mut receiver); drop(writer); result
        },
    };
    match result {
        Err(Error::TransportIo { operation, kind, .. }) => {
            assert_eq!(operation, expected_op);
            match failure {
                DeliveryFailure::SocketTimeout => assert!(matches!(kind, std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
                DeliveryFailure::WholeFrameBudget => assert_eq!(kind, std::io::ErrorKind::TimedOut),
                _ => assert_eq!(kind, std::io::ErrorKind::UnexpectedEof),
            }
        },
        _ => panic!("expected sanitized delivery I/O failure"),
    }
    assert!(support::a_terminal_and_empty(&a));
    // All three entry points must be terminal, even for genuine same-execution
    // material, and even when the other share was accepted before the failure.
    assert!(matches!(a.receive_from(&mut remaining), Err(Error::AlreadyCompleted)));
    assert!(matches!(a.accept_mask(b_later), Err(Error::AlreadyCompleted)));
    assert!(matches!(a.accept_masked(c_later), Err(Error::AlreadyCompleted)));
    assert!(matches!(a.reconstruct(), Err(Error::AlreadyCompleted)));
    assert!(support::a_terminal_and_empty(&a));
    drop(a);
    let reopened = Arc::new(QueryLedger::open(&f.paths[0], BankId::A)?);
    assert!(matches!(reopened.reserve(f.manifest.query_key()?, f.manifest.session_id()?), Err(Error::Replay)));
    let mut fresh = f.manifest.clone(); fresh.nonce[0] ^= 1;
    assert!(matches!(reopened.reserve(fresh.query_key()?, fresh.session_id()?), Err(Error::Replay)));
    assert!(matches!(BankASession::start(&f.contexts[0], fresh), Err(Error::Replay)));
    Ok(())
}
#[test]
fn r2_eof_after_mask_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::Eof, true) }
#[test]
fn r2_eof_after_masked_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::Eof, false) }
#[test]
fn r2_partial_prefix_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::PartialPrefix, true) }
#[test]
fn r2_partial_body_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::PartialBody, true) }
#[test]
fn r2_socket_timeout_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::SocketTimeout, true) }
#[test]
fn r2_whole_frame_budget_is_terminal() -> Result<(), Error> { r2_terminal_delivery_case(DeliveryFailure::WholeFrameBudget, true) }

#[test]
fn r2_invalid_signature_packet_preserves_accepted_share() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, mut b, c) = f.flow(false, true, false)?;
    let good = support::duplicate_b(&b)?;
    a.accept_masked(c)?;
    support::alter_b(&mut b, 5);
    let (mut s, mut r) = UnixStream::pair().map_err(|_| Error::Transport)?;
    b.send_to(&mut s)?; drop(s);
    assert!(matches!(a.receive_from(&mut r), Err(Error::Signature)));
    a.accept_mask(good)?;
    assert!(a.reconstruct()?.is_corroborated());
    Ok(())
}
fn r2_invalid_encoding_case(frame_length_only: bool) -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, c) = f.flow(false, true, false)?;
    a.accept_mask(b)?;
    let (mut s, mut r) = UnixStream::pair().map_err(|_| Error::Transport)?;
    if frame_length_only { s.write_all(&0u32.to_be_bytes()).map_err(|_| Error::Transport)?; }
    else { crate::transport::send(&mut s, &[0])?; }
    drop(s);
    assert!(matches!(a.receive_from(&mut r), Err(Error::Encoding)));
    // Rejecting an unrelated malformed packet must not discard the valid B slot.
    a.accept_masked(c)?;
    assert!(a.reconstruct()?.is_corroborated());
    Ok(())
}
#[test]
fn r2_malformed_complete_packet_is_not_terminal() -> Result<(), Error> { r2_invalid_encoding_case(false) }
#[test]
fn r2_invalid_frame_length_is_not_terminal() -> Result<(), Error> { r2_invalid_encoding_case(true) }

#[test]
fn canonical_roundtrip_and_strict_parsing() -> Result<(), Error> {
    let f = Fixture::new()?; let bytes = f.manifest.encode()?;
    assert_eq!(ManifestV1::decode(&bytes)?, f.manifest);
    for n in 0..bytes.len() { assert!(ManifestV1::decode(&bytes[..n]).is_err()); }
    let mut extra = bytes.clone(); extra.push(0); assert!(ManifestV1::decode(&extra).is_err());
    assert!(ManifestV1::decode(&vec![0; 4097]).is_err());
    let mut m = f.manifest.clone(); m.partnership = "bad name".into(); assert!(m.encode().is_err());
    m.partnership = "a".repeat(65); assert!(m.encode().is_err());
    Ok(())
}
#[test]
fn public_manifest_golden_vector() -> Result<(), Error> {
    let f = Fixture::new()?; let mut m = f.manifest;
    m.requester_key = [1; 32]; m.contributors[0].key_id = [2; 32]; m.contributors[1].key_id = [3; 32]; m.nonce = [4; 32];
    let expected = "000100030001000b706172746e657273686970001473796e7468657469632d7574632d6461792d7631010101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030303000973796e7468657469630909090909090909090909090909090909090909090909090909090909090909000d636f72726f626f726174696f6e000e73796e7468657469632d7269736b0009666978747572652d31001573796e7468657469632d65766964656e63652d7631000d5448524553484f4c443a323a3100010000000000015180000000000002a300000000000002a364000000000002a3a00404040404040404040404040404040404040404040404040404040404040404";
    assert_eq!(hex(&m.encode()?), expected);
    assert_eq!(hex(&m.session_id()?), "c328dc96b91e6a37d7e7ea7dc8f4a0a1d2a47f610b7a1fa7f75d8279232f8eba");
    Ok(())
}
#[test]
fn synthetic_indicator_uses_exact_entity_and_half_open_window() -> Result<(), Error> {
    let f = Fixture::new()?;
    let fixture = evidence::SyntheticEvidence { namespace: "synthetic".into(), records: vec![
        evidence::SyntheticRecord { entity: f.manifest.entity, timestamp: f.manifest.window_end, qualifying: true },
        evidence::SyntheticRecord { entity: [8; 32], timestamp: f.manifest.window_start, qualifying: true },
        evidence::SyntheticRecord { entity: f.manifest.entity, timestamp: f.manifest.window_start, qualifying: false },
    ] };
    assert!(!fixture.derive(&f.manifest)?.0);
    let fixture = evidence::SyntheticEvidence { namespace: "synthetic".into(), records: vec![
        evidence::SyntheticRecord { entity: f.manifest.entity, timestamp: f.manifest.window_start, qualifying: true },
    ] };
    assert!(fixture.derive(&f.manifest)?.0); Ok(())
}
#[test]
fn expiry_is_latched_and_cannot_be_revived() -> Result<(), Error> {
    let clock = FakeClock::new(); let d = crate::clock::Deadline::new(clock.clone(), NOW, NOW + 60)?;
    clock.set(NOW, 60); assert!(matches!(d.check(), Err(Error::Expired)));
    clock.set(NOW, 0); assert!(d.check().is_err()); Ok(())
}
#[test]
fn every_manifest_byte_is_signed() -> Result<(), Error> {
    let f = Fixture::new()?; let req = f.request()?; let bytes = req.encode()?;
    req.verify(&f.contexts[1].inner.trust)?;
    for n in 0..bytes.len() {
        let mut modified = bytes.clone(); modified[n] ^= 1;
        if let Ok(r) = SignedRequest::decode(&modified) { assert!(r.verify(&f.contexts[1].inner.trust).is_err()); }
    }
    Ok(())
}
#[test]
fn invalid_request_signature_does_not_consume_query() -> Result<(), Error> {
    let f = Fixture::new()?; let good = f.request()?; let mut bad = good.clone(); bad.signature[0] ^= 1;
    assert!(matches!(BankBSession::admit(&f.contexts[1], &bad), Err(Error::Signature)));
    assert!(BankBSession::admit(&f.contexts[1], &good).is_ok()); Ok(())
}
#[test]
fn wrong_signing_key_and_disabled_identity_rejected() -> Result<(), Error> {
    let f = Fixture::new()?;
    let stranger = InstitutionKey::generate(BankId::A)?;
    let req = SignedRequest::sign(f.manifest.clone(), &stranger)?;
    assert!(matches!(BankCSession::admit(&f.contexts[2], &req), Err(Error::Signature)));
    let keys = [InstitutionKey::generate(BankId::A)?, InstitutionKey::generate(BankId::B)?, InstitutionKey::generate(BankId::C)?];
    let mut a = keys[0].public_identity(); a.enabled = false;
    let trust = TrustStore::new([a, keys[1].public_identity(), keys[2].public_identity()])?;
    let m = ManifestV1::new(QueryScope::of(&f.manifest), &trust, NOW, 60)?;
    let req = SignedRequest::sign(m, &keys[0])?;
    assert!(matches!(req.verify(&trust), Err(Error::Identity))); Ok(())
}
#[test]
fn public_key_provisioning_is_strict_and_roundtrips() -> Result<(), Error> {
    let f = Fixture::new()?; let bytes = f.contexts[0].inner.trust.encode();
    let restored = TrustStore::decode(&bytes)?;
    assert_eq!(restored.key_id(BankId::B), f.contexts[1].inner.trust.key_id(BankId::B));
    let mut bad = bytes.clone(); bad.push(0); assert!(TrustStore::decode(&bad).is_err());
    let p = f.contexts[0].inner.key.public_identity();
    let mut duplicate = p.clone(); duplicate.bank = BankId::B;
    assert!(TrustStore::new([p, duplicate, f.contexts[2].inner.key.public_identity()]).is_err());
    Ok(())
}
#[test]
fn independently_checked_grants_reject_valid_signatures() -> Result<(), Error> {
    let f = Fixture::new()?;
    for change in 0..10 {
        let mut m = f.manifest.clone();
        match change { 0 => m.purpose = "other".into(), 1 => m.risk_basis = "other".into(), 2 => m.authoriser = "other".into(),
            3 => m.entity[0] ^= 1, 4 => m.entity_namespace = "other".into(), 5 => m.indicator = "other".into(),
            6 => m.function = "COUNT".into(), 7 => m.function_version = 2, 8 => m.policy_profile = "other".into(), _ => m.partnership = "other".into() }
        let r = SignedRequest::sign(m, &f.contexts[0].inner.key)?;
        r.verify(&f.contexts[1].inner.trust)?;
        assert!(matches!(BankBSession::admit(&f.contexts[1], &r), Err(Error::Unauthorized)));
        assert!(matches!(BankCSession::admit(&f.contexts[2], &r), Err(Error::Unauthorized)));
    }
    let no_grant = Policy { partnership: "partnership".into(), grants: vec![] };
    assert!(matches!(no_grant.authorize(&f.manifest, NOW), Err(Error::Unauthorized)));
    let good = f.request()?; assert!(BankBSession::admit(&f.contexts[1], &good).is_ok()); Ok(())
}
#[test]
fn fixed_roles_participants_and_versions_rejected() -> Result<(), Error> {
    let f = Fixture::new()?;
    for change in 0..9 {
        let mut m = f.manifest.clone();
        match change { 0 => { m.contributors.pop(); }, 1 => m.contributors.push(m.contributors[0].clone()),
            2 => m.contributors.swap(0, 1), 3 => m.contributors[1] = m.contributors[0].clone(),
            4 => m.contributors[0].bank = BankId::A, 5 => m.contributors[0].role = 3,
            6 => m.protocol += 1, 7 => m.schema += 1, _ => m.suite += 1 }
        assert!(m.encode().is_err());
    }
    let r = f.request()?;
    assert!(matches!(BankBSession::admit(&f.contexts[2], &r), Err(Error::WrongRole)));
    assert!(matches!(BankCSession::admit(&f.contexts[0], &r), Err(Error::WrongRole)));
    Ok(())
}
#[test]
fn expired_future_and_invalid_windows_rejected() -> Result<(), Error> {
    let f = Fixture::new()?;
    for change in 0..8 {
        let mut m = f.manifest.clone();
        match change { 0 => m.expires_at = NOW, 1 => m.issued_at = NOW + 1, 2 => m.expires_at = NOW + 601,
            3 => m.window_start += 1, 4 => m.window_end -= 1, 5 => m.window_end = m.window_start,
            6 => { m.window_start = 172800; m.window_end = 259200; }, _ => m.expires_at = m.issued_at - 1 }
        let r = SignedRequest::sign(m, &f.contexts[0].inner.key)?;
        assert!(BankBSession::admit(&f.contexts[1], &r).is_err());
    }
    Ok(())
}
#[test]
fn replay_and_fresh_nonce_rejected_after_restart() -> Result<(), Error> {
    let f = Fixture::new()?; let r = f.request()?;
    drop(BankBSession::admit(&f.contexts[1], &r)?);
    assert!(matches!(BankBSession::admit(&f.contexts[1], &r), Err(Error::Replay)));
    let ledger = Arc::new(QueryLedger::open(&f.paths[1], BankId::B)?);
    let mut m = f.manifest.clone(); m.nonce[0] ^= 1; m.issued_at += 1; m.expires_at += 1;
    assert_ne!(m.session_id()?, r.manifest().session_id()?);
    assert_eq!(m.query_key()?, r.manifest().query_key()?);
    assert!(matches!(ledger.reserve(m.query_key()?, m.session_id()?), Err(Error::Replay)));
    Ok(())
}
#[test]
fn semantic_key_ignores_nonce_labels_keys_and_transport_version() -> Result<(), Error> {
    let f = Fixture::new()?; let q = f.manifest.query_key()?;
    for change in 0..9 {
        let mut m = f.manifest.clone();
        match change { 0 => m.nonce[0] ^= 1, 1 => m.purpose = "other".into(), 2 => m.authoriser = "other".into(),
            3 => m.requester_key[0] ^= 1, 4 => m.contributors[0].key_id[0] ^= 1,
            5 => m.protocol += 1, 6 => m.issued_at += 1, 7 => m.policy_profile = "other".into(), _ => m.indicator = "other".into() }
        assert_eq!(m.query_key()?, q);
    }
    Ok(())
}
#[test]
fn concurrent_admission_has_one_winner() -> Result<(), Error> {
    let f = Fixture::new()?; let q = f.manifest.query_key()?; let sid = f.manifest.session_id()?;
    let mut workers = Vec::new();
    for _ in 0..8 { let l = f.contexts[1].inner.ledger.clone(); workers.push(thread::spawn(move || l.reserve(q, sid).is_ok())); }
    let winners = workers.into_iter().map(|w| usize::from(w.join().unwrap())).sum::<usize>();
    assert_eq!(winners, 1); Ok(())
}
#[test]
fn corrupt_missing_and_insecure_ledgers_fail_closed() -> Result<(), Error> {
    let f = Fixture::new()?;
    assert!(QueryLedger::open(f._directory.path().join("missing"), BankId::B).is_err());
    fs::set_permissions(&f.paths[1], fs::Permissions::from_mode(0o755)).map_err(|_| Error::Storage)?;
    assert!(matches!(QueryLedger::open(&f.paths[1], BankId::B), Err(Error::Permissions)));
    fs::set_permissions(&f.paths[1], fs::Permissions::from_mode(0o700)).map_err(|_| Error::Storage)?;
    // Production exposes no arbitrary state write; tests deliberately corrupt the private directory.
    fs::write(f.paths[1].join("unexpected"), b"bad").map_err(|_| Error::Storage)?;
    assert!(matches!(QueryLedger::open(&f.paths[1], BankId::B), Err(Error::CorruptState)));
    Ok(())
}
#[test]
fn ledger_rejects_corrupt_reservation_and_symlink() -> Result<(), Error> {
    let f = Fixture::new()?; let r = f.request()?;
    drop(BankBSession::admit(&f.contexts[1], &r)?);
    let marker = f.paths[1].join(format!("q-{}", hex(&f.manifest.query_key()?)));
    fs::write(&marker, b"partial").map_err(|_| Error::Storage)?;
    assert!(matches!(QueryLedger::open(&f.paths[1], BankId::B), Err(Error::CorruptState)));
    let link = f._directory.path().join("link");
    std::os::unix::fs::symlink(&f.paths[2], &link).map_err(|_| Error::Storage)?;
    assert!(matches!(QueryLedger::open(link, BankId::C), Err(Error::Permissions))); Ok(())
}
#[test]
fn private_key_custody_roundtrip_no_overwrite_and_wrong_bank() -> Result<(), Error> {
    let f = Fixture::new()?;
    let p = f._directory.path().join("key"); crate::store::PrivateDir::create(&p)?;
    let key = InstitutionKey::generate(BankId::B)?; key.save_private(&p)?;
    let loaded = InstitutionKey::load_private(&p, BankId::B)?;
    assert_eq!(loaded.public_identity().key_id(), key.public_identity().key_id());
    assert!(matches!(key.save_private(&p), Err(Error::Replay)));
    assert!(matches!(InstitutionKey::load_private(&p, BankId::C), Err(Error::Identity)));
    assert_eq!(fs::metadata(p.join("signing.key")).map_err(|_| Error::Storage)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}
#[test]
fn missing_duplicate_and_second_reconstruction_rejected() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, c) = f.flow(false, true, false)?;
    assert!(matches!(a.reconstruct(), Err(Error::MissingShare)));
    let duplicate = support::duplicate_b(&b)?;
    a.accept_mask(b)?; assert!(matches!(a.reconstruct(), Err(Error::MissingShare)));
    assert!(matches!(a.accept_mask(duplicate), Err(Error::DuplicateShare)));
    a.accept_masked(c)?; assert!(a.reconstruct()?.is_corroborated());
    assert!(matches!(a.reconstruct(), Err(Error::AlreadyCompleted)));
    let ledger = Arc::new(QueryLedger::open(&f.paths[0], BankId::A)?);
    assert!(matches!(ledger.reserve(f.manifest.query_key()?, f.manifest.session_id()?), Err(Error::Replay)));
    Ok(())
}
#[test]
fn tampered_share_headers_payload_signature_and_readiness_rejected() -> Result<(), Error> {
    for change in 0..6 {
        let f = Fixture::new()?; let (mut a, mut b, c) = f.flow(false, true, false)?;
        let good = support::duplicate_b(&b)?;
        support::alter_b(&mut b, change); assert!(a.accept_mask(b).is_err());
        // Invalid packet does not overwrite accepted state or cancel a valid session.
        a.accept_mask(good)?; a.accept_masked(c)?; assert!(a.reconstruct()?.is_corroborated());
    }
    Ok(())
}
#[test]
fn validly_signed_noncanonical_share_and_wrong_execution_rejected() -> Result<(), Error> {
    for invalid_encoding in [false, true] {
        let f = Fixture::new()?; let (mut a, mut b, _c) = f.flow(false, true, false)?;
        support::resign_b(&mut b, &f.contexts[1], if invalid_encoding { 2 } else { 0 }, !invalid_encoding)?;
        assert!(a.accept_mask(b).is_err()); assert!(matches!(a.reconstruct(), Err(Error::MissingShare)));
    }
    Ok(())
}
#[test]
fn cross_session_shares_rejected() -> Result<(), Error> {
    let f = Fixture::new()?; let g = Fixture::new()?;
    let (mut a, _b, _c) = f.flow(false, true, false)?;
    let (_other_a, other_b, _) = g.flow(true, false, false)?;
    assert!(a.accept_mask(other_b).is_err()); Ok(())
}
#[test]
fn valid_signatures_same_manifest_different_execution_rejected() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, mut c) = f.flow(false, true, false)?;
    support::rebind_c(&mut c, &f.request()?, &f.contexts[1], &f.contexts[2])?;
    a.accept_mask(b)?;
    assert!(matches!(a.accept_masked(c), Err(Error::Context)));
    assert!(matches!(a.reconstruct(), Err(Error::MissingShare))); Ok(())
}
#[test]
fn fresh_nonce_purpose_and_rotated_keys_cannot_bypass_consumption() -> Result<(), Error> {
    let f = Fixture::new()?; drop(BankBSession::admit(&f.contexts[1], &f.request()?)?);
    let a = InstitutionKey::generate(BankId::A)?; let b = InstitutionKey::generate(BankId::B)?;
    let trust = TrustStore::new([a.public_identity(), b.public_identity(), f.contexts[2].inner.key.public_identity()])?;
    let mut scope = QueryScope::of(&f.manifest); scope.purpose = "another-authorized-purpose".into(); scope.authoriser = "fixture-2".into();
    let m = ManifestV1::new(scope.clone(), &trust, NOW, 60)?;
    let policy = Policy { partnership: "partnership".into(), grants: vec![AuthorizationGrant { scope, valid_from: NOW, valid_until: NOW + 600 }] };
    let context = BankContext::new(b, trust, policy, QueryLedger::open(&f.paths[1], BankId::B)?, f.clock.clone())?;
    let request = SignedRequest::sign(m, &a)?;
    assert!(matches!(BankBSession::admit(&context, &request), Err(Error::Replay))); Ok(())
}
#[test]
fn mismatched_signed_requests_fail_before_evidence_access() -> Result<(), Error> {
    let f = Fixture::new()?; let request = f.request()?;
    let mut other = f.manifest.clone(); other.nonce[0] ^= 1;
    let other = SignedRequest::sign(other, &f.contexts[0].inner.key)?;
    let b = BankBSession::admit(&f.contexts[1], &request)?;
    let c = BankCSession::admit(&f.contexts[2], &other)?;
    let (sb, sc) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let worker = thread::spawn(move || b.contribute(sb, |_| panic!("unexpected evidence access")));
    let cr = c.contribute(sc, |_| panic!("unexpected evidence access"));
    let br = worker.join().map_err(|_| Error::Computation)?;
    assert!(cr.is_err()); assert!(br.is_err()); Ok(())
}
#[test]
fn invalid_readiness_echo_burns_query_without_evidence_access() -> Result<(), Error> {
    let f = Fixture::new()?; let req = f.request()?; let b = BankBSession::admit(&f.contexts[1], &req)?;
    let (sb, mut sc) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let worker = thread::spawn(move || b.contribute(sb, |_| panic!("unexpected evidence access")));
    let attempt = (|| {
        let _ready_b = crate::transport::receive(&mut sc)?;
        let bad = Envelope::signed(&req, Kind::ReadyC, &f.contexts[2].inner.key, BankId::B, [0; 32], &[0; 64])?;
        crate::transport::send(&mut sc, &bad.encode()?)
    })();
    drop(sc);
    let br = worker.join().map_err(|_| Error::Computation)?;
    attempt?;
    assert!(matches!(br, Err(Error::Context)));
    assert!(matches!(BankBSession::admit(&f.contexts[1], &req), Err(Error::Replay))); Ok(())
}
#[test]
fn signature_domain_substitution_rejected() -> Result<(), Error> {
    let f = Fixture::new()?; let req = f.request()?;
    let mut message = Envelope::signed(&req, Kind::ReadyB, &f.contexts[1].inner.key, BankId::C, [0; 32], &[8; 32])?;
    message.signature = f.contexts[1].inner.key.sign_for_test(b"TFHE-MPC/sign-mask/v1", &message.body_for_test()?);
    assert!(matches!(message.verify(&req, &f.contexts[1].inner.trust, Kind::ReadyB, BankId::B, BankId::C), Err(Error::Signature))); Ok(())
}
#[test]
fn expiry_blocks_share_acceptance_and_result_release() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, c) = f.flow(false, true, false)?;
    a.accept_mask(b)?; a.accept_masked(c)?;
    f.clock.set(NOW + 60, 60);
    assert!(matches!(a.reconstruct(), Err(Error::Expired)));
    let g = Fixture::new()?; let (mut a, b, _) = g.flow(false, true, false)?;
    g.clock.set(NOW + 60, 60); assert!(matches!(a.accept_mask(b), Err(Error::Expired)));
    Ok(())
}
#[test]
fn monotonic_deadline_is_independent_of_wall_clock() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, c) = f.flow(false, true, false)?;
    a.accept_mask(b)?; a.accept_masked(c)?;
    f.clock.set(NOW, 60);
    assert!(matches!(a.reconstruct(), Err(Error::Expired))); Ok(())
}
#[test]
fn clock_rollback_fails_closed() -> Result<(), Error> {
    let clock = FakeClock::new();
    let d = crate::clock::Deadline::new(clock.clone(), NOW, NOW + 60)?;
    clock.set(NOW + 2, 2); d.check()?;
    clock.set(NOW + 1, 3); assert!(matches!(d.check(), Err(Error::Clock))); Ok(())
}
#[test]
fn reconstruction_storage_failure_is_terminal() -> Result<(), Error> {
    let f = Fixture::new()?; let (mut a, b, c) = f.flow(true, false, false)?;
    a.accept_mask(b)?; a.accept_masked(c)?;
    fs::set_permissions(&f.paths[0], fs::Permissions::from_mode(0o755)).map_err(|_| Error::Storage)?;
    assert!(a.reconstruct().is_err());
    fs::set_permissions(&f.paths[0], fs::Permissions::from_mode(0o700)).map_err(|_| Error::Storage)?;
    assert!(matches!(a.reconstruct(), Err(Error::AlreadyCompleted))); Ok(())
}
#[test]
fn crash_after_reconstruction_consumption_cannot_resume() -> Result<(), Error> {
    let f = Fixture::new()?; let ledger = f.contexts[0].inner.ledger.clone();
    let reservation = ledger.reserve(f.manifest.query_key()?, f.manifest.session_id()?)?;
    reservation.consume_reconstruction()?; drop(reservation);
    let reopened = Arc::new(QueryLedger::open(&f.paths[0], BankId::A)?);
    assert!(matches!(reopened.reserve(f.manifest.query_key()?, f.manifest.session_id()?), Err(Error::Replay))); Ok(())
}
#[test]
fn bounded_frames_reject_oversize_and_truncation() -> Result<(), Error> {
    let (mut s, mut r) = UnixStream::pair().map_err(|_| Error::Transport)?;
    s.write_all(&16385u32.to_be_bytes()).map_err(|_| Error::Transport)?;
    assert!(matches!(crate::transport::receive(&mut r), Err(Error::Encoding)));
    let (mut s, mut r) = UnixStream::pair().map_err(|_| Error::Transport)?;
    s.write_all(&10u32.to_be_bytes()).map_err(|_| Error::Transport)?; drop(s);
    assert!(matches!(crate::transport::receive(&mut r), Err(Error::TransportIo {
        operation: error::TransportOperation::ReadFrameBody, kind: std::io::ErrorKind::UnexpectedEof, ..
    }))); Ok(())
}
#[test]
fn watchdog_closes_stalled_io_at_monotonic_expiry() -> Result<(), Error> {
    use std::io::Read;
    let clock = FakeClock::new(); let deadline = crate::clock::Deadline::new(clock.clone(), NOW, NOW + 60)?;
    let (s, mut r) = UnixStream::pair().map_err(|_| Error::Transport)?;
    r.set_read_timeout(Some(Duration::from_secs(2))).map_err(|_| Error::Transport)?;
    let watch = crate::transport::Watchdog::arm(&s, deadline)?;
    clock.set(NOW, 60);
    let mut byte = [0; 1]; assert_eq!(r.read(&mut byte).map_err(|_| Error::Transport)?, 0);
    drop(watch); Ok(())
}
#[test]
fn signed_readiness_has_distinct_domains_and_recipient_checks() -> Result<(), Error> {
    let f = Fixture::new()?; let r = f.request()?;
    let good = Envelope::signed(&r, Kind::ReadyB, &f.contexts[1].inner.key, BankId::C, [0; 32], &[8; 32])?;
    good.verify(&r, &f.contexts[2].inner.trust, Kind::ReadyB, BankId::B, BankId::C)?;
    assert!(good.verify(&r, &f.contexts[2].inner.trust, Kind::ReadyB, BankId::B, BankId::A).is_err());
    assert!(good.verify(&r, &f.contexts[2].inner.trust, Kind::ReadyC, BankId::B, BankId::C).is_err());
    let mut bytes = good.encode()?; let n = bytes.len(); bytes[n-1] ^= 1;
    let changed = Envelope::decode(&bytes)?;
    assert!(matches!(changed.verify(&r, &f.contexts[2].inner.trust, Kind::ReadyB, BankId::B, BankId::C), Err(Error::Signature)));
    Ok(())
}
#[test]
fn peer_close_burns_reservation_without_evidence_access() -> Result<(), Error> {
    let f = Fixture::new()?; let r = f.request()?;
    let b = BankBSession::admit(&f.contexts[1], &r)?;
    let (s, peer) = UnixStream::pair().map_err(|_| Error::Transport)?; drop(peer);
    assert!(b.contribute(s, |_| panic!("evidence accessed before readiness")).is_err());
    assert!(matches!(BankBSession::admit(&f.contexts[1], &r), Err(Error::Replay))); Ok(())
}
#[test]
fn evidence_failure_returns_no_deliveries_and_does_not_retry() -> Result<(), Error> {
    let f = Fixture::new()?; let request = f.request()?;
    let b = BankBSession::admit(&f.contexts[1], &request)?;
    let c = BankCSession::admit(&f.contexts[2], &request)?;
    let (sb, sc) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let worker = thread::spawn(move || b.contribute(sb, |_| Err(Error::Unauthorized)));
    let cr = c.contribute(sc, |_| Ok(EvidenceBit::new(false)));
    let br = worker.join().map_err(|_| Error::Computation)?;
    assert!(matches!(br, Err(Error::Unauthorized))); assert!(cr.is_err());
    assert!(matches!(BankBSession::admit(&f.contexts[1], &request), Err(Error::Replay)));
    assert!(matches!(BankCSession::admit(&f.contexts[2], &request), Err(Error::Replay))); Ok(())
}
#[test]
fn expiry_after_readiness_prevents_ot_and_delivery() -> Result<(), Error> {
    let f = Fixture::new()?; let request = f.request()?;
    let b = BankBSession::admit(&f.contexts[1], &request)?;
    let c = BankCSession::admit(&f.contexts[2], &request)?;
    let (sb, sc) = UnixStream::pair().map_err(|_| Error::Transport)?;
    let clock = f.clock.clone();
    let worker = thread::spawn(move || b.contribute(sb, |_| {
        clock.set(NOW + 60, 60); Ok(EvidenceBit::new(false))
    }));
    let cr = c.contribute(sc, |_| Ok(EvidenceBit::new(false)));
    let br = worker.join().map_err(|_| Error::Computation)?;
    assert!(br.is_err()); assert!(cr.is_err()); Ok(())
}
