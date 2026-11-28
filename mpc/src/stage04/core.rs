//! Stage 04 synthetic-only regression fixtures. Parent R2 tests remain unchanged.
use super::*;
use crate::clock::Deadline;
use std::{io::Read, sync::atomic::{AtomicUsize, Ordering}, path::Path};

fn category<T>(r: Result<T, Error>, expected: Error) { match r {Err(e)=>assert_eq!(e,expected,"unexpected rejection category"),Ok(_)=>panic!("negative operation unexpectedly succeeded")} }
fn admit(f: &Fixture, i: usize, req: &SignedRequest) -> Result<(), Error> {
    match i { 0 => BankASession::start(&f.contexts[0], req.manifest().clone()).map(|_| ()),
        1 => BankBSession::admit(&f.contexts[1], req).map(|_| ()),
        _ => BankCSession::admit(&f.contexts[2], req).map(|_| ()) }
}
fn qcount(path: &Path) -> usize { fs::read_dir(path).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("q-")).count() }
// tempfile 3.10.1 tempdirs are containers, not the production private-custody API.
// Create a dedicated directory with the SAME strict constructor used by R2.
fn save_fixture_key(key: &InstitutionKey, parent: &Path) -> Result<std::path::PathBuf, Error> {
    use std::os::unix::fs::MetadataExt;
    let path = parent.join("custody");
    crate::store::PrivateDir::create(&path)?;
    let metadata = fs::symlink_metadata(&path).map_err(|_| Error::Storage)?;
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(metadata.mode() & 0o7777, 0o700, "fixture custody directory mode");
    key.save_private(&path)?;
    let metadata = fs::symlink_metadata(path.join("signing.key")).map_err(|_| Error::Storage)?;
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(metadata.mode() & 0o7777, 0o600, "fixture key file mode");
    assert_eq!(metadata.nlink(), 1);
    Ok(path)
}

#[test]
fn stage04_e03_private_custody_fixture_modes() -> Result<(), Error> {
    let directory = tempfile::tempdir().map_err(|_| Error::Storage)?;
    let initial = fs::symlink_metadata(directory.path()).map_err(|_| Error::Storage)?;
    // Public metadata only: records the actual native mode, not an inferred umask.
    eprintln!("CASE E03 tempfile_mode={:o}", initial.permissions().mode() & 0o7777);
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).map_err(|_| Error::Storage)?;
    let key = InstitutionKey::generate(BankId::A)?;
    category(key.save_private(directory.path()), Error::Permissions);
    assert!(!directory.path().join("signing.key").exists());
    let path = save_fixture_key(&key, directory.path())?;
    let loaded = InstitutionKey::load_private(&path, BankId::A)?;
    assert!(loaded.public_identity().key_id() == key.public_identity().key_id());
    eprintln!("CASE E03 directory_mode=700 file_mode=600");
    Ok(())
}
fn reload(f: &Fixture, i: usize, trust: TrustStore, policy: Policy, clock: Arc<dyn Clock>) -> Result<BankContext, Error> {
    let d = tempfile::tempdir().map_err(|_| Error::Storage)?;
    let path = save_fixture_key(&f.contexts[i].inner.key, d.path())?;
    BankContext::new(InstitutionKey::load_private(&path, [BankId::A,BankId::B,BankId::C][i])?, trust, policy,
        QueryLedger::open(&f.paths[i], [BankId::A,BankId::B,BankId::C][i])?, clock)
}
fn identities(f: &Fixture) -> [PinnedIdentity;3] { std::array::from_fn(|i| f.contexts[i].inner.key.public_identity()) }
fn flow_m(f: &Fixture, m: ManifestV1) -> Result<(BankASession,SignedMaskDelivery,SignedMaskedDelivery),Error> {
    let (a,req)=BankASession::start(&f.contexts[0],m)?;
    let b=BankBSession::admit(&f.contexts[1],&req)?; let c=BankCSession::admit(&f.contexts[2],&req)?;
    let (sb,sc)=UnixStream::pair().map_err(|_|Error::Transport)?; let (tx,rx)=crate::ot::dummy::pair();
    let worker=thread::spawn(move||support::dummy_b(b,sb,false,tx));
    let cr=support::dummy_c(c,sc,true,rx); let br=worker.join().map_err(|_|Error::Computation)?;
    Ok((a,br?,cr?))
}
fn finish(mut a: BankASession,b: SignedMaskDelivery,c:SignedMaskedDelivery)->Result<(),Error>{
    a.accept_mask(b)?;a.accept_masked(c)?;assert!(a.reconstruct()?.is_corroborated());category(a.reconstruct(),Error::AlreadyCompleted);Ok(())
}
fn replay(f:&Fixture,i:usize)->Result<(),Error>{
    let trust=f.contexts[i].inner.trust.clone(); let policy=f.contexts[i].inner.policy.clone();
    let ctx=reload(f,i,trust,policy,f.clock.clone())?;
    for changed in [false,true]{let mut m=f.manifest.clone();if changed{m.nonce[0]^=1;}
        let r=SignedRequest::sign(m,&f.contexts[0].inner.key)?;
        match i{0=>category(BankASession::start(&ctx,r.manifest().clone()),Error::Replay),1=>category(BankBSession::admit(&ctx,&r),Error::Replay),_=>category(BankCSession::admit(&ctx,&r),Error::Replay)}
    }Ok(())
}

#[test] fn stage04_a01_identity_nonconsumption()->Result<(),Error>{
    for i in [1,2]{for mutation in 0..8{eprintln!("CASE A01 bank={i} mutation={mutation}");let f=Fixture::new()?;let good=f.request()?;let mut bad=good.clone();
        let expected=if mutation==0{bad.signature[0]^=1;Error::Signature}else if mutation==1{
            bad=SignedRequest::sign(f.manifest.clone(),&InstitutionKey::generate(BankId::A)?)?;Error::Signature
        }else if mutation<5{let mut ids=identities(&f);ids[mutation-2].enabled=false;
            let trust=TrustStore::new(ids)?;let ctx=reload(&f,i,trust,f.contexts[i].inner.policy.clone(),f.clock.clone())?;
            if i==1{category(BankBSession::admit(&ctx,&bad),Error::Identity)}else{category(BankCSession::admit(&ctx,&bad),Error::Identity)}
            assert_eq!(qcount(&f.paths[i]),0);admit(&f,i,&good)?;continue;
        }else{match mutation{5=>bad.manifest.requester_key[0]^=1,6=>bad.manifest.contributors[0].key_id[0]^=1,_=>bad.manifest.contributors[1].key_id[0]^=1};Error::Identity};
        category(admit(&f,i,&bad),expected);assert_eq!(qcount(&f.paths[i]),0);admit(&f,i,&good)?;
    }}Ok(())
}
#[test] fn stage04_a02_authorization_nonconsumption()->Result<(),Error>{
    for i in [1,2]{for change in 0..11{eprintln!("CASE A02 bank={i} mutation={change}");let f=Fixture::new()?;let mut m=f.manifest.clone();
        match change{0=>m.purpose="other".into(),1=>m.risk_basis="other".into(),2=>m.authoriser="other".into(),3=>m.entity[0]^=1,
        4=>m.entity_namespace="other".into(),5=>m.partnership="other".into(),6=>m.policy_profile="other".into(),7=>m.indicator="other".into(),
        8=>m.function="COUNT".into(),9=>m.function_version=2,_=>{m.window_start=0;m.window_end=86400;}}
        let r=SignedRequest::sign(m,&f.contexts[0].inner.key)?;r.verify(&f.contexts[i].inner.trust)?;
        category(admit(&f,i,&r),Error::Unauthorized);assert_eq!(qcount(&f.paths[i]),0);admit(&f,i,&f.request()?)?;
    }}Ok(())
}
#[test] fn stage04_a03_asymmetric_policy()->Result<(),Error>{
    for denied in [1,2]{for variant in 0..3{eprintln!("CASE A03 bank={denied} mutation={variant}");let f=Fixture::new()?;let (mut a,r)=BankASession::start(&f.contexts[0],f.manifest.clone())?;
        let mut policy=f.contexts[denied].inner.policy.clone();match variant{0=>policy.grants.clear(),1=>policy.grants[0].valid_until=NOW,_=>policy.grants[0].scope.entity[0]^=1};
        let ctx=reload(&f,denied,f.contexts[denied].inner.trust.clone(),policy,f.clock.clone())?;
        if denied==1{category(BankBSession::admit(&ctx,&r),Error::Unauthorized)}else{category(BankCSession::admit(&ctx,&r),Error::Unauthorized)}
        assert_eq!(qcount(&f.paths[denied]),0);admit(&f,3-denied,&r)?;category(a.reconstruct(),Error::MissingShare);replay(&f,3-denied)?;
        admit(&f,denied,&r)?;
    }}Ok(())
}
#[test] fn stage04_a04_structure_wire_and_local_roles()->Result<(),Error>{
    let f=Fixture::new()?;let bytes=f.manifest.encode()?;
    // Derive contributor offsets by walking the length-prefixed identifiers.
    let mut pos=6;for _ in 0..2{let n=u16::from_be_bytes([bytes[pos],bytes[pos+1]]) as usize;pos+=2+n;}
    let requester=pos;let count=pos+33;let b=count+1;let c=b+34;
    for (offset,value,expected) in [(0,255,Error::Context),(3,4,Error::Context),(5,2,Error::Context),(requester,2,Error::Context),
        (requester,255,Error::Identity),(count,1,Error::Context),(count,3,Error::Context),(b,1,Error::Context),(b+1,3,Error::Context),(c,2,Error::Context)]{
        let mut bad=bytes.clone();bad[offset]=value;category(ManifestV1::decode(&bad),expected);
    }
    let r=f.request()?;category(BankBSession::admit(&f.contexts[2],&r),Error::WrongRole);category(BankCSession::admit(&f.contexts[1],&r),Error::WrongRole);
    category(BankASession::start(&f.contexts[1],f.manifest.clone()),Error::WrongRole);
    for p in &f.paths{assert_eq!(qcount(p),0);}Ok(())
}
#[test] fn stage04_a05_all_bank_semantic_replay()->Result<(),Error>{
    for i in 0..3{let f=Fixture::new()?;admit(&f,i,&f.request()?)?;replay(&f,i)?;
        for variant in 0..4{let mut m=f.manifest.clone();m.nonce[0]^=1;match variant{0=>{m.issued_at+=1;m.expires_at+=1;},1=>m.purpose="other".into(),2=>m.risk_basis="other".into(),_=>m.authoriser="other".into()}
            let mut p=f.contexts[i].inner.policy.clone();p.grants.push(AuthorizationGrant{scope:QueryScope::of(&m),valid_from:NOW,valid_until:NOW+600});
            f.clock.set(NOW+1,1);let ctx=reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?;
            let r=SignedRequest::sign(m,&f.contexts[0].inner.key)?;match i{0=>category(BankASession::start(&ctx,r.manifest().clone()),Error::Replay),1=>category(BankBSession::admit(&ctx,&r),Error::Replay),_=>category(BankCSession::admit(&ctx,&r),Error::Replay)}
        }
    }Ok(())
}
#[test] fn stage04_a06_distinct_scope_success()->Result<(),Error>{
    let f=Fixture::new()?;let mut contexts=Vec::new();let mut next=f.manifest.clone();next.entity[0]^=1;
    for i in 0..3{let mut p=f.contexts[i].inner.policy.clone();p.grants.push(AuthorizationGrant{scope:QueryScope::of(&next),valid_from:NOW,valid_until:NOW+600});
        contexts.push(reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?);}
    let mut f=f;f.contexts=contexts.try_into().map_err(|_|Error::Context)?;
    let (a,b,c)=flow_m(&f,f.manifest.clone())?;finish(a,b,c)?;let (a,b,c)=flow_m(&f,next.clone())?;finish(a,b,c)?;
    assert_ne!(next.query_key()?,f.manifest.query_key()?);for i in 0..3{assert_eq!(qcount(&f.paths[i]),2);}replay(&f,0)?;Ok(())
}
#[test] fn stage04_a07_domains_and_trust_codec()->Result<(),Error>{
    let f=Fixture::new()?;let req=f.request()?;
    for (kind,i,to,n) in [(Kind::ReadyB,1,BankId::C,32),(Kind::ReadyC,2,BankId::B,64),(Kind::Mask,1,BankId::A,1),(Kind::Masked,2,BankId::A,1)]{
        let mut e=Envelope::signed(&req,kind,&f.contexts[i].inner.key,to,[0;32],&vec![0;n])?;
        e.verify(&req,&f.contexts[i].inner.trust,kind,[BankId::A,BankId::B,BankId::C][i],to)?;
        category(e.verify(&req,&f.contexts[i].inner.trust,kind,[BankId::A,BankId::B,BankId::C][i],if to==BankId::A{BankId::B}else{BankId::A}),Error::Context);
        category(e.verify(&req,&f.contexts[i].inner.trust,if kind==Kind::ReadyB{Kind::ReadyC}else{Kind::ReadyB},[BankId::A,BankId::B,BankId::C][i],to),Error::Context);
        e.signature=f.contexts[i].inner.key.sign_for_test(b"wrong-domain",&e.body_for_test()?);
        category(e.verify(&req,&f.contexts[i].inner.trust,kind,[BankId::A,BankId::B,BankId::C][i],to),Error::Signature);
    }
    let bytes=f.contexts[0].inner.trust.encode();for i in 0..bytes.len(){category(TrustStore::decode(&bytes[..i]),Error::Encoding);}
    let mut bad=bytes.clone();bad[4]=2;category(TrustStore::decode(&bad),Error::Encoding);
    let mut order=identities(&f);order.swap(0,1);category(TrustStore::new(order),Error::Identity);
    let mut extra=bytes.clone();extra.push(0);category(TrustStore::decode(&extra),Error::Encoding);
    let malformed=(0..=255).map(|v|[v;32]).find(|v|ed25519_dalek::VerifyingKey::from_bytes(v).is_err()).expect("malformed-key fixture");
    let mut malformed_ids=identities(&f);malformed_ids[0].public_key=malformed;category(TrustStore::new(malformed_ids),Error::Identity);
    let mut ids=identities(&f);ids[1].public_key=ids[0].public_key;category(TrustStore::new(ids),Error::Identity);
    for weak in [[0;32],{let mut v=[0;32];v[0]=1;v}]{let mut ids=identities(&f);ids[0].public_key=weak;category(TrustStore::new(ids),Error::Identity);}
    Ok(())
}

#[test] fn stage04_b01_same_keys_cross_session()->Result<(),Error>{
    for c_first in [false,true]{let f=Fixture::new()?;let mut m=f.manifest.clone();m.entity[0]^=1;
        let mut cs=Vec::new();for i in 0..3{let mut p=f.contexts[i].inner.policy.clone();p.grants.push(AuthorizationGrant{scope:QueryScope::of(&m),valid_from:NOW,valid_until:NOW+600});cs.push(reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?);}
        let mut f=f;f.contexts=cs.try_into().map_err(|_|Error::Context)?;
        let (mut a,b,c)=flow_m(&f,f.manifest.clone())?;let (_,xb,xc)=flow_m(&f,m)?;let late_b=support::duplicate_b(&xb)?;let late_c=support::duplicate_c(&xc)?;
        category(a.accept_mask(xb),Error::Context);category(a.accept_masked(xc),Error::Context);
        if c_first{a.accept_masked(c)?;category(a.accept_mask(late_b),Error::Context);a.accept_mask(b)?;}else{a.accept_mask(b)?;category(a.accept_masked(late_c),Error::Context);a.accept_masked(c)?;}assert!(a.reconstruct()?.is_corroborated());
    }Ok(())
}
#[test] fn stage04_b02_execution_pair_symmetry()->Result<(),Error>{
    for b_first in [false,true]{let f=Fixture::new()?;let (mut a,mut b,mut c)=f.flow(false,true,false)?;
        let good_b=support::duplicate_b(&b)?;let good_c=support::duplicate_c(&c)?;
        if b_first{a.accept_mask(b)?;support::rebind_c(&mut c,&f.request()?,&f.contexts[1],&f.contexts[2])?;category(a.accept_masked(c),Error::Context);a.accept_masked(good_c)?;}
        else{a.accept_masked(c)?;support::rebind_b(&mut b,&f.request()?,&f.contexts[1],&f.contexts[2])?;category(a.accept_mask(b),Error::Context);a.accept_mask(good_b)?;}
        assert!(a.reconstruct()?.is_corroborated());
    }Ok(())
}
#[test] fn stage04_b03_b04_authenticated_mutations()->Result<(),Error>{
    for owner_c in [false,true]{for variant in 0..7{for resign in [false,true]{if resign && (variant==0||variant==6){continue;}eprintln!("CASE B04 owner_c={} variant={variant} resign={}",usize::from(owner_c),usize::from(resign));
        let f=Fixture::new()?;let (mut a,mut b,mut c)=f.flow(false,true,false)?;let gb=support::duplicate_b(&b)?;let gc=support::duplicate_c(&c)?;
        let expected=if variant==2||variant==3||(variant==1&&resign){Error::Context}else if resign{Error::Encoding}else{Error::Signature};
        if owner_c{support::mutate_c(&mut c,&f.contexts[2],variant,resign)?;a.accept_mask(b)?;category(a.accept_masked(c),expected);a.accept_masked(gc)?;}
        else{support::mutate_b(&mut b,&f.contexts[1],variant,resign)?;a.accept_masked(c)?;category(a.accept_mask(b),expected);a.accept_mask(gb)?;}
        assert!(a.reconstruct()?.is_corroborated());
    }}}Ok(())
}

#[test] fn stage04_b02_mixed_readiness_components()->Result<(),Error>{
    for swap_b in [false,true]{let f=Fixture::new()?;let (mut a,b,mut c)=f.flow(false,true,false)?;let good=support::duplicate_c(&c)?;
    support::mixed_readiness(&mut c,&f.request()?,&f.contexts[1],&f.contexts[2],swap_b)?;a.accept_mask(b)?;category(a.accept_masked(c),Error::Context);a.accept_masked(good)?;assert!(a.reconstruct()?.is_corroborated());}Ok(())
}

#[test] fn stage04_a06_closed_day_positive()->Result<(),Error>{
    let mut f=Fixture::new()?;let mut prior=f.manifest.clone();prior.window_start=0;prior.window_end=86400;let mut contexts=Vec::new();
    for i in 0..3{let mut p=f.contexts[i].inner.policy.clone();p.grants.push(AuthorizationGrant{scope:QueryScope::of(&prior),valid_from:NOW,valid_until:NOW+600});contexts.push(reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?);}
    f.contexts=contexts.try_into().map_err(|_|Error::Context)?;let (a,b,c)=flow_m(&f,f.manifest.clone())?;finish(a,b,c)?;let (a,b,c)=flow_m(&f,prior)?;finish(a,b,c)?;for p in &f.paths{assert_eq!(qcount(p),2);}Ok(())
}
#[test] fn stage04_b05_duplicate_symmetry()->Result<(),Error>{
    for first_b in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let db=support::duplicate_b(&b)?;let dc=support::duplicate_c(&c)?;
        category(a.reconstruct(),Error::MissingShare);if first_b{a.accept_mask(b)?;category(a.accept_mask(db),Error::DuplicateShare);category(a.reconstruct(),Error::MissingShare);a.accept_masked(c)?;category(a.accept_masked(dc),Error::DuplicateShare);}
        else{a.accept_masked(c)?;category(a.accept_masked(dc),Error::DuplicateShare);category(a.reconstruct(),Error::MissingShare);a.accept_mask(b)?;category(a.accept_mask(db),Error::DuplicateShare);}
        assert!(a.reconstruct()?.is_corroborated());category(a.reconstruct(),Error::AlreadyCompleted);replay(&f,0)?;
    }Ok(())
}
#[test] fn stage04_b06_codec_layers()->Result<(),Error>{
    let f=Fixture::new()?;let (_,b,c)=f.flow(false,true,false)?;
    let (rb,rc)=support::readiness(&b);let (eb,ec)=support::envelopes(&b,&c)?;let packet=support::raw(&b)?;let pc=support::raw_c(&c)?;
    let req=f.request()?.encode()?;let manifest=f.manifest.encode()?;let trust=f.contexts[0].inner.trust.encode();
    for (bytes,decode) in [(&manifest[..],ManifestV1::decode as fn(&[u8])->Result<ManifestV1,Error>)]{for n in 0..bytes.len(){assert!(decode(&bytes[..n]).is_err());}}
    for bytes in [&rb[..],&rc[..],&eb[..],&ec[..]]{for n in 0..bytes.len(){assert!(Envelope::decode(&bytes[..n]).is_err());}let mut extra=bytes.to_vec();extra.push(0);category(Envelope::decode(&extra),Error::Encoding);}
    for bytes in [&packet[..],&pc[..]]{for n in 0..bytes.len(){assert!(support::decode_packet(&bytes[..n]).is_err());}let mut extra=bytes.to_vec();extra.push(0);category(support::decode_packet(&extra),Error::Encoding);
        for size in [0,2049,u16::MAX]{let mut bad=bytes.to_vec();bad[..2].copy_from_slice(&(size as u16).to_be_bytes());assert!(support::decode_packet(&bad).is_err());}}
    for n in 0..req.len(){assert!(SignedRequest::decode(&req[..n]).is_err());}for n in 0..trust.len(){assert!(TrustStore::decode(&trust[..n]).is_err());}
    for n in [4097,16385]{category(ManifestV1::decode(&vec![0;n]),Error::Encoding);}category(SignedRequest::decode(&vec![0;4165]),Error::Encoding);category(Envelope::decode(&vec![0;2049]),Error::Encoding);
    for n in [0,1,64,65]{let mut m=f.manifest.clone();m.purpose="x".repeat(n);if n==1||n==64{let bytes=m.encode()?;assert_eq!(ManifestV1::decode(&bytes)?,m);}else{category(m.encode(),Error::Encoding);}}
    support::decode_packet(&packet)?;support::decode_packet(&pc)?;Ok(())
}
#[test] fn stage04_b08_packet_rejection_all_slots()->Result<(),Error>{
    for slots in 0..4{for bad_kind in 0..4{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let mut bad=support::duplicate_b(&b)?;
        let good_b=support::duplicate_b(&b)?;let good_c=support::duplicate_c(&c)?;
        if slots&1!=0{a.accept_mask(b)?;}if slots&2!=0{a.accept_masked(c)?;}let before=support::occupancy(&a);
        let (mut tx,mut rx)=UnixStream::pair().map_err(|_|Error::Transport)?;
        let expected=match bad_kind{0=>{support::alter_b(&mut bad,5);bad.send_to(&mut tx)?;Error::Signature},1=>{crate::transport::send(&mut tx,&[0])?;Error::Encoding},2=>{tx.write_all(&16385u32.to_be_bytes()).map_err(|_|Error::Transport)?;Error::Encoding},_=>{crate::transport::send(&mut tx,&support::readiness_packet(&good_b)?)?;Error::Context}};
        drop(tx);category(a.receive_from(&mut rx),expected);assert_eq!(support::occupancy(&a),before);
        if slots&1==0{a.accept_mask(good_b)?;}if slots&2==0{a.accept_masked(good_c)?;}assert!(a.reconstruct()?.is_corroborated());
    }}Ok(())
}

#[path="time_transport.rs"] mod time_transport;
#[path="persistence.rs"] mod persistence;

#[test] fn stage04_d07_serialized_interleaved_success()->Result<(),Error>{
    let mut f=Fixture::new()?;let mut contexts=Vec::new();
    for i in 0..3{let mut p=f.contexts[i].inner.policy.clone();for id in 0..4{let mut m=f.manifest.clone();m.entity=[id;32];p.grants.push(AuthorizationGrant{scope:QueryScope::of(&m),valid_from:NOW,valid_until:NOW+600});}
        contexts.push(reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?);}
    f.contexts=contexts.try_into().map_err(|_|Error::Context)?;
    let mut sessions=Vec::new();for id in 0..4{let mut m=f.manifest.clone();m.entity=[id;32];sessions.push(flow_m(&f,m)?);}
    let mut held=Vec::new();for (mut a,b,c) in sessions{a.accept_masked(c)?;held.push((a,b));}
    for (mut a,b) in held.into_iter().rev(){a.accept_mask(b)?;assert!(a.reconstruct()?.is_corroborated());category(a.reconstruct(),Error::AlreadyCompleted);}
    for i in 0..3{assert_eq!(qcount(&f.paths[i]),4);}Ok(())
}
#[test] fn stage04_e02_error_and_ledger_artifacts()->Result<(),Error>{
    let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;
    let raw_b=support::raw(&b)?;let raw_c=support::raw_c(&c)?;
    a.accept_mask(b)?;a.accept_masked(c)?;assert!(a.reconstruct()?.is_corroborated());
    let err=Error::transport_io(crate::error::TransportOperation::ReadFrameBody,std::io::Error::new(std::io::ErrorKind::Other,"SENSITIVE_UPSTREAM_SENTINEL"));
    assert!(!format!("{err:?} {err}").contains("SENSITIVE_UPSTREAM_SENTINEL"));
    for e in [Error::Encoding,Error::Identity,Error::Signature,Error::Unauthorized,Error::Context,Error::Expired,Error::Clock,Error::Replay,Error::DuplicateShare,Error::MissingShare,Error::AlreadyCompleted,Error::Storage,Error::CorruptState,Error::Permissions,Error::Entropy,Error::Transport,Error::Computation,Error::WrongRole,err]{assert!(format!("{e}").starts_with("Stage 03 "));assert!(!format!("{e:?}").contains("SENSITIVE_UPSTREAM_SENTINEL"));}
    for e in [CollabError::EntropyUnavailable,CollabError::Io{operation:"fixed-operation",kind:std::io::ErrorKind::Other},CollabError::OtBackend{role:Role::BankB,operation:"initialization"},CollabError::InvalidOutputCount{expected:1,actual:2},CollabError::InvalidBitEncoding,CollabError::EndpointAlreadyUsed,CollabError::DummyPeerDisconnected,CollabError::DummyReceiveTimeout,CollabError::SenderThreadPanicked]{assert!(!format!("{e:?} {e}").contains("SENSITIVE_UPSTREAM_SENTINEL"));assert_eq!(Error::from(e),Error::Computation);}
    let mut seeds=Vec::new();for ctx in &f.contexts{let dir=tempfile::tempdir().map_err(|_|Error::Storage)?;let path=save_fixture_key(&ctx.inner.key,dir.path())?;seeds.push(zeroize::Zeroizing::new(fs::read(path.join("signing.key")).map_err(|_|Error::Storage)?));}
    for i in 0..3{for entry in fs::read_dir(&f.paths[i]).map_err(|_|Error::Storage)?{let e=entry.map_err(|_|Error::Storage)?;let name=e.file_name().into_string().map_err(|_|Error::Storage)?;
        let bytes=fs::read(e.path()).map_err(|_|Error::Storage)?;
        if name=="LEDGER"{assert!(bytes==[b'S',b'0',b'3',1,[BankId::A,BankId::B,BankId::C][i] as u8]);}
        else{let mut expected=vec![b'S',b'0',b'3',1,[BankId::A,BankId::B,BankId::C][i] as u8];expected.extend_from_slice(&f.manifest.query_key()?);expected.extend_from_slice(&f.manifest.session_id()?);assert!(bytes==expected,"ledger contains unexpected content");}
        for raw in [&raw_b[..],&raw_c[..]]{let signature=&raw[raw.len()-64..];assert!(!bytes.windows(signature.len()).any(|w|w==signature));let hash=crate::codec::hash(b"",&[raw]);assert!(!bytes.windows(32).any(|w|w==hash));}
        for seed in &seeds{assert!(!bytes.windows(32).any(|w|w==&seed[4..]));}
    }}Ok(())
}

fn public_record_prefixes(f:&Fixture)->Result<(),Error>{
    for i in 0..3{for entry in fs::read_dir(&f.paths[i]).map_err(|_|Error::Storage)?{let e=entry.map_err(|_|Error::Storage)?;let name=e.file_name().into_string().map_err(|_|Error::Storage)?;let bytes=fs::read(e.path()).map_err(|_|Error::Storage)?;
        let mut expected=vec![b'S',b'0',b'3',1,[BankId::A,BankId::B,BankId::C][i] as u8];if name!="LEDGER"{assert!(name.starts_with("q-")||name.starts_with("r-"));expected.extend_from_slice(&f.manifest.query_key()?);expected.extend_from_slice(&f.manifest.session_id()?);}assert!(bytes.len()<=expected.len()&&bytes.as_slice()==&expected[..bytes.len()],"failure artifact differs from public record prefix");
    }}Ok(())
}

#[test] fn stage04_a05_rotated_keys_all_banks()->Result<(),Error>{
    for i in 0..3{let f=Fixture::new()?;admit(&f,i,&f.request()?)?;
        let mut keys=vec![InstitutionKey::generate(BankId::A)?,InstitutionKey::generate(BankId::B)?,InstitutionKey::generate(BankId::C)?];
        let trust=TrustStore::new(std::array::from_fn(|n|keys[n].public_identity()))?;
        let m=ManifestV1::new(QueryScope::of(&f.manifest),&trust,NOW,60)?;
        let req=SignedRequest::sign(m.clone(),&keys[0])?;let key=keys.remove(i);
        let ctx=BankContext::new(key,trust,f.contexts[i].inner.policy.clone(),QueryLedger::open(&f.paths[i],[BankId::A,BankId::B,BankId::C][i])?,f.clock.clone())?;
        assert_eq!(m.query_key()?,f.manifest.query_key()?);
        match i{0=>category(BankASession::start(&ctx,m),Error::Replay),1=>category(BankBSession::admit(&ctx,&req),Error::Replay),_=>category(BankCSession::admit(&ctx,&req),Error::Replay)}
    }Ok(())
}
#[test] fn stage04_b03_wire_field_gates()->Result<(),Error>{
    for variant in 0..16{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let raw=support::raw(&b)?;let mut wire=raw.to_vec();
        let n1=u16::from_be_bytes([wire[0],wire[1]]) as usize;let p2=2+n1;let n2=u16::from_be_bytes([wire[p2],wire[p2+1]]) as usize;let start=p2+2+n2+2;
        let payload=&wire[start..];let p=u16::from_be_bytes([payload[5],payload[6]]) as usize;let sid=7+p;let att=sid+32;let funlen=att+32;
        let nfun=u16::from_be_bytes([payload[funlen],payload[funlen+1]]) as usize;let fun=funlen+2;let version=fun+nfun;let expiry=version+2;let sender=expiry+8;let role=sender+1;let key=role+1;let recipient=key+32;let seq=recipient+1;let execution=seq+4;let len=execution+32;
        let (offset,value,expected)=match variant{0=>(1,255,Error::Context),1=>(3,255,Error::Context),2=>(sid,255,Error::Context),3=>(att,255,Error::Context),
            4=>(fun,b'X',Error::Context),5=>(version+1,2,Error::Context),6=>(expiry+7,255,Error::Context),7=>(sender,3,Error::WrongRole),8=>(role,3,Error::WrongRole),
            9=>(key,255,Error::Context),10=>(recipient,2,Error::Context),11=>(seq+3,1,Error::Context),12=>(execution,255,Error::Signature),13=>(len+1,0,Error::Encoding),14=>(len+1,2,Error::Encoding),_=>(0,4,Error::Context)};
        wire[start+offset]=if [2,3,9,12].contains(&variant){wire[start+offset]^1}else{value};let (mut tx,mut rx)=UnixStream::pair().map_err(|_|Error::Transport)?;crate::transport::send(&mut tx,&wire)?;drop(tx);
        category(a.receive_from(&mut rx),expected);assert_eq!(support::occupancy(&a),(false,false,false));a.accept_mask(b)?;a.accept_masked(c)?;assert!(a.reconstruct()?.is_corroborated());
    }Ok(())
}

#[test] fn stage04_b05_modified_signed_duplicate_preserves_value()->Result<(),Error>{
    for c_role in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let mut db=support::duplicate_b(&b)?;let mut dc=support::duplicate_c(&c)?;
        a.accept_mask(b)?;a.accept_masked(c)?;if c_role{support::mutate_c(&mut dc,&f.contexts[2],0,true)?;category(a.accept_masked(dc),Error::DuplicateShare);}else{support::mutate_b(&mut db,&f.contexts[1],0,true)?;category(a.accept_mask(db),Error::DuplicateShare);}assert!(a.reconstruct()?.is_corroborated());
    }Ok(())
}
#[test] fn stage04_a04_context_identity_and_a05_completed_replay()->Result<(),Error>{
    let f=Fixture::new()?;let d=tempfile::tempdir().map_err(|_|Error::Storage)?;let path=save_fixture_key(&f.contexts[0].inner.key,d.path())?;
    category(BankContext::new(InstitutionKey::load_private(&path,BankId::A)?,f.contexts[0].inner.trust.clone(),f.contexts[0].inner.policy.clone(),QueryLedger::open(&f.paths[1],BankId::B)?,f.clock.clone()),Error::Identity);
    category(BankContext::new(InstitutionKey::generate(BankId::A)?,f.contexts[0].inner.trust.clone(),f.contexts[0].inner.policy.clone(),QueryLedger::open(&f.paths[0],BankId::A)?,f.clock.clone()),Error::Identity);
    let mut m=f.manifest.clone();m.function_version+=1;assert_ne!(m.query_key()?,f.manifest.query_key()?);m=f.manifest.clone();m.function="COUNT".into();assert_ne!(m.query_key()?,f.manifest.query_key()?);
    let (a,b,c)=f.flow(false,true,false)?;finish(a,b,c)?;for i in 0..3{replay(&f,i)?;}Ok(())
}
