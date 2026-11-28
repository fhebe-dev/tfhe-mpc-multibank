use super::*;
use std::os::unix::fs::{symlink, DirBuilderExt};

#[test] fn stage04_d04_record_corruption()->Result<(),Error>{
    for variant in 0..12{eprintln!("CASE D04 variant={variant}");let f=Fixture::new()?;admit(&f,1,&f.request()?)?;let q=f.paths[1].join(format!("q-{}",hex(&f.manifest.query_key()?)));
        match variant{0=>fs::write(&q,[]),1=>fs::write(&q,b"short"),2=>{let mut bytes=fs::read(&q).unwrap();bytes.push(0);fs::write(&q,bytes)},
        3=>{let mut bytes=fs::read(&q).unwrap();bytes[4]=BankId::C as u8;fs::write(&q,bytes)},4=>{let mut bytes=fs::read(&q).unwrap();bytes[5]^=1;fs::write(&q,bytes)},
        5=>fs::write(f.paths[1].join("unexpected"),[]),6=>fs::write(f.paths[1].join(".DS_Store"),[]),7=>fs::write(f.paths[1].join("LEDGER"),[0;5]),
        8=>fs::write(f.paths[1].join("LEDGER"),[]),9=>fs::write(f.paths[1].join(format!("r-{}",hex(&f.manifest.query_key()?))),fs::read(&q).unwrap()),
        10=>fs::rename(&q,f.paths[1].join(format!("q-{}","Z".repeat(64)))),_=>fs::write(f.paths[1].join("editor.swp"),[])}.map_err(|_|Error::Storage)?;
        if variant==9{ // isolate forbidden contributor r-record, not a new-file mode error
            let r=f.paths[1].join(format!("r-{}",hex(&f.manifest.query_key()?)));
            fs::set_permissions(&r,fs::Permissions::from_mode(0o600)).map_err(|_|Error::Storage)?;
        }
        category(QueryLedger::open(&f.paths[1],BankId::B),Error::CorruptState);assert!(q.exists()||variant==10);
    }
    for orphan in [true,false]{eprintln!("CASE D04 orphan={}",usize::from(orphan));let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;a.accept_mask(b)?;a.accept_masked(c)?;a.reconstruct()?;
        let q=f.paths[0].join(format!("q-{}",hex(&f.manifest.query_key()?)));let r=f.paths[0].join(format!("r-{}",hex(&f.manifest.query_key()?)));
        QueryLedger::open(&f.paths[0],BankId::A)?; // positive before deliberate corruption
        if orphan{fs::remove_file(&q).map_err(|_|Error::Storage)?;}else{let mut bytes=fs::read(&r).map_err(|_|Error::Storage)?;bytes[68]^=1;fs::write(&r,bytes).map_err(|_|Error::Storage)?;}
        // R2 read_exact_file maps missing symlink_metadata to Storage; an existing
        // well-sized but inconsistent q/r pair reaches the CorruptState comparison.
        let expected=if orphan{Error::Storage}else{Error::CorruptState};
        category(QueryLedger::open(&f.paths[0],BankId::A),expected);
        category(f.contexts[0].inner.ledger.reserve(f.manifest.query_key()?,f.manifest.session_id()?),expected);
        category(a.reconstruct(),Error::AlreadyCompleted);
        assert!(r.exists());assert_eq!(q.exists(),!orphan);
    }Ok(())
}
#[test] fn stage04_d05_filesystem_contract()->Result<(),Error>{
    for mode in [0o755,0o770,0o1700]{let f=Fixture::new()?;fs::set_permissions(&f.paths[1],fs::Permissions::from_mode(mode)).map_err(|_|Error::Storage)?;category(QueryLedger::open(&f.paths[1],BankId::B),Error::Permissions);}
    for variant in 0..5{let f=Fixture::new()?;admit(&f,1,&f.request()?)?;let q=f.paths[1].join(format!("q-{}",hex(&f.manifest.query_key()?)));
        match variant{0=>fs::set_permissions(&q,fs::Permissions::from_mode(0o644)),1=>{let target=f._directory.path().join("outside");fs::copy(&q,&target).unwrap();fs::remove_file(&q).unwrap();symlink(&target,&q)},
        2=>fs::hard_link(&q,f._directory.path().join("hardlink")),3=>{fs::remove_file(&q).unwrap();fs::create_dir(&q)},_=>{let moved=f._directory.path().join("moved");fs::rename(&f.paths[1],moved).unwrap();fs::DirBuilder::new().mode(0o700).create(&f.paths[1])}}.map_err(|_|Error::Storage)?;
        if variant==4{assert_eq!(fs::symlink_metadata(&f.paths[1]).map_err(|_|Error::Storage)?.permissions().mode() & 0o7777,0o700,"replacement must reach directory-identity check");category(f.contexts[1].inner.ledger.reserve(f.manifest.query_key()?,f.manifest.session_id()?),Error::Permissions);}
        else{category(QueryLedger::open(&f.paths[1],BankId::B),Error::CorruptState);}
    }Ok(())
}
#[test] fn stage04_d04_missing_header_and_r_sizes()->Result<(),Error>{
    let f=Fixture::new()?;fs::remove_file(f.paths[1].join("LEDGER")).map_err(|_|Error::Storage)?;category(QueryLedger::open(&f.paths[1],BankId::B),Error::Storage);
    for size in [0,3,70]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;a.accept_mask(b)?;a.accept_masked(c)?;a.reconstruct()?;
        let r=f.paths[0].join(format!("r-{}",hex(&f.manifest.query_key()?)));fs::write(r,vec![0;size]).map_err(|_|Error::Storage)?;category(QueryLedger::open(&f.paths[0],BankId::A),Error::CorruptState);
    }
    let f=Fixture::new()?;fs::write(f.paths[1].join(format!("q-{}","A".repeat(64))),[]).map_err(|_|Error::Storage)?;category(QueryLedger::open(&f.paths[1],BankId::B),Error::CorruptState);Ok(())
}

#[test] fn stage04_d08_storage_operation_faults()->Result<(),Error>{
    for marker in [false,true]{for point in ["before_create","q_created","r_created","before_write","before_file_sync","after_file_sync","after_dir_sync","before_read","partial_write"]{
        if (marker&&point=="q_created")||(!marker&&point=="r_created"){continue;}
        let f=Fixture::new()?;let (mut a,_,_)=if marker{let (mut a,b,c)=f.flow(false,true,false)?;a.accept_mask(b)?;a.accept_masked(c)?;(Some(a),None::<()>,None::<()>)}else{(None,None,None)};
        let i=if marker{0}else{1};let hooks=f.contexts[i].inner.ledger.test_hooks();if point=="partial_write"{hooks.partial.store(true,Ordering::SeqCst);}
        let hits=Arc::new(AtomicUsize::new(0));let seen=hits.clone();hooks.set(move|e|{if e==point{seen.fetch_add(1,Ordering::SeqCst);Err(Error::Storage)}else{Ok(())}});
        if let Some(a)=a.as_mut(){category(a.reconstruct(),Error::Storage);assert!(support::a_terminal_and_empty(a));category(a.reconstruct(),Error::AlreadyCompleted);}
        else{category(BankBSession::admit(&f.contexts[1],&f.request()?),Error::Storage);}
        assert_eq!(hits.load(Ordering::SeqCst),1);hooks.clear();hooks.partial.store(false,Ordering::SeqCst);
        public_record_prefixes(&f)?;
        let q=f.paths[i].join(format!("q-{}",hex(&f.manifest.query_key()?)));
        if marker||q.exists(){match QueryLedger::open(&f.paths[i],[BankId::A,BankId::B][i]){Ok(l)=>category(Arc::new(l).reserve(f.manifest.query_key()?,f.manifest.session_id()?),Error::Replay),Err(e)=>assert_eq!(e,Error::CorruptState)}}
        else{assert_eq!(qcount(&f.paths[i]),0);admit(&f,i,&f.request()?)?;}
    }}Ok(())
}
#[test] fn stage04_d09_entropy_sites()->Result<(),Error>{
    let f=Fixture::new()?;f.contexts[0].inner.trust.fail_nonce.store(true,Ordering::SeqCst);
    category(ManifestV1::new(QueryScope::of(&f.manifest),&f.contexts[0].inner.trust,NOW,60),Error::Entropy);for p in &f.paths{assert_eq!(qcount(p),0);}
    f.contexts[0].inner.trust.fail_nonce.store(false,Ordering::SeqCst);ManifestV1::new(QueryScope::of(&f.manifest),&f.contexts[0].inner.trust,NOW,60)?;
    for i in [1,2]{let f=Fixture::new()?;let target=if i==1{"b_entropy"}else{"c_entropy"};let hits=Arc::new(AtomicUsize::new(0));let h=hits.clone();f.contexts[i].inner.hooks.set(move|e|{if e==target{h.fetch_add(1,Ordering::SeqCst);Err(Error::Entropy)}else{Ok(())}});
        let (_,req)=BankASession::start(&f.contexts[0],f.manifest.clone())?;let b=BankBSession::admit(&f.contexts[1],&req)?;let c=BankCSession::admit(&f.contexts[2],&req)?;let (sb,sc)=UnixStream::pair().map_err(|_|Error::Transport)?;
        let worker=thread::spawn(move||b.contribute(sb,|_|Ok(EvidenceBit::new(false))).map(|_|()));let cr=c.contribute(sc,|_|Ok(EvidenceBit::new(true))).map(|_|());let br=worker.join().map_err(|_|Error::Computation)?;
        category(if i==1{br}else{cr},Error::Entropy);assert_eq!(hits.load(Ordering::SeqCst),1);f.contexts[i].inner.hooks.clear();replay(&f,i)?;
    }Ok(())
}

// This worker is invoked ONLY by the Python supervisor, with a private temporary root.
// Its ignored status is not acceptance coverage; the supervisor must execute every case.
fn worker_fixture(root:&Path,entity:u8)->Result<Fixture,Error>{
    let mut f=Fixture::new()?;
    let keys:Vec<_>=(0..3).map(|i|InstitutionKey::load_private(root.join(format!("key{i}")),[BankId::A,BankId::B,BankId::C][i])).collect::<Result<_,_>>()?;
    let trust=TrustStore::new(std::array::from_fn(|i|keys[i].public_identity()))?;
    f.manifest=ManifestV1::new(QueryScope::of(&f.manifest),&trust,NOW,60)?;f.manifest.entity=[entity;32];f.manifest.nonce=[7;32];
    f.paths=std::array::from_fn(|i|root.join(format!("bank{i}")));
    let mut contexts=Vec::new();for (i,key) in keys.into_iter().enumerate(){let mut p=f.contexts[i].inner.policy.clone();p.grants.clear();
        for id in 0..8{let mut m=f.manifest.clone();m.entity=[id;32];p.grants.push(AuthorizationGrant{scope:QueryScope::of(&m),valid_from:NOW,valid_until:NOW+600});}
        contexts.push(BankContext::new(key,trust.clone(),p,QueryLedger::open(&f.paths[i],[BankId::A,BankId::B,BankId::C][i])?,f.clock.clone())?);}
    f.contexts=contexts.try_into().map_err(|_|Error::Context)?;Ok(f)
}
struct Control {stream:UnixStream,sequence:Arc<AtomicUsize>}
impl Control {fn try_clone(&self)->std::io::Result<Self>{Ok(Self{stream:self.stream.try_clone()?,sequence:self.sequence.clone()})}}
fn event(s:&mut Control,e:&str)->Result<(),Error>{let n=s.sequence.fetch_add(1,Ordering::SeqCst);s.stream.write_all(format!("{n}:{e}\n").as_bytes()).map_err(|_|Error::Transport)}
fn command(s:&mut Control)->Result<String,Error>{let mut v=Vec::new();loop{let mut b=[0];s.stream.read_exact(&mut b).map_err(|_|Error::Transport)?;if b[0]==b'\n'{break;}if v.len()>80{return Err(Error::Encoding);}v.push(b[0]);}String::from_utf8(v).map_err(|_|Error::Encoding)}
fn pause(s:&mut Control,e:&str)->Result<(),Error>{event(s,e)?;assert_eq!(command(s)?,"CONTINUE");Ok(())}

#[test] #[ignore = "supervisor-only worker; not a skipped core obligation"]
fn stage04_worker()->Result<(),Error>{
    let root=std::path::PathBuf::from(std::env::var("STAGE04_ROOT").expect("supervisor root"));
    let mode=std::env::var("STAGE04_MODE").expect("supervisor mode");let arg:usize=std::env::var("STAGE04_ARG").unwrap_or_else(|_|"0".into()).parse().unwrap();
    let entity:u8=std::env::var("STAGE04_ENTITY").unwrap_or_else(|_|"0".into()).parse().unwrap();
    let mut control=Control{stream:UnixStream::connect(std::env::var("STAGE04_CONTROL").expect("supervisor socket")).map_err(|_|Error::Transport)?,sequence:Arc::new(AtomicUsize::new(0))};
    if mode=="setup"{let f=Fixture::new()?;for i in 0..3{let k=root.join(format!("key{i}"));fs::create_dir(&k).map_err(|_|Error::Storage)?;fs::set_permissions(&k,fs::Permissions::from_mode(0o700)).map_err(|_|Error::Storage)?;f.contexts[i].inner.key.save_private(k)?;QueryLedger::create(root.join(format!("bank{i}")),[BankId::A,BankId::B,BankId::C][i])?;}event(&mut control,"DONE")?;return Ok(());}
    if mode=="inspect_corrupt" {category(QueryLedger::open(root.join(format!("bank{arg}")),[BankId::A,BankId::B,BankId::C][arg]),Error::CorruptState);event(&mut control,"DONE")?;return Ok(());}
    let f=worker_fixture(&root,entity)?;
    match mode.as_str(){
        "diagnostics"=>{stage04_a01_identity_nonconsumption()?;stage04_b06_codec_layers()?;stage04_e02_error_and_ledger_artifacts()?;
            use crate::ot::OtSender;let (s,p)=UnixStream::pair().map_err(|_|Error::Transport)?;let mut sender=crate::ot::swanky::SwankySender::new(s)?;drop(p);
            let error=sender.send([crate::ot::OtBit(false),crate::ot::OtBit(true)]).err().ok_or(Error::Computation)?;assert_eq!(Error::from(error),Error::Computation);event(&mut control,"DONE")?;},
        "verify"=>{for i in 0..3{if qcount(&f.paths[i])>0{replay(&f,i)?;}}event(&mut control,"DONE")?;},
        "retry_allowed"=>{assert_eq!(qcount(&f.paths[arg]),0);admit(&f,arg,&f.request()?)?;event(&mut control,"DONE")?;},
        "marker_seed"=>{BankASession::start(&f.contexts[0],f.manifest.clone())?;event(&mut control,"DONE")?;},
        "marker_race"=>{let reservation=f.contexts[0].inner.ledger.test_existing(f.manifest.query_key()?,f.manifest.session_id()?)?;
            event(&mut control,"READY")?;assert_eq!(command(&mut control)?,"GO");
            match reservation.consume_reconstruction(){Ok(())=>event(&mut control,"WIN")?,Err(Error::Replay)=>event(&mut control,"REPLAY")?,Err(Error::CorruptState) if f.contexts[0].inner.ledger.test_hooks().short_records.load(Ordering::SeqCst)>0=>event(&mut control,"SHORT")?,_=>panic!("unattributed marker-race outcome")}
        },
        "verify_race"=>{let i=arg;let nonce=std::env::var("STAGE04_NONCE").unwrap().parse::<u8>().unwrap();let mut m=f.manifest.clone();m.nonce=[nonce;32];
            let mut expected=vec![b'S',b'0',b'3',1,[BankId::A,BankId::B,BankId::C][i] as u8];expected.extend_from_slice(&m.query_key()?);expected.extend_from_slice(&m.session_id()?);
            let bytes=fs::read(f.paths[i].join(format!("q-{}",hex(&m.query_key()?)))).map_err(|_|Error::Storage)?;assert!(bytes==expected,"reservation identity mismatch");
            if std::env::var("STAGE04_MARKER").ok().as_deref()==Some("yes"){assert!(fs::read(f.paths[i].join(format!("r-{}",hex(&m.query_key()?)))).map_err(|_|Error::Storage)?==expected,"marker identity mismatch");}
            replay(&f,i)?;event(&mut control,"DONE")?;
        },
        "admission"=>{match arg{0=>{let _a=BankASession::start(&f.contexts[0],f.manifest.clone())?;pause(&mut control,"ADMITTED")?;},1=>{let _b=BankBSession::admit(&f.contexts[1],&f.request()?)?;pause(&mut control,"ADMITTED")?;},_=>{let _c=BankCSession::admit(&f.contexts[2],&f.request()?)?;pause(&mut control,"ADMITTED")?;} }},
        "slots"|"pre"|"post"=>{
            let (mut a,b,c)=flow_m(&f,f.manifest.clone())?;
            if mode=="slots"{if arg&1!=0{a.accept_mask(b)?;}if arg&2!=0{a.accept_masked(c)?;}pause(&mut control,"SLOTS_HELD")?;}
            else{a.accept_mask(b)?;a.accept_masked(c)?;
                if mode=="pre"{let mut gate=control.try_clone().map_err(|_|Error::Transport)?;f.contexts[0].inner.hooks.set(move|e|{if e=="marker_synced"{pause(&mut gate,"MARKER_SYNCED")?;}Ok(())});}
                let value=a.reconstruct()?;assert!(value.is_corroborated());
                event(&mut control,"API_RETURN_OK")?;assert_eq!(command(&mut control)?,"OBSERVED_ACK");pause(&mut control,"KILL_READY")?;
            }
        },
        "fault"=>{let point=std::env::var("STAGE04_POINT").unwrap();let marker=arg==0;let mut a=if marker{let (mut a,b,c)=flow_m(&f,f.manifest.clone())?;a.accept_mask(b)?;a.accept_masked(c)?;Some(a)}else{None};
            let hooks=f.contexts[arg].inner.ledger.test_hooks();if point=="partial_write"{hooks.partial.store(true,Ordering::SeqCst);}
            let mut gate=control.try_clone().map_err(|_|Error::Transport)?;hooks.set(move|e|{if e==point{pause(&mut gate,"FAULT_PAUSED")?;}Ok(())});
            if let Some(a)=a.as_mut(){a.reconstruct()?;}else{admit(&f,arg,&f.request()?)?;}event(&mut control,"DONE")?;
        },
        "reserve"=>{let i=arg;event(&mut control,"READY")?;assert_eq!(command(&mut control)?,"GO");
            let mut m=f.manifest.clone();m.nonce=[std::env::var("STAGE04_NONCE").unwrap().parse::<u8>().unwrap();32];
            let result=f.contexts[i].inner.ledger.reserve(m.query_key()?,m.session_id()?);
            match result{Ok(_)=>event(&mut control,"WIN")?,Err(Error::Replay)=>event(&mut control,"REPLAY")?,Err(Error::CorruptState) if f.contexts[i].inner.ledger.test_hooks().short_records.load(Ordering::SeqCst)>0=>event(&mut control,"SHORT")?,_=>panic!("unattributed reservation race outcome")}
        },
        "overlap_creator"=>{let mut gate=control.try_clone().map_err(|_|Error::Transport)?;f.contexts[arg].inner.ledger.test_hooks().set(move|e|{if e=="q_created"{pause(&mut gate,"CREATE_PAUSED")?;}Ok(())});admit(&f,arg,&f.request()?)?;event(&mut control,"DONE")?;},
        "overlap_observer"=>{event(&mut control,"READY")?;assert_eq!(command(&mut control)?,"GO");category(admit(&f,arg,&f.request()?),Error::CorruptState);assert!(f.contexts[arg].inner.ledger.test_hooks().short_records.load(Ordering::SeqCst)>0);assert_eq!(qcount(&f.paths[arg]),1);event(&mut control,"SHORT")?;},
        "r_creator"|"r_observer"=>{let (mut a,b,c)=flow_m(&f,f.manifest.clone())?;a.accept_mask(b)?;a.accept_masked(c)?;
            event(&mut control,"READY")?;assert_eq!(command(&mut control)?,"GO");
            if mode=="r_creator"{let mut gate=control.try_clone().map_err(|_|Error::Transport)?;f.contexts[0].inner.ledger.test_hooks().set(move|e|{if e=="r_created"{pause(&mut gate,"CREATE_PAUSED")?;}Ok(())});assert!(a.reconstruct()?.is_corroborated());event(&mut control,"WIN")?;}
            else{category(a.reconstruct(),Error::CorruptState);assert!(support::a_terminal_and_empty(&a));category(a.reconstruct(),Error::AlreadyCompleted);assert!(f.contexts[0].inner.ledger.test_hooks().short_records.load(Ordering::SeqCst)>0);event(&mut control,"SHORT")?;}
        },
        "verify_distinct"=>{for id in 0..4{let mut m=f.manifest.clone();m.entity=[id;32];for i in 0..3{let q=f.paths[i].join(format!("q-{}",hex(&m.query_key()?)));if q.exists(){let mut expected=vec![b'S',b'0',b'3',1,[BankId::A,BankId::B,BankId::C][i] as u8];expected.extend_from_slice(&m.query_key()?);expected.extend_from_slice(&m.session_id()?);assert!(fs::read(q).map_err(|_|Error::Storage)?==expected,"distinct record mismatch");}}}event(&mut control,"DONE")?;},
        "distinct"=>{
            for i in 0..3{let mut ack=control.try_clone().map_err(|_|Error::Transport)?;let mut count=0;f.contexts[i].inner.ledger.test_hooks().set(move|e|{if e=="after_dir_sync"{count+=1;event(&mut ack,match (i,count){(0,1)=>"ACK_A",(0,2)=>"ACK_R",(1,1)=>"ACK_B",(2,1)=>"ACK_C",_=>return Err(Error::Storage)})?;}Ok(())});}
            event(&mut control,"READY")?;assert_eq!(command(&mut control)?,"GO");let result=flow_m(&f,f.manifest.clone()).and_then(|(a,b,c)|finish(a,b,c));match result{Ok(())=>event(&mut control,"WIN")?,Err(Error::CorruptState) if f.contexts.iter().any(|c|c.inner.ledger.test_hooks().short_records.load(Ordering::SeqCst)>0)=>event(&mut control,"SHORT")?,_=>panic!("unattributed distinct-query outcome")}
        },
        _=>panic!("unknown supervisor worker mode"),
    }Ok(())
}
