use super::*;
use crate::error::TransportOperation as Op;
use std::time::Instant;

#[test] fn stage04_c01_policy_time_boundaries()->Result<(),Error>{
    for variant in 0..13{for i in [1,2]{let f=Fixture::new()?;let mut m=f.manifest.clone();let mut now=NOW;
        let expected=match variant{0=>{m.issued_at=NOW+1;Error::Expired},1=>{now=m.expires_at;Error::Expired},2=>{m.expires_at=m.issued_at;Error::Expired},
        3=>{m.expires_at=m.issued_at+601;Error::Unauthorized},4=>{m.window_start+=1;Error::Unauthorized},5=>{m.window_end-=1;Error::Unauthorized},
        6=>{m.window_start=m.window_end;Error::Unauthorized},7=>{m.window_start=172800;m.window_end=259200;Error::Unauthorized},
        8=>{m.expires_at=m.issued_at-1;Error::Expired},9=>{m.expires_at=NOW+600;Error::Context},10=>Error::Context,
        11=>{now=m.expires_at-1;Error::Context},_=>Error::Context};
        f.clock.set(now,0);let r=SignedRequest::sign(m,&f.contexts[0].inner.key)?;
        if expected==Error::Context{admit(&f,i,&r)?;}else{category(admit(&f,i,&r),expected);assert_eq!(qcount(&f.paths[i]),0);}
    }}
    let f=Fixture::new()?;category(ManifestV1::new(QueryScope::of(&f.manifest),&f.contexts[0].inner.trust,u64::MAX,1),Error::Encoding);
    for variant in 0..3{let f=Fixture::new()?;let mut p=f.contexts[1].inner.policy.clone();match variant{0=>p.grants[0].valid_from=NOW+1,1=>p.grants[0].valid_until=NOW+59,_=>p.grants[0].valid_until=NOW};
        let ctx=reload(&f,1,f.contexts[1].inner.trust.clone(),p,f.clock.clone())?;category(BankBSession::admit(&ctx,&f.request()?),Error::Unauthorized);assert_eq!(qcount(&f.paths[1]),0);
    }Ok(())
}
#[test] fn stage04_c01_exact_grant_boundary()->Result<(),Error>{
    for i in [1,2]{let f=Fixture::new()?;let mut p=f.contexts[i].inner.policy.clone();p.grants[0].valid_from=NOW;p.grants[0].valid_until=NOW+60;
        let ctx=reload(&f,i,f.contexts[i].inner.trust.clone(),p,f.clock.clone())?;if i==1{BankBSession::admit(&ctx,&f.request()?)?;}else{BankCSession::admit(&ctx,&f.request()?)?;}assert_eq!(qcount(&f.paths[i]),1);
    }Ok(())
}
struct FallibleClock(Mutex<Result<Time,Error>>);
impl Clock for FallibleClock{fn now(&self)->Result<Time,Error>{*self.0.lock().unwrap()}}
#[test] fn stage04_c02_clock_faults_and_latch()->Result<(),Error>{
    for variant in 0..6{let c=Arc::new(FallibleClock(Mutex::new(Ok(Time{unix_seconds:NOW,monotonic:Duration::from_secs(2)}))));let d=Deadline::new(c.clone(),NOW,NOW+60)?;
        *c.0.lock().unwrap()=match variant{0=>Ok(Time{unix_seconds:NOW-1,monotonic:Duration::from_secs(3)}),1=>Ok(Time{unix_seconds:NOW,monotonic:Duration::from_secs(1)}),
            2=>Ok(Time{unix_seconds:NOW+60,monotonic:Duration::from_secs(3)}),3=>Ok(Time{unix_seconds:NOW,monotonic:Duration::from_secs(62)}),_=>Err(Error::Clock)};
        category(d.check(),if variant==2||variant==3{Error::Expired}else{Error::Clock});
        *c.0.lock().unwrap()=Ok(Time{unix_seconds:NOW,monotonic:Duration::from_secs(2)});category(d.check(),Error::Expired);
    }
    let c=Arc::new(FallibleClock(Mutex::new(Ok(Time{unix_seconds:NOW,monotonic:Duration::MAX}))));category(Deadline::new(c,NOW,NOW+60),Error::Clock);
    let f=Fixture::new()?;let c=Arc::new(FallibleClock(Mutex::new(Err(Error::Clock))));let ctx=reload(&f,1,f.contexts[1].inner.trust.clone(),f.contexts[1].inner.policy.clone(),c)?;
    category(BankBSession::admit(&ctx,&f.request()?),Error::Clock);assert_eq!(qcount(&f.paths[1]),0);
    let f=Fixture::new()?;let clock=f.clock.clone();f.contexts[1].inner.hooks.set(move|event|{if event=="admitted_reserved"{clock.set(NOW+60,60);}Ok(())});
    category(BankBSession::admit(&f.contexts[1],&f.request()?),Error::Expired);assert_eq!(qcount(&f.paths[1]),1);f.contexts[1].inner.hooks.clear();f.clock.set(NOW,0);replay(&f,1)?;Ok(())
}
fn contributions(f:&Fixture)->Result<(Result<(),Error>,Result<(),Error>),Error>{
    let (_,req)=BankASession::start(&f.contexts[0],f.manifest.clone())?;let b=BankBSession::admit(&f.contexts[1],&req)?;let c=BankCSession::admit(&f.contexts[2],&req)?;
    let (sb,sc)=UnixStream::pair().map_err(|_|Error::Transport)?;let (tx,rx)=crate::ot::dummy::pair();
    let worker=thread::spawn(move||support::dummy_b(b,sb,false,tx).map(|_|()));let cr=support::dummy_c(c,sc,true,rx).map(|_|());
    Ok((worker.join().map_err(|_|Error::Computation)?,cr))
}
#[test] fn stage04_c03_release_boundaries()->Result<(),Error>{
    for (i,events) in [(1,["b_ready","b_evidence","b_ot","b_signed"]),(2,["c_ready","c_evidence","c_ot","c_signed"])]{for target in events{
        let f=Fixture::new()?;let clock=f.clock.clone();let hits=Arc::new(AtomicUsize::new(0));let seen=hits.clone();
        f.contexts[i].inner.hooks.set(move|event|{if event==target{seen.fetch_add(1,Ordering::SeqCst);clock.set(NOW+60,60);}Ok(())});
        let (b,c)=contributions(&f)?;category(if i==1{b}else{c},Error::Expired);assert_eq!(hits.load(Ordering::SeqCst),1);assert_eq!(qcount(&f.paths[i]),1);
        f.contexts[i].inner.hooks.clear();f.clock.set(NOW,0);replay(&f,i)?;
    }}
    for event in ["marker_synced","result_computed"]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;a.accept_mask(b)?;a.accept_masked(c)?;let clock=f.clock.clone();
        f.contexts[0].inner.hooks.set(move|e|{if e==event{clock.set(NOW+60,60);}Ok(())});category(a.reconstruct(),Error::Expired);assert!(support::a_terminal_and_empty(&a));
        assert!(f.paths[0].join(format!("r-{}",hex(&f.manifest.query_key()?))).exists());category(a.reconstruct(),Error::AlreadyCompleted);
    }
    let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;f.clock.set(NOW+60,60);category(a.accept_mask(b),Error::Expired);category(a.accept_masked(c),Error::Expired);category(a.reconstruct(),Error::Expired);Ok(())
}

#[test] fn stage04_c03_expiry_before_slot_commit()->Result<(),Error>{
    for c_role in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let clock=f.clock.clone();let target=if c_role{"c_accept"}else{"b_accept"};let hits=Arc::new(AtomicUsize::new(0));let h=hits.clone();
        f.contexts[0].inner.hooks.set(move|e|{if e==target{h.fetch_add(1,Ordering::SeqCst);clock.set(NOW+60,60);}Ok(())});
        category(if c_role{a.accept_masked(c)}else{a.accept_mask(b)},Error::Expired);assert_eq!(hits.load(Ordering::SeqCst),1);assert_eq!(support::occupancy(&a),(false,false,false));category(a.reconstruct(),Error::Expired);
    }Ok(())
}
fn c04_result(bank:usize,mode:usize,setup:&str,result:&Result<(),Error>){
    // The successful delivery has already been mapped to (); Error is category-only.
    match result{Ok(())=>eprintln!("C04_RESULT bank={bank} mode={mode} setup={setup} result=Ok"),
        Err(error)=>eprintln!("C04_RESULT bank={bank} mode={mode} setup={setup} result=Err({error:?})")}
}
#[test] fn stage04_c04_interrupted_readiness_both_roles()->Result<(),Error>{
    for i in [1,2]{for mode in 0..4{
        eprintln!("CASE C04 bank={i} mode={mode} phase=start setup=pending");
        let f=Fixture::new()?;let r=f.request()?;
        let counter=Arc::new(AtomicUsize::new(0));let calls=counter.clone();
        let (ack_tx,ack_rx)=std::sync::mpsc::sync_channel(1);
        f.contexts[i].inner.hooks.set(move|event|{
            if event=="c_readiness_io_ready"{ack_tx.try_send(()).map_err(|_|Error::Transport)?;}
            Ok(())
        });
        // Scoped ownership closes peer before the implicit join on any early return
        // or assertion unwind. Normal joins occur explicitly below. Production I/O
        // timeouts and the external suite supervisor remain the termination bounds.
        thread::scope(|scope|->Result<(),Error>{
            let (s,mut peer)=UnixStream::pair().map_err(|_|Error::Transport)?;
            crate::transport::configure(&peer)?; // parent fixture only, while peer is live
            let worker=if i==1{let b=BankBSession::admit(&f.contexts[1],&r)?;
                scope.spawn(move||b.contribute(s,move |_|{calls.fetch_add(1,Ordering::SeqCst);Ok(EvidenceBit::new(false))}).map(|_|()))}
            else{let c=BankCSession::admit(&f.contexts[2],&r)?;
                scope.spawn(move||c.contribute(s,move |_|{calls.fetch_add(1,Ordering::SeqCst);Ok(EvidenceBit::new(false))}).map(|_|()))};
            let setup=if i==1{crate::transport::receive(&mut peer).map(|_|())}
                else{ack_rx.recv_timeout(Duration::from_secs(5)).map_err(|_|Error::Transport)};
            if let Err(error)=setup{
                eprintln!("CASE C04 bank={i} mode={mode} phase=setup setup=failed");
                drop(peer);
                let result=worker.join().unwrap_or(Err(Error::Computation));
                c04_result(i,mode,"failed",&result);
                return Err(error); // setup failure is never read-EOF coverage
            }
            eprintln!("CASE C04 bank={i} mode={mode} phase=setup setup=ready");
            if mode==1{peer.write_all(&[0,0]).map_err(|_|Error::Transport)?;}
            if mode==2{peer.write_all(&10u32.to_be_bytes()).map_err(|_|Error::Transport)?;peer.write_all(&[0,0]).map_err(|_|Error::Transport)?;}
            let result=if mode==3{let result=worker.join().unwrap_or(Err(Error::Computation));drop(peer);result}
                else{drop(peer);worker.join().unwrap_or(Err(Error::Computation))};
            c04_result(i,mode,"ready",&result);
            if mode==3{assert!(matches!(result,Err(Error::TransportIo{operation:Op::ReadFrameLength,kind:std::io::ErrorKind::WouldBlock|std::io::ErrorKind::TimedOut,..})),"live missing peer must reach inactivity timeout");}
            else{assert!(matches!(result,Err(Error::TransportIo{operation,kind:std::io::ErrorKind::UnexpectedEof,..}) if operation==if mode==2{Op::ReadFrameBody}else{Op::ReadFrameLength}),"readiness EOF gate");}
            assert_eq!(counter.load(Ordering::SeqCst),0);
            assert_eq!(qcount(&f.paths[i]),1);
            replay(&f,i)?;
            eprintln!("CASE C04 bank={i} mode={mode} phase=complete setup=ready");
            Ok(())
        })?;
        f.contexts[i].inner.hooks.clear();
    }}Ok(())
}
#[test] fn stage04_c05_post_readiness_failure_and_endpoint_reuse()->Result<(),Error>{
    for i in [1,2]{for target in if i==1{["b_ready","b_evidence","b_ot"]}else{["c_ready","c_evidence","c_ot"]}{
        let f=Fixture::new()?;let hits=Arc::new(AtomicUsize::new(0));let h=hits.clone();f.contexts[i].inner.hooks.set(move|e|{if e==target{h.fetch_add(1,Ordering::SeqCst);return Err(Error::Computation);}Ok(())});
        let (b,c)=contributions(&f)?;category(if i==1{b}else{c},Error::Computation);assert_eq!(hits.load(Ordering::SeqCst),1);f.contexts[i].inner.hooks.clear();replay(&f,i)?;
    }}
    use crate::ot::{OtSender,OtReceiver,OtBit};
    for sender in [false,true]{let (s,p)=UnixStream::pair().map_err(|_|Error::Transport)?;
        if sender{let mut x=crate::ot::swanky::SwankySender::new(s)?;drop(p);assert!(matches!(x.send([OtBit(false),OtBit(true)]),Err(CollabError::OtBackend{..})|Err(CollabError::Io{..})));assert!(matches!(x.send([OtBit(false),OtBit(true)]),Err(CollabError::EndpointAlreadyUsed)));}
        else{let mut x=crate::ot::swanky::SwankyReceiver::new(s)?;drop(p);assert!(matches!(x.receive(EvidenceBit::new(false)),Err(CollabError::OtBackend{..})|Err(CollabError::Io{..})));assert!(matches!(x.receive(EvidenceBit::new(false)),Err(CollabError::EndpointAlreadyUsed)));}
    }Ok(())
}
#[test] fn stage04_c06_terminal_all_slot_states()->Result<(),Error>{
    for slots in 0..4{for mode in 0..6{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let gb=support::duplicate_b(&b)?;let gc=support::duplicate_c(&c)?;
        if slots&1!=0{a.accept_mask(b)?;}if slots&2!=0{a.accept_masked(c)?;}
        let (mut tx,mut rx)=UnixStream::pair().map_err(|_|Error::Transport)?;
        match mode{1=>tx.write_all(&[0,0]).map_err(|_|Error::Transport)?,2=>{tx.write_all(&10u32.to_be_bytes()).map_err(|_|Error::Transport)?;tx.write_all(&[0,1]).map_err(|_|Error::Transport)?;},
            3=>rx.set_read_timeout(Some(Duration::from_millis(30))).map_err(|_|Error::Transport)?,4=>f.clock.set(NOW+60,60),5=>f.clock.set(NOW-1,0),_=>()}
        let result=if mode<3{drop(tx);a.receive_from(&mut rx)}else{let result=a.receive_from(&mut rx);drop(tx);result};
        match mode{4=>category(result,Error::Expired),5=>category(result,Error::Clock),3=>assert!(matches!(result,Err(Error::TransportIo{kind:std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock,..}))),_=>assert!(matches!(result,Err(Error::TransportIo{kind:std::io::ErrorKind::UnexpectedEof,..})))}
        assert!(support::a_terminal_and_empty(&a));category(a.accept_mask(gb),Error::AlreadyCompleted);category(a.accept_masked(gc),Error::AlreadyCompleted);category(a.receive_from(&mut rx),Error::AlreadyCompleted);category(a.reconstruct(),Error::AlreadyCompleted);
        f.clock.set(NOW,0);replay(&f,0)?;
    }}Ok(())
}

#[test] fn stage04_c05_symmetric_evidence_and_factory_failures()->Result<(),Error>{
    for c_role in [false,true]{for factory in [false,true]{let f=Fixture::new()?;let (mut a,req)=BankASession::start(&f.contexts[0],f.manifest.clone())?;let b=BankBSession::admit(&f.contexts[1],&req)?;let c=BankCSession::admit(&f.contexts[2],&req)?;
        let (sb,sc)=UnixStream::pair().map_err(|_|Error::Transport)?;let count=Arc::new(AtomicUsize::new(0));let hit=count.clone();
        let worker=thread::spawn(move||{if !c_role&&factory{support::failed_factory_b(b,sb).map(|_|())}else{b.contribute(sb,move |_|{if !c_role{hit.fetch_add(1,Ordering::SeqCst);return Err(Error::Unauthorized);}Ok(EvidenceBit::new(false))}).map(|_|())}});
        let cr=if c_role&&factory{support::failed_factory_c(c,sc).map(|_|())}else{c.contribute(sc,|_|{if c_role{count.fetch_add(1,Ordering::SeqCst);return Err(Error::Unauthorized);}Ok(EvidenceBit::new(true))}).map(|_|())};
        let br=worker.join().map_err(|_|Error::Computation)?;category(if c_role{cr}else{br},if factory{Error::Computation}else{Error::Unauthorized});if !factory{assert_eq!(count.load(Ordering::SeqCst),1);}category(a.reconstruct(),Error::MissingShare);for i in [1,2]{replay(&f,i)?;}
    }}Ok(())
}
#[test] fn stage04_c07_production_slow_drip()->Result<(),Error>{
    let f=Fixture::new()?;let (mut a,b,_c)=f.flow(false,true,false)?;a.accept_mask(b)?;
    let (mut tx,mut rx)=UnixStream::pair().map_err(|_|Error::Transport)?;let progress=Arc::new(AtomicUsize::new(0));let p=progress.clone();
    let (stop,wait)=std::sync::mpsc::channel();let worker=thread::spawn(move||{
        tx.write_all(&100u32.to_be_bytes()).unwrap();p.fetch_add(1,Ordering::SeqCst);
        while wait.recv_timeout(Duration::from_secs(2)).is_err(){if tx.write_all(&[0]).is_err(){break;}p.fetch_add(1,Ordering::SeqCst);}
    });let started=Instant::now();let result=a.receive_from(&mut rx);let elapsed=started.elapsed();let _=stop.send(());worker.join().map_err(|_|Error::Computation)?;
    assert!(matches!(result,Err(Error::TransportIo{operation:Op::ReadDeliveryFrame,kind:std::io::ErrorKind::TimedOut,..})));
    assert!(elapsed>=Duration::from_secs(9)&&elapsed<=Duration::from_secs(15),"production budget observation outside declared window");assert!(progress.load(Ordering::SeqCst)>=3);assert!(support::a_terminal_and_empty(&a));replay(&f,0)?;Ok(())
}
#[test] fn stage04_c08_readiness_trickle_absolute_expiry()->Result<(),Error>{
    for i in [1,2]{let f=Fixture::new()?;let req=f.request()?;let (s,mut peer)=UnixStream::pair().map_err(|_|Error::Transport)?;
        let work=if i==1{let b=BankBSession::admit(&f.contexts[1],&req)?;thread::spawn(move||b.contribute(s,|_|panic!("unexpected evidence access")).map(|_|()))}
        else{let c=BankCSession::admit(&f.contexts[2],&req)?;thread::spawn(move||c.contribute(s,|_|panic!("unexpected evidence access")).map(|_|()))};
        if i==1{let _=crate::transport::receive(&mut peer)?;}
        for _ in 0..3 {peer.write_all(&[0]).map_err(|_|Error::Transport)?;thread::sleep(Duration::from_millis(20));} // timed construction only: three successful writes, still short of prefix
        f.clock.set(NOW,60);let result=work.join().map_err(|_|Error::Computation)?;assert!(matches!(result,Err(Error::TransportIo{..})|Err(Error::Expired)));drop(peer);f.clock.set(NOW,0);replay(&f,i)?;
    }Ok(())
}
#[test] fn stage04_c09_write_failure_no_release()->Result<(),Error>{
    for c_role in [false,true]{for half in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let (mut s,p)=UnixStream::pair().map_err(|_|Error::Transport)?;
        if half{s.shutdown(std::net::Shutdown::Write).map_err(|_|Error::Transport)?;}else{drop(p);}
        let r=if c_role{c.send_to(&mut s)}else{b.send_to(&mut s)};
        assert!(matches!(r,Err(Error::TransportIo{operation:Op::WriteFrameLength|Op::WriteFrameBody|Op::SetReadTimeout|Op::SetWriteTimeout,..})),"delivery failure category");category(a.reconstruct(),Error::MissingShare);replay(&f,0)?;
    }}Ok(())
}

#[test] fn stage04_c09_backpressure_both_deliveries()->Result<(),Error>{
    for c_role in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let (mut s,_live_peer)=UnixStream::pair().map_err(|_|Error::Transport)?;
        s.set_nonblocking(true).map_err(|_|Error::Transport)?;let bytes=[0u8;65536];let mut filled=0;loop{match s.write(&bytes){Ok(n)=>{filled+=n;assert!(filled<8*1024*1024,"socket fixture exceeds allocation budget");},Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>break,_=>return Err(Error::Transport)}}
        assert!(filled>0);s.set_nonblocking(false).map_err(|_|Error::Transport)?;
        let result=if c_role{c.send_to(&mut s)}else{b.send_to(&mut s)};
        assert!(matches!(result,Err(Error::TransportIo{operation:Op::WriteFrameLength|Op::WriteFrameBody,kind:std::io::ErrorKind::WouldBlock|std::io::ErrorKind::TimedOut,..})),"backpressure must reach write-timeout gate");category(a.reconstruct(),Error::MissingShare);
    }Ok(())
}

#[test] fn stage04_c03_expired_send_is_not_release()->Result<(),Error>{
    for c_role in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let (mut s,_p)=UnixStream::pair().map_err(|_|Error::Transport)?;f.clock.set(NOW+60,60);
        category(if c_role{c.send_to(&mut s)}else{b.send_to(&mut s)},Error::Expired);category(a.reconstruct(),Error::Expired);
    }Ok(())
}

#[test] fn stage04_c09_backpressure_session_deadline()->Result<(),Error>{
    for c_role in [false,true]{let f=Fixture::new()?;let (mut a,b,c)=f.flow(false,true,false)?;let (mut s,_p)=UnixStream::pair().map_err(|_|Error::Transport)?;
        s.set_nonblocking(true).map_err(|_|Error::Transport)?;let data=[0;65536];let mut written=0;loop{match s.write(&data){Ok(n)=>{written+=n;assert!(written<8*1024*1024);},Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>break,_=>return Err(Error::Transport)}}s.set_nonblocking(false).map_err(|_|Error::Transport)?;
        let clock=f.clock.clone();let hits=Arc::new(AtomicUsize::new(0));let h=hits.clone();support::delivery_clock_fault(&b,&c,c_role,move|_|{h.fetch_add(1,Ordering::SeqCst);clock.set(NOW,60);Ok(())});
        let start=Instant::now();let result=if c_role{c.send_to(&mut s)}else{b.send_to(&mut s)};
        assert!(matches!(result,Err(Error::TransportIo{operation:Op::WriteFrameLength|Op::WriteFrameBody,..})));assert_eq!(hits.load(Ordering::SeqCst),1);assert!(start.elapsed()<Duration::from_secs(2),"expiry guard did not interrupt bounded writer");category(a.reconstruct(),Error::Expired);
    }Ok(())
}
