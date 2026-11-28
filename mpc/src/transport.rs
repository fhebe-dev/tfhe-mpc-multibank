//! Trusted local IPC, not a cryptographically authenticated or encrypted record layer.
use crate::{clock::Deadline, Error};
use crate::error::TransportOperation as Op;
use std::{io::{Read, Write}, net::Shutdown, os::unix::net::UnixStream,
    sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc::{self, Sender, RecvTimeoutError}},
    thread::{self, JoinHandle}, time::{Duration, Instant}};
use zeroize::Zeroizing;
pub(crate) const MAX_FRAME: usize = 16384;

pub(crate) fn configure(s: &UnixStream) -> Result<(), Error> {
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| Error::transport_io(Op::SetReadTimeout, e))?;
    s.set_write_timeout(Some(Duration::from_secs(10))).map_err(|e| Error::transport_io(Op::SetWriteTimeout, e))
}
pub(crate) fn send(s: &mut UnixStream, bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME { return Err(Error::Encoding); }
    s.write_all(&(bytes.len() as u32).to_be_bytes()).map_err(|e| Error::transport_io(Op::WriteFrameLength, e))?;
    s.write_all(bytes).map_err(|e| Error::transport_io(Op::WriteFrameBody, e))
}
pub(crate) fn receive(s: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut n = [0; 4]; s.read_exact(&mut n).map_err(|e| Error::transport_io(Op::ReadFrameLength, e))?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > MAX_FRAME { return Err(Error::Encoding); }
    let mut v = Zeroizing::new(vec![0; n]); s.read_exact(&mut v).map_err(|e| Error::transport_io(Op::ReadFrameBody, e))?; Ok(v)
}
// A sender may have already closed after writing a complete frame. Darwin rejects
// setsockopt on that disconnected socket, even while the frame remains readable.
// Bound this receive with a shutdown guard instead of changing socket options.
// The whole-frame budget is at least as strict as the former per-read inactivity
// timeout; the independent absolute session deadline remains enforced as well.
pub(crate) fn receive_delivery(s: &mut UnixStream, deadline: Arc<Deadline>) -> Result<Zeroizing<Vec<u8>>, Error> {
    receive_delivery_with_budget(s, deadline, Duration::from_secs(10))
}
fn receive_delivery_with_budget(s: &mut UnixStream, deadline: Arc<Deadline>, budget: Duration) -> Result<Zeroizing<Vec<u8>>, Error> {
    let started = Instant::now();
    let watch = Watchdog::arm_inner(s, deadline.clone(), Some(budget))?;
    let result = receive(s);
    deadline.check()?;
    if watch.io_timed_out.load(Ordering::Acquire) || started.elapsed() >= budget {
        return Err(Error::TransportIo { operation: Op::ReadDeliveryFrame, kind: std::io::ErrorKind::TimedOut, os_code: None });
    }
    result
}
pub(crate) struct Watchdog { stop: Option<Sender<()>>, worker: Option<JoinHandle<()>>, io_timed_out: Arc<AtomicBool> }
impl Watchdog {
    pub(crate) fn arm(stream: &UnixStream, deadline: Arc<Deadline>) -> Result<Self, Error> {
        Self::arm_inner(stream, deadline, None)
    }
    fn arm_inner(stream: &UnixStream, deadline: Arc<Deadline>, budget: Option<Duration>) -> Result<Self, Error> {
        deadline.check()?;
        let s = stream.try_clone().map_err(|e| Error::transport_io(Op::CloneDeadlineStream, e))?;
        let (stop, receiver) = mpsc::channel();
        let io_timed_out = Arc::new(AtomicBool::new(false));
        let timed_out = io_timed_out.clone();
        let started = Instant::now();
        let worker = thread::Builder::new().name("session-deadline".into()).spawn(move || {
            loop {
                match receiver.recv_timeout(Duration::from_millis(10)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => {
                        if deadline.check().is_err() {
                            let _ = s.shutdown(Shutdown::Both); return;
                        }
                        if budget.is_some_and(|limit| started.elapsed() >= limit) {
                            timed_out.store(true, Ordering::Release);
                            let _ = s.shutdown(Shutdown::Both); return;
                        }
                    },
                }
            }
        }).map_err(|e| Error::transport_io(Op::SpawnDeadlineWorker, e))?;
        Ok(Self { stop: Some(stop), worker: Some(worker), io_timed_out })
    }
}
impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() { let _ = stop.send(()); }
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, Time};
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> Result<Time, Error> { Ok(Time { unix_seconds: 100, monotonic: Duration::ZERO }) }
    }
    fn deadline() -> Result<Arc<Deadline>, Error> { Deadline::new(Arc::new(FixedClock), 100, 160) }

    #[test]
    fn stage04_c07_short_budget_trickle_prefix_and_body()->Result<(),Error>{
        use std::sync::atomic::AtomicUsize;
        for body in [false,true]{let (mut tx,mut rx)=UnixStream::pair().map_err(|_|Error::Transport)?;let progress=Arc::new(AtomicUsize::new(0));let p=progress.clone();let (stop,wait)=mpsc::channel();
            let writer=thread::spawn(move||{if body{tx.write_all(&100u32.to_be_bytes()).unwrap();}while wait.recv_timeout(Duration::from_millis(40)).is_err(){if tx.write_all(&[0]).is_err(){break;}p.fetch_add(1,Ordering::SeqCst);}});
            let result=receive_delivery_with_budget(&mut rx,deadline()?,Duration::from_millis(100));let _=stop.send(());writer.join().map_err(|_|Error::Computation)?;
            assert!(matches!(result,Err(Error::TransportIo{operation:Op::ReadDeliveryFrame,kind:std::io::ErrorKind::TimedOut,..})));assert!(progress.load(Ordering::SeqCst)>=1);
        }Ok(())
    }

    #[test]
    fn late_configuration_probe_and_buffered_frame_after_peer_close() -> Result<(), Error> {
        let (mut sender, mut receiver) = UnixStream::pair().map_err(|_| Error::Transport)?;
        configure(&sender)?;
        send(&mut sender, b"public transport regression fixture")?;
        drop(sender); // Force the ordering that the old receiver did not support on Darwin.
        let legacy = configure(&receiver);
        match &legacy {
            Ok(()) => eprintln!("late-configuration probe: socket timeout setup succeeded on this OS"),
            Err(error) => eprintln!("late-configuration probe: {error:?}"),
        }
        // Affected Darwin kernels report SetReadTimeout / InvalidInput / errno 22.
        // Other kernels may allow the old operation; the portable requirement is
        // that the buffered frame still succeeds through the corrected reader.
        let bytes = receive_delivery(&mut receiver, deadline()?)?;
        assert!(bytes.as_slice() == b"public transport regression fixture");
        Ok(())
    }
    #[test]
    fn delivery_read_budget_closes_stalled_frame() -> Result<(), Error> {
        let (_sender, mut receiver) = UnixStream::pair().map_err(|_| Error::Transport)?;
        let result = receive_delivery_with_budget(&mut receiver, deadline()?, Duration::from_millis(30));
        assert!(matches!(result, Err(Error::TransportIo {
            operation: Op::ReadDeliveryFrame, kind: std::io::ErrorKind::TimedOut, os_code: None
        })));
        Ok(())
    }
    #[test]
    fn transport_diagnostics_identify_operation_without_error_text_or_frame_data() -> Result<(), Error> {
        let (mut sender, mut receiver) = UnixStream::pair().map_err(|_| Error::Transport)?;
        sender.write_all(&4u32.to_be_bytes()).map_err(|_| Error::Transport)?;
        drop(sender);
        assert!(matches!(receive_delivery(&mut receiver, deadline()?), Err(Error::TransportIo {
            operation: Op::ReadFrameBody, kind: std::io::ErrorKind::UnexpectedEof, os_code: None
        })));
        let error = Error::transport_io(Op::WriteFrameBody, std::io::Error::new(std::io::ErrorKind::BrokenPipe, "excluded-error-text"));
        assert!(!format!("{error:?} {error}").contains("excluded-error-text"));
        Ok(())
    }
}
