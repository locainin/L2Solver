use std::error::Error;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use l2_helper::{
    FrontendTransport, HelperReply, HelperReplyKind, MAX_IPC_BYTES, SessionId, TransportError,
    encode_reply,
};
use l2_helper_protocol::{MessageKind, decode};
use nix::errno::Errno;
use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;
type PairResult = Result<Option<(FrontendTransport, OwnedFd, OwnedFd)>, Box<dyn Error>>;

pub struct DelayedHelper {
    pub late_reply: Receiver<()>,
    pub cancellation: Receiver<bool>,
    pub workload: Receiver<bool>,
    pub worker: JoinHandle<TestResult>,
}

fn seqpacket_pair() -> Result<Option<(OwnedFd, OwnedFd)>, Box<dyn Error>> {
    match socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    ) {
        Ok(pair) => Ok(Some(pair)),
        // The managed development sandbox denies AF_UNIX creation
        Err(Errno::EPERM) => Ok(None),
        Err(error) => Err(Box::new(error)),
    }
}

pub fn pair() -> PairResult {
    let (Some((fd_data, helper_data)), Some((fd_ctrl, helper_ctrl))) =
        (seqpacket_pair()?, seqpacket_pair()?)
    else {
        return Ok(None);
    };
    match FrontendTransport::from_owned_fds(fd_data, fd_ctrl) {
        Ok(frontend) => Ok(Some((frontend, helper_data, helper_ctrl))),
        Err(TransportError::Io(err)) if err.kind() == ErrorKind::PermissionDenied => Ok(None),
        Err(err) => Err(Box::new(err)),
    }
}

pub fn spawn(helper_data: OwnedFd, helper_control: OwnedFd, session: SessionId) -> DelayedHelper {
    let (late_tx, late_reply) = mpsc::sync_channel(1);
    let (cancel_tx, cancellation) = mpsc::sync_channel(1);
    let (work_tx, workload) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || -> TestResult {
        let mut buf = [0_u8; l2_helper_protocol::MAX_MESSAGE_LENGTH];
        let n = recv(helper_data.as_raw_fd(), &mut buf, MsgFlags::empty())?;
        let req = decode(buf.get(..n).ok_or("request boundary")?)?;
        assert_eq!((req.kind(), req.sequence()), (MessageKind::Hello, 1));

        let saw_cancel = receive_cancellation(&helper_control, session)?;
        cancel_tx.send(saw_cancel)?;
        send_empty_reply(&helper_data, session, 1, HelperReplyKind::Ready)?;
        late_tx.send(())?;
        thread::sleep(Duration::from_millis(60));
        let extra = match recv(helper_data.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT) {
            Ok(_) => true,
            Err(Errno::EAGAIN) => false,
            Err(error) => return Err(Box::new(error)),
        };
        work_tx.send(extra)?;
        drop(helper_control);
        Ok(())
    });
    DelayedHelper {
        late_reply,
        cancellation,
        workload,
        worker,
    }
}

fn receive_cancellation(fd: &OwnedFd, session: SessionId) -> Result<bool, TestError> {
    let deadline = Instant::now() + Duration::from_millis(40);
    let mut buf = [0_u8; l2_helper_protocol::MAX_MESSAGE_LENGTH];
    while Instant::now() < deadline {
        match recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT) {
            Ok(n) => {
                let req = decode(buf.get(..n).ok_or("control request boundary")?)?;
                assert_eq!((req.kind(), req.sequence()), (MessageKind::Cancel, 2));
                send_empty_reply(fd, session, req.sequence(), HelperReplyKind::Cancelled)?;
                return Ok(true);
            }
            Err(Errno::EAGAIN) => thread::sleep(Duration::from_millis(1)),
            Err(error) => return Err(Box::new(error)),
        }
    }
    Ok(false)
}

fn send_empty_reply(
    fd: &OwnedFd,
    session: SessionId,
    seq: u64,
    kind: HelperReplyKind,
) -> TestResult {
    let reply = HelperReply::empty(kind, session, seq)?;
    let mut encoded = vec![0_u8; MAX_IPC_BYTES];
    let len = encode_reply(&reply, &mut encoded)?;
    let sent = send(
        fd.as_raw_fd(),
        encoded.get(..len).ok_or("reply boundary")?,
        MsgFlags::empty(),
    )?;
    assert_eq!(sent, len);
    Ok(())
}
