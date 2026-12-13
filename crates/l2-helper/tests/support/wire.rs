use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::{Duration, Instant};

use l2_helper::{
    FrontendClient, HelperError, HelperReply, HelperReplyKind, InterfaceBindingRequest,
    MAX_IPC_BYTES, ReplyErrorCode, SessionId, TransportError, encode_reply,
};
use l2_helper_protocol::{MessageKind, decode};
use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv, send};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub fn receive(fd: &OwnedFd) -> TestResult<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut bytes = vec![0; MAX_IPC_BYTES];
        match recv(fd.as_raw_fd(), &mut bytes, MsgFlags::MSG_DONTWAIT) {
            Ok(len) if len > 0 => {
                bytes.truncate(len);
                return Ok(bytes);
            }
            Err(Errno::EAGAIN) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            other => return Err(format!("request did not arrive: {other:?}").into()),
        }
    }
}

pub fn recv_kind_seq(fd: &OwnedFd) -> TestResult<(MessageKind, u64)> {
    let bytes = receive(fd)?;
    let req = decode(&bytes)?;
    Ok((req.kind(), req.sequence()))
}

pub fn encoded(reply: &HelperReply<'_>) -> TestResult<Vec<u8>> {
    let mut bytes = vec![0; MAX_IPC_BYTES];
    let len = encode_reply(reply, &mut bytes)?;
    bytes.truncate(len);
    Ok(bytes)
}

pub fn send_bytes(fd: &OwnedFd, bytes: &[u8]) -> TestResult {
    assert_eq!(
        send(fd.as_raw_fd(), bytes, MsgFlags::MSG_NOSIGNAL)?,
        bytes.len()
    );
    Ok(())
}

pub fn send_empty(fd: &OwnedFd, kind: HelperReplyKind, session: SessionId, seq: u64) -> TestResult {
    send_bytes(fd, &encoded(&HelperReply::empty(kind, session, seq)?)?)
}

pub fn send_error(fd: &OwnedFd, session: SessionId, seq: u64, code: ReplyErrorCode) -> TestResult {
    send_bytes(fd, &encoded(&HelperReply::error(session, seq, code)?)?)
}

pub fn ack_cancel(control: &OwnedFd, session: SessionId) -> TestResult {
    let (_, seq) = recv_kind_seq(control)?;
    send_empty(control, HelperReplyKind::Cancelled, session, seq)
}

pub fn no_request(fd: &OwnedFd) {
    let mut bytes = [0; 128];
    assert_eq!(
        recv(fd.as_raw_fd(), &mut bytes, MsgFlags::MSG_DONTWAIT),
        Err(Errno::EAGAIN)
    );
}

pub fn drain(fd: &OwnedFd) -> TestResult {
    let mut bytes = vec![0; MAX_IPC_BYTES];
    loop {
        match recv(fd.as_raw_fd(), &mut bytes, MsgFlags::MSG_DONTWAIT) {
            Ok(len) if len > 0 => {}
            Err(Errno::EAGAIN) => return Ok(()),
            other => return Err(format!("failed to drain request queue: {other:?}").into()),
        }
    }
}

pub fn saturate(
    mut try_send: impl FnMut() -> Result<(), TransportError>,
    label: &str,
) -> TestResult {
    for _ in 0..10_000 {
        match try_send() {
            Ok(()) => {}
            Err(TransportError::WouldBlock) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    Err(format!("{label} queue did not reach its bounded capacity").into())
}

pub fn assert_workload_rejected(
    client: &FrontendClient,
    binding: InterfaceBindingRequest,
    check: fn(&HelperError) -> bool,
) {
    assert!(client.hello().as_ref().is_err_and(check));
    assert!(client.open_receive(binding).as_ref().is_err_and(check));
    assert!(client.receive_next().as_ref().is_err_and(check));
    assert!(client.close().as_ref().is_err_and(check));
}
