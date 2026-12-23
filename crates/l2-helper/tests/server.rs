use std::error::Error;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use l2_helper::{
    BindingError, CancellationToken, ClientReply, FrontendClient, FrontendTransport, HelperConfig,
    HelperError, HelperReplyKind, HelperServer, InterfaceBindingRequest, PeerIdentity,
    QueueReceiveSocket, ReceiveSocket, SessionId, SessionLimits, SessionReport, SessionStop,
    TransportError, decode_reply,
};
use l2_helper_protocol::{MAX_MESSAGE_LENGTH, Message, MessageKind, ProtocolError, encode};

mod support;

#[path = "server/deadline.rs"]
mod deadline;
#[path = "server/shutdown.rs"]
mod shutdown;
#[path = "server/terminal_race.rs"]
mod terminal_race;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type ServerOutcome = Result<SessionReport, HelperError>;

fn session(value: u8) -> Result<SessionId, HelperError> {
    Ok(SessionId::new([value; 16])?)
}

fn binding(value: u8) -> Result<InterfaceBindingRequest, HelperError> {
    Ok(InterfaceBindingRequest::new(10, 20, u32::from(value), 1)?)
}

fn config_with(
    session: SessionId,
    frames: u32,
    bytes: u64,
    duration: Duration,
) -> TestResult<HelperConfig> {
    Ok(HelperConfig::new(
        session,
        PeerIdentity::current(),
        SessionLimits::new(frames, bytes, duration)?,
    ))
}

fn server_config(session: SessionId) -> TestResult<HelperConfig> {
    config_with(session, 10, 1_024, Duration::from_secs(5))
}

fn send_msg(
    frontend: &FrontendTransport,
    control: bool,
    kind: MessageKind,
    session: SessionId,
    sequence: u64,
    payload: &[u8],
) -> TestResult {
    let message = Message::new(kind, session, sequence, payload)?;
    let mut encoded = [0_u8; MAX_MESSAGE_LENGTH];
    let len = encode(&message, &mut encoded)?;
    let slice = encoded.get(..len).ok_or("request boundary")?;
    if control {
        frontend.try_send_cancel(slice)?;
    } else {
        frontend.try_send(slice)?;
    }
    Ok(())
}

struct RunningServer {
    client: FrontendClient,
    raw: FrontendTransport,
    results: Receiver<ServerOutcome>,
    worker: JoinHandle<()>,
}

impl RunningServer {
    fn spawn(
        session: SessionId,
        config: HelperConfig,
        receiver: impl ReceiveSocket,
        reply_timeout: Option<Duration>,
    ) -> TestResult<Option<Self>> {
        let Some((frontend, helper_transport)) = support::pair()? else {
            return Ok(None);
        };
        let raw = frontend.try_clone()?;
        let client = match reply_timeout {
            Some(timeout) => FrontendClient::with_reply_timeout(frontend, session, timeout)?,
            None => FrontendClient::new(frontend, session),
        };
        let server = HelperServer::new(config, helper_transport, receiver)?;
        let (tx, results) = sync_channel(1);
        let worker = thread::spawn(move || {
            let _ = tx.send(server.run());
        });
        Ok(Some(Self {
            client,
            raw,
            results,
            worker,
        }))
    }

    fn join(self) -> TestResult<ServerOutcome> {
        self.worker.join().map_err(|_| "helper worker panicked")?;
        Ok(self.results.recv()?)
    }

    fn recv_and_join(
        results: &Receiver<ServerOutcome>,
        worker: JoinHandle<()>,
        timeout: Duration,
    ) -> TestResult<ServerOutcome> {
        let outcome = results
            .recv_timeout(timeout)
            .map_err(|_| "helper terminal result did not complete")?;
        worker.join().map_err(|_| "helper worker panicked")?;
        Ok(outcome)
    }
}

fn assert_no_error_reply(frontend: &FrontendTransport) -> TestResult {
    match frontend.try_recv() {
        Ok(bytes) => assert_ne!(
            decode_reply(&bytes)?.kind(),
            HelperReplyKind::Error,
            "helper emitted a late backend error reply"
        ),
        Err(TransportError::WouldBlock | TransportError::PeerClosed) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[test]
fn receive_session_bound_receive_only() -> TestResult {
    let (sid, bind) = (session(1)?, binding(1)?);
    let receiver = QueueReceiveSocket::new(bind, vec![vec![0xaa, 0xbb]])?;
    let Some(srv) = RunningServer::spawn(sid, server_config(sid)?, receiver, None)? else {
        return Ok(());
    };
    assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
    assert_eq!(srv.client.open_receive(bind)?, HelperReplyKind::Ready);
    assert_eq!(
        srv.client.receive_next()?,
        ClientReply::Frame(vec![0xaa, 0xbb])
    );
    assert_eq!(srv.client.receive_next()?, ClientReply::Empty);
    assert_eq!(srv.client.close()?, HelperReplyKind::Closed);
    let report = srv.join()??;
    assert_eq!(
        (report.stop(), report.frames(), report.bytes()),
        (SessionStop::Closed, 1, 2)
    );
    Ok(())
}

#[test]
fn binding_mismatch_and_malformed_ipc_fail_closed() -> TestResult {
    let (sid, held, requested) = (session(2)?, binding(1)?, binding(2)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        QueueReceiveSocket::new(held, vec![vec![1]])?,
        None,
    )?
    else {
        return Ok(());
    };
    assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
    assert!(matches!(
        srv.client.open_receive(requested),
        Err(HelperError::Binding(BindingError::IdentityLost))
    ));
    assert!(matches!(
        srv.join()?,
        Err(HelperError::Binding(BindingError::Mismatch { .. }))
    ));

    for (id, control, bytes) in [
        (3, false, b"not a helper message".as_slice()),
        (10, true, b"bad control record"),
    ] {
        let (sid, bind) = (session(id)?, binding(id)?);
        let Some(srv) = RunningServer::spawn(
            sid,
            server_config(sid)?,
            QueueReceiveSocket::new(bind, vec![])?,
            None,
        )?
        else {
            return Ok(());
        };
        if control {
            srv.raw.try_send_cancel(bytes)?;
        } else {
            srv.raw.try_send(bytes)?;
        }
        assert!(matches!(srv.join()?, Err(HelperError::MalformedIpc(_))));
    }
    Ok(())
}

#[test]
fn cancellation_unblocks_receive_and_works_before_handshake() -> TestResult {
    let (sid, bind) = (session(4)?, binding(4)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        BlockingReceiveSocket { binding: bind },
        None,
    )?
    else {
        return Ok(());
    };
    assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
    assert_eq!(srv.client.open_receive(bind)?, HelperReplyKind::Ready);
    let recv_client = srv.client.try_clone()?;
    let receive = thread::spawn(move || recv_client.receive_next());
    thread::sleep(Duration::from_millis(10));
    let started = Instant::now();
    assert_eq!(srv.client.cancel()?, HelperReplyKind::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(receive.join().map_err(|_| "receive panicked")?.is_err());
    assert_eq!(srv.join()??.stop(), SessionStop::Cancelled);

    let (sid, bind) = (session(5)?, binding(5)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        QueueReceiveSocket::new(bind, vec![])?,
        None,
    )?
    else {
        return Ok(());
    };
    assert_eq!(srv.client.cancel()?, HelperReplyKind::Cancelled);
    assert_eq!(srv.join()??.stop(), SessionStop::Cancelled);
    Ok(())
}

#[test]
fn session_budget_stops_second_frame() -> TestResult {
    use l2_helper::BudgetError::{FrameWouldExceedBytes, FrameWouldExceedCount};

    let (sid, bind) = (session(6)?, binding(6)?);
    for (frames, bytes, expected) in [
        (1, 100, FrameWouldExceedCount),
        (2, 1, FrameWouldExceedBytes),
        (1, 1, FrameWouldExceedCount),
    ] {
        let cfg = config_with(sid, frames, bytes, Duration::from_secs(5))?;
        assert_eq!(cfg.session(), sid);
        assert_eq!(cfg.expected_peer(), PeerIdentity::current());
        assert_eq!(
            (cfg.limits().max_frames(), cfg.limits().max_bytes()),
            (frames, bytes)
        );
        let Some(srv) = RunningServer::spawn(
            sid,
            cfg,
            QueueReceiveSocket::new(bind, vec![vec![1], vec![2]])?,
            None,
        )?
        else {
            return Ok(());
        };
        srv.client.hello()?;
        srv.client.open_receive(bind)?;
        assert_eq!(srv.client.receive_next()?, ClientReply::Frame(vec![1]));
        assert!(matches!(
            srv.client.receive_next(),
            Err(HelperError::RemoteBudgetExhausted)
        ));
        // The server checks the frame ceiling before reading another payload
        assert!(matches!(srv.join()?, Err(HelperError::Budget(cause)) if cause == expected));
    }
    Ok(())
}

#[test]
fn revalidation_rejects_link_replacement_before_and_after_receive() -> TestResult {
    for (id, invalidate_after) in [(7, false), (71, true)] {
        let (sid, held) = (session(id)?, binding(id)?);
        let valid = Arc::new(AtomicBool::new(true));
        let receiver = RevalidatingReceiveSocket {
            binding: held,
            valid: Arc::clone(&valid),
            invalidate_after_receive: invalidate_after,
        };
        let Some(srv) = RunningServer::spawn(sid, server_config(sid)?, receiver, None)? else {
            return Ok(());
        };
        srv.client.hello()?;
        srv.client.open_receive(held)?;
        if !invalidate_after {
            valid.store(false, Ordering::Release);
        }
        assert!(matches!(
            srv.client.receive_next(),
            Err(HelperError::Binding(BindingError::IdentityLost))
        ));
        assert!(matches!(
            srv.join()?,
            Err(HelperError::Binding(BindingError::IdentityLost))
        ));
    }
    Ok(())
}

#[test]
fn rejects_unauthorized_peer_and_duplicate_sequence() -> TestResult {
    let (sid, held) = (session(8)?, binding(8)?);
    let Some((transport, helper_transport)) = support::pair()? else {
        return Ok(());
    };
    let peer = PeerIdentity::current();
    let cfg = HelperConfig::new(
        sid,
        PeerIdentity::new(peer.uid(), peer.pid().saturating_add(1)),
        SessionLimits::new(10, 1_024, Duration::from_secs(5))?,
    );
    assert!(matches!(
        HelperServer::new(
            cfg,
            helper_transport,
            QueueReceiveSocket::new(held, vec![])?
        ),
        Err(HelperError::UnauthorizedPeer { .. })
    ));
    drop(transport);

    let (sid, held) = (session(9)?, binding(9)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        QueueReceiveSocket::new(held, vec![])?,
        None,
    )?
    else {
        return Ok(());
    };
    send_msg(&srv.raw, false, MessageKind::Hello, sid, 1, &[])?;
    loop {
        match srv.raw.try_recv() {
            Ok(_) => break,
            Err(TransportError::WouldBlock) => thread::yield_now(),
            Err(error) => return Err(Box::new(error)),
        }
    }
    send_msg(&srv.raw, false, MessageKind::Hello, sid, 1, &[])?;
    assert!(matches!(
        srv.join()?,
        Err(HelperError::Protocol(ProtocolError::SequenceNotIncreasing))
    ));
    Ok(())
}

#[derive(Debug)]
struct BlockingReceiveSocket {
    binding: InterfaceBindingRequest,
}

impl ReceiveSocket for BlockingReceiveSocket {
    fn binding(&self) -> InterfaceBindingRequest {
        self.binding
    }

    fn revalidate(&self) -> Result<(), BindingError> {
        Ok(())
    }

    fn receive(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, HelperError> {
        while !cancellation.is_cancelled() {
            thread::yield_now();
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug)]
enum DelayedReceiveOutcome {
    Empty,
    BackendError,
    Exhausted,
    IdentityLost,
}

#[derive(Debug)]
struct DelayedReceiveSocket {
    binding: InterfaceBindingRequest,
    delay: Duration,
    started: SyncSender<()>,
    outcome: DelayedReceiveOutcome,
    wait_for_cancellation: bool,
}

impl ReceiveSocket for DelayedReceiveSocket {
    fn binding(&self) -> InterfaceBindingRequest {
        self.binding
    }

    fn revalidate(&self) -> Result<(), BindingError> {
        Ok(())
    }

    fn receive(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, HelperError> {
        let _ = self.started.send(());
        // Wait for cancellation when modeling an interruptible backend
        if self.wait_for_cancellation {
            while !cancellation.is_cancelled() {
                thread::yield_now();
            }
        }
        thread::sleep(self.delay);
        match self.outcome {
            DelayedReceiveOutcome::Empty => Ok(None),
            DelayedReceiveOutcome::IdentityLost => {
                Err(HelperError::Binding(BindingError::IdentityLost))
            }
            DelayedReceiveOutcome::Exhausted => {
                Err(HelperError::Budget(l2_helper::BudgetError::Deadline))
            }
            DelayedReceiveOutcome::BackendError => Err(HelperError::Backend(io::Error::other(
                "delayed backend failure",
            ))),
        }
    }
}

#[derive(Debug)]
struct RevalidatingReceiveSocket {
    binding: InterfaceBindingRequest,
    valid: Arc<AtomicBool>,
    invalidate_after_receive: bool,
}

impl ReceiveSocket for RevalidatingReceiveSocket {
    fn binding(&self) -> InterfaceBindingRequest {
        self.binding
    }

    fn revalidate(&self) -> Result<(), BindingError> {
        if self.valid.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(BindingError::IdentityLost)
        }
    }

    fn receive(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, HelperError> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if self.invalidate_after_receive {
            self.valid.store(false, Ordering::Release);
        }
        Ok(Some(vec![1]))
    }
}

fn backend_terminal_error(
    outcome: DelayedReceiveOutcome,
) -> TestResult<Option<(HelperError, HelperError)>> {
    let (sid, bind) = (session(42)?, binding(1)?);
    let (started, _events) = sync_channel(1);
    let receiver = DelayedReceiveSocket {
        binding: bind,
        delay: Duration::ZERO,
        started,
        outcome,
        wait_for_cancellation: false,
    };
    let Some(srv) = RunningServer::spawn(sid, server_config(sid)?, receiver, None)? else {
        return Ok(None);
    };
    srv.client.hello()?;
    srv.client.open_receive(bind)?;
    let remote = srv
        .client
        .receive_next()
        .err()
        .ok_or("expected remote error")?;
    let local = srv.join()?.err().ok_or("expected backend error")?;
    Ok(Some((remote, local)))
}

#[test]
fn backend_budget_ends_session() -> TestResult {
    if let Some((remote, local)) = backend_terminal_error(DelayedReceiveOutcome::Exhausted)? {
        assert!(matches!(remote, HelperError::RemoteBudgetExhausted));
        assert!(matches!(
            local,
            HelperError::Budget(l2_helper::BudgetError::Deadline)
        ));
    }
    Ok(())
}

#[test]
fn backend_identity_loss_ends_session() -> TestResult {
    if let Some(errors) = backend_terminal_error(DelayedReceiveOutcome::IdentityLost)? {
        for error in <[_; 2]>::from(errors) {
            assert!(matches!(
                error,
                HelperError::Binding(BindingError::IdentityLost)
            ));
        }
    }
    Ok(())
}
