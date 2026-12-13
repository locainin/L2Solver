use std::thread;
use std::time::Duration;

use l2_helper::{
    FrontendClient, HelperConfig, HelperError, HelperReplyKind, HelperServer,
    InterfaceBindingRequest, PeerIdentity, QueueReceiveSocket, SessionId, SessionLimits,
    SessionReport, SessionStop,
};

mod support;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Worker = thread::JoinHandle<Result<SessionReport, HelperError>>;

fn spawn_session(id: u8) -> TestResult<Option<(FrontendClient, Worker)>> {
    let Some((frontend, transport)) = support::pair()? else {
        return Ok(None);
    };
    let sid = SessionId::new([id; 16])?;
    let binding = InterfaceBindingRequest::new(1, 2, u32::from(id), 1)?;
    let cfg = HelperConfig::new(
        sid,
        PeerIdentity::current(),
        SessionLimits::new(1, 10, Duration::from_secs(5))?,
    );
    let server = HelperServer::new(cfg, transport, QueueReceiveSocket::new(binding, vec![])?)?;
    Ok(Some((
        FrontendClient::new(frontend, sid),
        thread::spawn(move || server.run()),
    )))
}

#[test]
fn helper_exit_allows_session_restart() -> TestResult {
    let Some((client, worker)) = spawn_session(20)? else {
        return Ok(());
    };
    drop(client);
    let first = worker.join().map_err(|_| "helper worker panicked")?;
    // Either channel can observe an abrupt frontend disconnect first
    assert!(
        matches!(
            first,
            Err(HelperError::FrontendClosed | HelperError::ControlChannelClosed)
        ),
        "unexpected helper result: {first:?}"
    );

    let Some((client, worker)) = spawn_session(21)? else {
        return Ok(());
    };
    assert_eq!(client.hello()?, HelperReplyKind::Ready);
    assert_eq!(client.cancel()?, HelperReplyKind::Cancelled);
    assert_eq!(
        worker.join().map_err(|_| "helper worker panicked")??.stop(),
        SessionStop::Cancelled
    );
    Ok(())
}
