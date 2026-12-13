use std::thread;
use std::time::Duration;

use l2_helper::{
    FrontendClient, HelperError, HelperReplyKind, InterfaceBindingRequest, SessionId,
    TransportError,
};
use l2_helper_protocol::MessageKind;

use super::{delayed, wire};

#[test]
fn pending_cancel_and_close_ack_lifecycle() -> wire::TestResult {
    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([81; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let (c_cancel, c_work) = (client.try_clone()?, client.try_clone()?);
    let cancel = thread::spawn(move || c_cancel.cancel());
    let (_, seq) = wire::recv_kind_seq(&control)?;
    let workload = thread::spawn(move || c_work.hello());
    assert!(matches!(
        workload.join().map_err(|_| "workload panicked")?,
        Err(HelperError::SessionStopping)
    ));
    wire::no_request(&data);
    wire::send_empty(&control, HelperReplyKind::Cancelled, session, seq)?;
    assert_eq!(
        cancel.join().map_err(|_| "cancel panicked")??,
        HelperReplyKind::Cancelled
    );

    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([83; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let clone = client.try_clone()?;
    let close_worker = thread::spawn(move || client.close());
    let (kind, seq) = wire::recv_kind_seq(&data)?;
    assert_eq!(kind, MessageKind::Close);
    wire::send_empty(&data, HelperReplyKind::Closed, session, seq)?;
    assert_eq!(
        close_worker.join().map_err(|_| "close panicked")??,
        HelperReplyKind::Closed
    );

    let binding = InterfaceBindingRequest::new(1, 2, 83, 1)?;
    wire::assert_workload_rejected(&clone, binding, |e| matches!(e, HelperError::SessionClosed));
    assert!(matches!(clone.cancel(), Err(HelperError::SessionClosed)));
    wire::no_request(&data);
    wire::no_request(&control);
    Ok(())
}

#[test]
fn peer_closed_and_would_block_recovery() -> wire::TestResult {
    let Some((frontend, data, _control)) = delayed::pair()? else {
        return Ok(());
    };
    drop(data);
    let client = FrontendClient::with_reply_timeout(
        frontend,
        SessionId::new([84; 16])?,
        Duration::from_millis(20),
    )?;
    assert!(matches!(
        client.hello(),
        Err(HelperError::Transport(TransportError::PeerClosed))
    ));
    assert!(matches!(
        client.try_clone()?.hello(),
        Err(HelperError::SessionPoisoned)
    ));

    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    wire::saturate(|| frontend.try_send(&[0x5a]), "data")?;
    let session = SessionId::new([85; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    assert!(matches!(
        client.hello(),
        Err(HelperError::Transport(TransportError::WouldBlock))
    ));
    wire::drain(&data)?;
    let worker = thread::spawn(move || client.hello());
    let (_, seq) = wire::recv_kind_seq(&data)?;
    wire::send_empty(&data, HelperReplyKind::Ready, session, seq)?;
    assert_eq!(
        worker.join().map_err(|_| "workload panicked")??,
        HelperReplyKind::Ready
    );
    drop(control);
    Ok(())
}
