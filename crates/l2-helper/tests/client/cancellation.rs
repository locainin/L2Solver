use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use l2_helper::{
    FrontendClient, HelperError, HelperReplyKind, InterfaceBindingRequest, ReplyErrorCode,
    SessionId, TransportError,
};
use l2_helper_protocol::MessageKind;

use super::{delayed, wire};

fn concurrent_cancel(callers: usize) -> wire::TestResult {
    let Some((frontend, _data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([40; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let barrier = Arc::new(Barrier::new(callers + 1));
    let mut workers = Vec::with_capacity(callers);
    for _ in 0..callers {
        let clone = client.try_clone()?;
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            clone.cancel()
        }));
    }
    barrier.wait();
    let (kind, seq) = wire::recv_kind_seq(&control)?;
    assert_eq!(kind, MessageKind::Cancel);
    // Hold the first reply while the other callers contend for the same channel
    thread::sleep(Duration::from_millis(30));
    wire::send_empty(&control, HelperReplyKind::Cancelled, session, seq)?;
    for worker in workers {
        assert_eq!(
            worker.join().map_err(|_| "cancel worker panicked")??,
            HelperReplyKind::Cancelled
        );
    }
    assert_eq!(client.cancel()?, HelperReplyKind::Cancelled);
    wire::no_request(&control);
    Ok(())
}

#[test]
fn shared_cancel_acknowledgement() -> wire::TestResult {
    concurrent_cancel(2)?;
    concurrent_cancel(3)
}

#[test]
fn acknowledged_cancel_workload_across_clones() -> wire::TestResult {
    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([49; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_millis(50))?;
    let clone = client.try_clone()?;
    let worker = thread::spawn(move || clone.cancel());
    wire::ack_cancel(&control, session)?;
    assert_eq!(
        worker.join().map_err(|_| "cancel worker panicked")??,
        HelperReplyKind::Cancelled
    );

    let clone = client.try_clone()?;
    let binding = InterfaceBindingRequest::new(1, 2, 3, 1)?;
    assert!(matches!(client.hello(), Err(HelperError::SessionClosed)));
    wire::assert_workload_rejected(&clone, binding, |e| matches!(e, HelperError::SessionClosed));
    assert_eq!(clone.cancel()?, HelperReplyKind::Cancelled);
    wire::no_request(&data);
    wire::no_request(&control);
    Ok(())
}

#[test]
fn failed_cancel_workload_not_retried() -> wire::TestResult {
    let Some((frontend, data, _control)) = delayed::pair()? else {
        return Ok(());
    };
    // Fill only the control queue so its next send fails before waiting for a reply
    wire::saturate(|| frontend.try_send_cancel(&[1]), "control")?;
    let client = FrontendClient::with_reply_timeout(
        frontend,
        SessionId::new([50; 16])?,
        Duration::from_millis(50),
    )?;
    for clone in [client.try_clone()?, client.try_clone()?] {
        assert!(matches!(
            clone.cancel(),
            Err(HelperError::Transport(TransportError::WouldBlock))
        ));
        assert!(matches!(clone.hello(), Err(HelperError::SessionPoisoned)));
    }
    wire::no_request(&data);
    Ok(())
}

#[test]
fn manual_cancel_share_control_request() -> wire::TestResult {
    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([41; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_millis(100))?;
    let c1 = client.try_clone()?;
    let workload = thread::spawn(move || c1.hello());
    wire::receive(&data)?;
    // Start cancellation near the workload deadline, leaving time for its own reply
    thread::sleep(Duration::from_millis(60));
    let c2 = client.try_clone()?;
    let cancel = thread::spawn(move || c2.cancel());
    let (_, seq) = wire::recv_kind_seq(&control)?;
    thread::sleep(Duration::from_millis(60));
    wire::send_empty(&control, HelperReplyKind::Cancelled, session, seq)?;

    assert_eq!(
        cancel.join().map_err(|_| "cancel worker panicked")??,
        HelperReplyKind::Cancelled
    );
    assert!(matches!(
        workload.join().map_err(|_| "workload worker panicked")?,
        Err(HelperError::ReplyTimeout)
    ));
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
    wire::no_request(&control);
    wire::no_request(&data);
    Ok(())
}

#[test]
fn failed_rejected_and_closed_cancel_failures_are_shared() -> wire::TestResult {
    let Some((frontend, _data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let client = FrontendClient::with_reply_timeout(
        frontend,
        SessionId::new([42; 16])?,
        Duration::from_millis(10),
    )?;
    assert!(matches!(client.cancel(), Err(HelperError::ReplyTimeout)));
    wire::receive(&control)?;
    assert!(matches!(
        client.try_clone()?.cancel(),
        Err(HelperError::ReplyTimeout)
    ));
    wire::no_request(&control);
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));

    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([48; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let c1 = client.try_clone()?;
    let first = thread::spawn(move || c1.cancel());
    let (_, seq) = wire::recv_kind_seq(&control)?;
    // A second caller arrives after the first request, before its rejection
    let c2 = client.try_clone()?;
    let second = thread::spawn(move || c2.cancel());
    wire::send_error(&control, session, seq, ReplyErrorCode::Protocol)?;
    for worker in [first, second] {
        assert!(matches!(
            worker.join().map_err(|_| "cancel worker panicked")?,
            Err(HelperError::InvalidRequest("helper rejected the request"))
        ));
    }
    wire::no_request(&control);
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
    wire::no_request(&data);

    let Some((frontend, _data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let client = FrontendClient::with_reply_timeout(
        frontend,
        SessionId::new([49; 16])?,
        Duration::from_secs(1),
    )?;
    let c1 = client.try_clone()?;
    let worker = thread::spawn(move || c1.cancel());
    wire::receive(&control)?;
    drop(control);
    let first = worker
        .join()
        .map_err(|_| "cancel worker panicked")?
        .err()
        .ok_or("cancel succeeded")?;
    let second = client.cancel().err().ok_or("cached cancel succeeded")?;
    assert!(matches!(first, HelperError::Transport(_)));
    assert_eq!(first.to_string(), second.to_string());
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
    Ok(())
}
