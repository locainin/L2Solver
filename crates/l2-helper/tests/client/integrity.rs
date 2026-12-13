use std::thread;
use std::time::Duration;

use l2_helper::{
    FrontendClient, HelperError, HelperReply, HelperReplyKind, InterfaceBindingRequest,
    ReplyErrorCode, SessionId,
};
use l2_helper_protocol::MessageKind;

use super::{delayed, wire};

#[test]
fn corrupt_replies_poison_clone_workload() -> wire::TestResult {
    let session = SessionId::new([43; 16])?;
    let valid = wire::encoded(&HelperReply::empty(HelperReplyKind::Ready, session, 1)?)?;
    let mut cases = Vec::new();
    for (offset, value) in [(0, 0), (5, 2), (12, 9), (35, 2), (7, 4), (7, 99)] {
        let mut bytes = valid.clone();
        *bytes.get_mut(offset).ok_or("corruption offset")? = value;
        cases.push(bytes);
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    cases.push(trailing);
    cases.push(valid.get(..20).ok_or("truncated header")?.to_vec());
    // The transport rejects oversized records before the reply decoder runs
    cases.push(vec![0; l2_helper::MAX_IPC_BYTES + 1]);

    let binding = InterfaceBindingRequest::new(10, 20, 43, 1)?;
    for reply in cases {
        let Some((frontend, data, control)) = delayed::pair()? else {
            return Ok(());
        };
        let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
        let clone = client.try_clone()?;
        let worker = thread::spawn(move || clone.hello());
        wire::receive(&data)?;
        wire::send_bytes(&data, &reply)?;
        // Poisoning must send cancellation, and its response must not recurse
        wire::ack_cancel(&control, session)?;
        assert!(
            worker
                .join()
                .map_err(|_| "workload worker panicked")?
                .is_err()
        );
        wire::assert_workload_rejected(&client, binding, |e| {
            matches!(e, HelperError::SessionPoisoned)
        });
        wire::no_request(&data);
        wire::no_request(&control);
    }
    Ok(())
}

#[test]
fn error_corrupt_control_and_queued_workload_poisoning() -> wire::TestResult {
    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([44; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let c1 = client.try_clone()?;
    let worker = thread::spawn(move || c1.receive_next());
    let (_, seq) = wire::recv_kind_seq(&data)?;
    wire::send_error(&data, session, seq, ReplyErrorCode::ReceiveNotOpen)?;
    wire::ack_cancel(&control, session)?;
    assert!(matches!(
        worker.join().map_err(|_| "worker panicked")?,
        Err(HelperError::ReceiveNotOpen)
    ));
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
    wire::no_request(&data);

    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let client = FrontendClient::with_reply_timeout(
        frontend,
        SessionId::new([45; 16])?,
        Duration::from_secs(1),
    )?;
    let c1 = client.try_clone()?;
    let worker = thread::spawn(move || c1.cancel());
    wire::receive(&control)?;
    wire::send_bytes(&control, b"bad reply")?;
    assert!(matches!(
        worker.join().map_err(|_| "cancel panicked")?,
        Err(HelperError::Reply(_))
    ));
    assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
    assert!(matches!(client.cancel(), Err(HelperError::Reply(_))));
    wire::no_request(&control);
    wire::no_request(&data);

    let Some((frontend, data, control)) = delayed::pair()? else {
        return Ok(());
    };
    let session = SessionId::new([46; 16])?;
    let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
    let (c1, c2) = (client.try_clone()?, client.try_clone()?);
    let first = thread::spawn(move || c1.hello());
    wire::receive(&data)?;
    let queued = thread::spawn(move || c2.receive_next());
    wire::send_bytes(&data, b"bad reply")?;
    wire::ack_cancel(&control, session)?;
    assert!(matches!(
        first.join().map_err(|_| "first panicked")?,
        Err(HelperError::Reply(_))
    ));
    assert!(matches!(
        queued.join().map_err(|_| "queued panicked")?,
        Err(HelperError::SessionPoisoned)
    ));
    wire::no_request(&data);
    Ok(())
}

#[test]
fn unexpected_reply_poison_workload_method() -> wire::TestResult {
    type Workload =
        fn(FrontendClient, InterfaceBindingRequest) -> thread::JoinHandle<Result<(), HelperError>>;
    let workloads: [(MessageKind, Workload); 4] = [
        (MessageKind::Hello, |c, _| {
            thread::spawn(move || c.hello().map(|_| ()))
        }),
        (MessageKind::OpenReceive, |c, b| {
            thread::spawn(move || c.open_receive(b).map(|_| ()))
        }),
        (MessageKind::ReceiveNext, |c, _| {
            thread::spawn(move || c.receive_next().map(|_| ()))
        }),
        (MessageKind::Close, |c, _| {
            thread::spawn(move || c.close().map(|_| ()))
        }),
    ];
    let session = SessionId::new([47; 16])?;
    let binding = InterfaceBindingRequest::new(10, 20, 47, 1)?;
    for (expected_kind, run_workload) in workloads {
        let Some((frontend, data, control)) = delayed::pair()? else {
            return Ok(());
        };
        let client = FrontendClient::with_reply_timeout(frontend, session, Duration::from_secs(1))?;
        let worker = run_workload(client.try_clone()?, binding);
        let (kind, seq) = wire::recv_kind_seq(&data)?;
        assert_eq!(kind, expected_kind);
        // Cancelled is valid framing but never a workload response
        wire::send_empty(&data, HelperReplyKind::Cancelled, session, seq)?;
        wire::ack_cancel(&control, session)?;
        assert!(matches!(
            worker.join().map_err(|_| "worker panicked")?,
            Err(HelperError::InvalidRequest(_))
        ));
        assert!(matches!(client.hello(), Err(HelperError::SessionPoisoned)));
        wire::no_request(&data);
    }
    Ok(())
}
