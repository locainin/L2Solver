use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{
    Arc,
    mpsc::{RecvTimeoutError, sync_channel},
};
use std::thread;
use std::time::Duration;

use l2_helper::{
    BindingError, BudgetError, CancellationToken, HelperError, HelperReplyKind,
    InterfaceBindingRequest, QueueReceiveSocket, ReceiveSocket, SessionStop, TransportError,
    decode_reply,
};
use l2_helper_protocol::MessageKind;

use super::{
    BlockingReceiveSocket, DelayedReceiveOutcome, DelayedReceiveSocket, RunningServer, TestResult,
    assert_no_error_reply, binding, config_with, send_msg, session,
};

const DEADLINE: Duration = Duration::from_secs(1);
const CLIENT_TIMEOUT: Duration = Duration::from_millis(1_800);
const RESULT_TIMEOUT: Duration = Duration::from_millis(1_800);
const REVALIDATION_DELAY: Duration = Duration::from_millis(1_200);

fn spawn_deadline(id: u8, receiver: impl ReceiveSocket) -> TestResult<Option<RunningServer>> {
    let sid = session(id)?;
    RunningServer::spawn(
        sid,
        config_with(sid, 10, 1_024, DEADLINE)?,
        receiver,
        Some(CLIENT_TIMEOUT),
    )
}

fn expect_deadline(
    srv: RunningServer,
    timeout: Duration,
    cancel_on_timeout: bool,
    msg: &str,
) -> TestResult {
    let RunningServer {
        client,
        raw,
        results,
        worker,
    } = srv;
    match results.recv_timeout(timeout) {
        Ok(result) => {
            assert!(matches!(
                result,
                Err(HelperError::Budget(BudgetError::Deadline))
            ));
            drop((client, raw));
            worker.join().map_err(|_| "helper worker panicked")?;
            Ok(())
        }
        Err(RecvTimeoutError::Timeout) => {
            if cancel_on_timeout {
                let _ = client.cancel();
            } else {
                drop((client, raw));
            }
            if results.recv_timeout(Duration::from_secs(1)).is_ok() {
                let _ = worker.join();
            }
            Err(msg.into())
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = worker.join();
            Err("helper result channel disconnected".into())
        }
    }
}

#[test]
fn idle_sessions_expire_before_and_after_open() -> TestResult {
    let bind = binding(80)?;
    let Some(idle_pre) = spawn_deadline(80, QueueReceiveSocket::new(bind, vec![])?)? else {
        return Ok(());
    };
    expect_deadline(
        idle_pre,
        Duration::from_millis(1_500),
        false,
        "helper did not enforce idle session deadline",
    )?;

    let bind = binding(86)?;
    let Some(idle_post) = spawn_deadline(86, QueueReceiveSocket::new(bind, vec![])?)? else {
        return Ok(());
    };
    assert_eq!(idle_post.client.hello()?, HelperReplyKind::Ready);
    assert_eq!(idle_post.client.open_receive(bind)?, HelperReplyKind::Ready);
    expect_deadline(
        idle_post,
        RESULT_TIMEOUT,
        false,
        "helper did not enforce post-open idle deadline",
    )
}

#[test]
fn slow_revalidation_does_not_emit_ready_or_empty() -> TestResult {
    for (id, slow_call, do_receive, msg) in [
        (
            87,
            2,
            false,
            "slow open revalidation did not finish the helper",
        ),
        (
            88,
            4,
            true,
            "slow post-receive revalidation did not finish the helper",
        ),
    ] {
        let bind = binding(id)?;
        let calls = Arc::new(AtomicUsize::new(0));
        let receiver = StagedRevalidationReceiveSocket {
            binding: bind,
            calls: Arc::clone(&calls),
            slow_call,
            fail_on_slow_call: false,
        };
        let Some(srv) = spawn_deadline(id, receiver)? else {
            return Ok(());
        };
        assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
        if do_receive {
            assert_eq!(srv.client.open_receive(bind)?, HelperReplyKind::Ready);
            assert!(srv.client.receive_next().is_err());
        } else {
            assert!(srv.client.open_receive(bind).is_err());
        }
        expect_deadline(srv, RESULT_TIMEOUT, true, msg)?;
        assert_eq!(calls.load(Ordering::Acquire), slow_call);
    }
    Ok(())
}

#[test]
fn deadline_cancels_without_emitting_empty() -> TestResult {
    let (sid, bind) = (session(81)?, binding(81)?);
    let Some(srv) = spawn_deadline(81, BlockingReceiveSocket { binding: bind })? else {
        return Ok(());
    };
    srv.client.hello()?;
    srv.client.open_receive(bind)?;
    send_msg(&srv.raw, false, MessageKind::ReceiveNext, sid, 3, &[])?;

    let RunningServer {
        client,
        raw,
        results,
        worker,
    } = srv;
    let result = match results.recv_timeout(Duration::from_millis(1_500)) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => {
            let _ = client.cancel();
            let cleanup = results
                .recv_timeout(Duration::from_secs(1))
                .map_err(|_| "cleanup failed")?;
            let _ = worker.join();
            assert!(matches!(cleanup, Ok(r) if r.stop() == SessionStop::Cancelled));
            return Err("helper deadline did not cancel its blocked receive".into());
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = worker.join();
            return Err("helper result channel disconnected".into());
        }
    };
    assert!(matches!(
        result,
        Err(HelperError::Budget(BudgetError::Deadline))
    ));
    // A receive that crossed the deadline must not publish a late Empty reply
    match raw.try_recv() {
        Ok(bytes) => assert_ne!(decode_reply(&bytes)?.kind(), HelperReplyKind::Empty),
        Err(TransportError::WouldBlock | TransportError::PeerClosed) => {}
        Err(error) => return Err(error.into()),
    }
    drop((client, raw));
    worker.join().map_err(|_| "helper worker panicked")?;
    Ok(())
}

#[test]
fn deadline_wins_over_delayed_backend_and_revalidation_errors() -> TestResult {
    let (sid, bind) = (session(90)?, binding(90)?);
    let (started_tx, started_rx) = sync_channel(1);
    let receiver = DelayedReceiveSocket {
        binding: bind,
        delay: Duration::from_millis(200),
        started: started_tx,
        outcome: DelayedReceiveOutcome::BackendError,
        wait_for_cancellation: true,
    };
    let Some(srv) = spawn_deadline(90, receiver)? else {
        return Ok(());
    };
    srv.client.hello()?;
    srv.client.open_receive(bind)?;
    send_msg(&srv.raw, false, MessageKind::ReceiveNext, sid, 3, &[])?;
    started_rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "receive backend did not start")?;
    let result = RunningServer::recv_and_join(&srv.results, srv.worker, Duration::from_secs(2))?;
    assert!(matches!(
        result,
        Err(HelperError::Budget(BudgetError::Deadline))
    ));
    assert_no_error_reply(&srv.raw)?;

    let (sid, bind) = (session(92)?, binding(92)?);
    let calls = Arc::new(AtomicUsize::new(0));
    let receiver = StagedRevalidationReceiveSocket {
        binding: bind,
        calls: Arc::clone(&calls),
        slow_call: 2,
        fail_on_slow_call: true,
    };
    let Some(srv) = spawn_deadline(92, receiver)? else {
        return Ok(());
    };
    srv.client.hello()?;
    let mut payload = [0_u8; InterfaceBindingRequest::ENCODED_LENGTH];
    bind.encode(&mut payload)?;
    send_msg(&srv.raw, false, MessageKind::OpenReceive, sid, 2, &payload)?;
    let result = RunningServer::recv_and_join(&srv.results, srv.worker, RESULT_TIMEOUT)?;
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert!(matches!(
        result,
        Err(HelperError::Budget(BudgetError::Deadline))
    ));
    assert_no_error_reply(&srv.raw)?;
    Ok(())
}

#[derive(Debug)]
struct StagedRevalidationReceiveSocket {
    binding: InterfaceBindingRequest,
    calls: Arc<AtomicUsize>,
    slow_call: usize,
    fail_on_slow_call: bool,
}

impl ReceiveSocket for StagedRevalidationReceiveSocket {
    fn binding(&self) -> InterfaceBindingRequest {
        self.binding
    }

    fn revalidate(&self) -> Result<(), BindingError> {
        if self.calls.fetch_add(1, Ordering::AcqRel) + 1 == self.slow_call {
            thread::sleep(REVALIDATION_DELAY);
            if self.fail_on_slow_call {
                return Err(BindingError::IdentityLost);
            }
        }
        Ok(())
    }

    fn receive(&mut self, _: &CancellationToken) -> Result<Option<Vec<u8>>, HelperError> {
        Ok(None)
    }
}
