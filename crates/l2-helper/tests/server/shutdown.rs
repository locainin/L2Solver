use std::sync::mpsc::sync_channel;
use std::time::Duration;

use l2_helper::{
    ClientReply, HelperError, HelperReplyKind, QueueReceiveSocket, SessionStop, decode_reply,
};
use l2_helper_protocol::MessageKind;

use super::{
    DelayedReceiveOutcome, DelayedReceiveSocket, RunningServer, TestResult, assert_no_error_reply,
    binding, config_with, send_msg, server_config, session,
};

#[test]
fn genuine_control_not_data_shutdown() -> TestResult {
    let (sid, bind) = (session(85)?, binding(85)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        QueueReceiveSocket::new(bind, vec![])?,
        None,
    )?
    else {
        return Ok(());
    };
    send_msg(&srv.raw, true, MessageKind::Hello, sid, 1, &[])?;
    assert!(matches!(
        srv.join()?,
        Err(HelperError::InvalidRequest(
            "control channel only accepts cancel"
        ))
    ));
    Ok(())
}

#[test]
fn terminal_acknowledgements_survive_immediate_frontend_drop() -> TestResult {
    for (id, expected, frames, bytes) in [
        (82, SessionStop::Closed, 0, 0),
        (83, SessionStop::Cancelled, 0, 0),
        (86, SessionStop::Closed, 2, 5),
        (87, SessionStop::Cancelled, 2, 5),
    ] {
        let (sid, bind) = (session(id)?, binding(id)?);
        let Some(srv) = RunningServer::spawn(
            sid,
            config_with(sid, 2, 5, Duration::from_secs(5))?,
            QueueReceiveSocket::new(bind, vec![vec![1, 2], vec![3, 4, 5]])?,
            None,
        )?
        else {
            return Ok(());
        };
        if frames > 0 || expected == SessionStop::Closed {
            srv.client.hello()?;
        }
        if frames > 0 {
            srv.client.open_receive(bind)?;
            assert_eq!(srv.client.receive_next()?, ClientReply::Frame(vec![1, 2]));
            assert_eq!(
                srv.client.receive_next()?,
                ClientReply::Frame(vec![3, 4, 5])
            );
        }
        if expected == SessionStop::Closed {
            assert_eq!(srv.client.close()?, HelperReplyKind::Closed);
        } else {
            assert_eq!(srv.client.cancel()?, HelperReplyKind::Cancelled);
        }
        // Drop both frontend channels immediately after the terminal acknowledgement
        let RunningServer {
            client,
            raw,
            results,
            worker,
        } = srv;
        drop((client, raw));
        let result = RunningServer::recv_and_join(&results, worker, Duration::from_secs(1))?;
        let report = result?;
        assert_eq!(
            (report.stop(), report.frames(), report.bytes()),
            (expected, frames, bytes)
        );
    }
    Ok(())
}

#[test]
fn cancellation_wins_over_delayed_backend_peer_drop_and_deadline() -> TestResult {
    let cases = [
        (
            84,
            Duration::from_millis(200),
            Duration::from_secs(5),
            DelayedReceiveOutcome::Empty,
            true,
            Duration::from_secs(1),
        ),
        (
            89,
            Duration::from_millis(200),
            Duration::from_secs(5),
            DelayedReceiveOutcome::BackendError,
            false,
            Duration::from_secs(1),
        ),
        (
            93,
            Duration::from_millis(1_200),
            Duration::from_secs(1),
            DelayedReceiveOutcome::Empty,
            false,
            Duration::from_secs(2),
        ),
    ];
    for (id, delay, session_dur, outcome, drop_frontend, wait_timeout) in cases {
        let (sid, bind) = (session(id)?, binding(id)?);
        let (started_tx, started_rx) = sync_channel(1);
        let receiver = DelayedReceiveSocket {
            binding: bind,
            delay,
            started: started_tx,
            outcome,
            wait_for_cancellation: true,
        };
        let cfg = config_with(sid, 10, 1_024, session_dur)?;
        let Some(srv) = RunningServer::spawn(sid, cfg, receiver, None)? else {
            return Ok(());
        };
        assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
        assert_eq!(srv.client.open_receive(bind)?, HelperReplyKind::Ready);
        send_msg(&srv.raw, false, MessageKind::ReceiveNext, sid, 3, &[])?;
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| "receive backend did not start")?;
        assert_eq!(srv.client.cancel()?, HelperReplyKind::Cancelled);

        let RunningServer {
            client,
            raw,
            results,
            worker,
        } = srv;
        if drop_frontend {
            drop((client, raw));
            let result = RunningServer::recv_and_join(&results, worker, wait_timeout)?;
            assert!(matches!(result, Ok(report) if report.stop() == SessionStop::Cancelled));
        } else {
            let result = RunningServer::recv_and_join(&results, worker, wait_timeout)?;
            assert!(matches!(result, Ok(report) if report.stop() == SessionStop::Cancelled));
            assert_no_error_reply(&raw)?;
            drop((client, raw));
        }
    }
    Ok(())
}

#[test]
fn backend_error_without_stop_preserved() -> TestResult {
    let (sid, bind) = (session(91)?, binding(91)?);
    let (started_tx, started_rx) = sync_channel(1);
    let receiver = DelayedReceiveSocket {
        binding: bind,
        delay: Duration::ZERO,
        started: started_tx,
        outcome: DelayedReceiveOutcome::BackendError,
        wait_for_cancellation: false,
    };
    let Some(srv) = RunningServer::spawn(sid, server_config(sid)?, receiver, None)? else {
        return Ok(());
    };
    assert_eq!(srv.client.hello()?, HelperReplyKind::Ready);
    assert_eq!(srv.client.open_receive(bind)?, HelperReplyKind::Ready);
    send_msg(&srv.raw, false, MessageKind::ReceiveNext, sid, 3, &[])?;
    started_rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "receive backend did not start")?;

    let RunningServer {
        client,
        raw,
        results,
        worker,
    } = srv;
    let result = RunningServer::recv_and_join(&results, worker, Duration::from_secs(1))?;
    match result {
        Err(HelperError::Backend(error)) => {
            assert_eq!(error.to_string(), "delayed backend failure");
        }
        other => return Err(format!("unexpected helper result: {other:?}").into()),
    }
    let bytes = raw.try_recv()?;
    let reply = decode_reply(&bytes)?;
    assert_eq!(
        (reply.kind(), reply.payload()),
        (HelperReplyKind::Error, [0, 5].as_slice())
    );
    drop((client, raw));
    Ok(())
}
