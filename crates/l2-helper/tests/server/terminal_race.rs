use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use l2_helper::{HelperReplyKind, QueueReceiveSocket, SessionStop};

use super::{RunningServer, TestResult, binding, server_config, session};

#[test]
fn concurrent_close_winning_terminal_operation() -> TestResult {
    let (sid, bind) = (session(91)?, binding(91)?);
    let Some(srv) = RunningServer::spawn(
        sid,
        server_config(sid)?,
        QueueReceiveSocket::new(bind, vec![])?,
        Some(Duration::from_secs(1)),
    )?
    else {
        return Ok(());
    };
    srv.client.hello()?;
    let barrier = Arc::new(Barrier::new(2));
    let (workload_client, cancel_client) = (srv.client.try_clone()?, srv.client.try_clone()?);
    let close_barrier = Arc::clone(&barrier);
    let close = thread::spawn(move || {
        close_barrier.wait();
        workload_client.close()
    });
    let cancel = thread::spawn(move || {
        barrier.wait();
        cancel_client.cancel()
    });
    let close = close.join().map_err(|_| "close worker panicked")?;
    let cancel = cancel.join().map_err(|_| "cancel worker panicked")?;
    let report = srv.join()??;
    // The peer-state lock chooses one terminal transition, never both
    match report.stop() {
        SessionStop::Closed => {
            assert_eq!(close?, HelperReplyKind::Closed);
            assert!(cancel.is_err());
        }
        SessionStop::Cancelled => {
            assert_eq!(cancel?, HelperReplyKind::Cancelled);
            assert!(close.is_err());
        }
    }
    Ok(())
}
