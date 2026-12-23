use super::discover::{collect_with_connection, finish_connection};
use std::future::Future;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug)]
struct DropSignal(Arc<AtomicBool>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn spawn_pending_worker(dropped: &Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    let signal = DropSignal(Arc::clone(dropped));
    tokio::spawn(async move {
        let _signal = signal;
        std::future::pending::<()>().await;
    })
}

fn block_on_test<F: Future<Output = TestResult>>(timed: bool, fut: F) -> TestResult {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    if timed {
        builder.enable_time();
    }
    builder.build()?.block_on(fut)
}

async fn wait_flag(flag: &AtomicBool, msg: &'static str) -> TestResult {
    tokio::time::timeout(Duration::from_millis(100), async {
        while !flag.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| msg.into())
}

#[test]
fn finish_and_failed_connection_outcomes() -> TestResult {
    block_on_test(false, async {
        finish_connection(tokio::spawn(std::future::pending::<()>())).await?;
        let task = tokio::spawn(async {});
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
        finish_connection(task).await?;

        // Wait for the failure before cleanup so abort cannot win the race
        let failed = tokio::spawn(async {
            std::panic::resume_unwind(Box::new("worker stopped"));
        });
        while !failed.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            finish_connection(failed).await,
            Err(crate::DiscoveryError::Netlink(message))
                if message.contains("connection worker failed") && message.contains("worker stopped")
        ));
        Ok(())
    })
}

#[test]
fn deadline_and_drop_abort_connection_worker() -> TestResult {
    block_on_test(true, async {
        let dropped = Arc::new(AtomicBool::new(false));
        let deadline = tokio::time::timeout(
            Duration::from_millis(10),
            collect_with_connection(
                spawn_pending_worker(&dropped),
                std::future::pending::<Result<(), crate::DiscoveryError>>(),
            ),
        )
        .await;
        assert!(deadline.is_err(), "deadline did not cancel the collection");
        wait_flag(&dropped, "worker detached after deadline").await?;

        let dropped = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let started_clone = Arc::clone(&started);
        let collection = tokio::spawn(collect_with_connection(
            spawn_pending_worker(&dropped),
            async move {
                started_clone.store(true, Ordering::Release);
                std::future::pending::<Result<(), crate::DiscoveryError>>().await
            },
        ));
        wait_flag(&started, "collection did not start").await?;
        collection.abort();
        let _ = collection.await;
        wait_flag(&dropped, "worker detached after drop").await
    })
}

#[test]
fn collection_outcomes_stop_connection_worker() -> TestResult {
    block_on_test(false, async {
        let dropped = Arc::new(AtomicBool::new(false));
        let ok = collect_with_connection(spawn_pending_worker(&dropped), async {
            Ok::<_, crate::DiscoveryError>(42)
        })
        .await?;
        assert_eq!(ok, 42);
        assert!(dropped.load(Ordering::Acquire));

        let dropped = Arc::new(AtomicBool::new(false));
        let err = collect_with_connection(spawn_pending_worker(&dropped), async {
            Err::<(), _>(crate::DiscoveryError::Netlink(
                "simulated collection failure".into(),
            ))
        })
        .await;
        assert!(matches!(
            err,
            Err(crate::DiscoveryError::Netlink(reason)) if reason == "simulated collection failure"
        ));
        assert!(dropped.load(Ordering::Acquire));
        Ok(())
    })
}
