#[path = "../../../../tests/fixtures/truncated_tcp.rs"]
mod fixture;

use super::Reconstructor;
use crate::{
    job::{MemoryBudget, MemoryClass},
    tcp_range::Span,
};
use std::{
    cell::RefCell,
    error::Error,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

struct Probe {
    entered: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}

thread_local! {
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

// Pause before the span and its byte buffer are released
impl Drop for Span {
    fn drop(&mut self) {
        PROBE.with(|slot| {
            if let Some(probe) = slot.borrow_mut().take() {
                let _ = probe.entered.send(());
                let _ = probe.resume.recv_timeout(Duration::from_secs(5));
            }
        });
    }
}

#[test]
fn lease_drop_order() -> Result<(), Box<dyn Error>> {
    let mut reconstructor = Reconstructor::new();
    reconstructor.observe(1, &fixture::tcp(100, 2, b"", 0)?)?;
    reconstructor.observe(2, &fixture::tcp(101, 0x18, b"abcdef", 0)?)?;

    let budget = MemoryBudget::new(1_000_000);
    let lease = budget.try_reserve(MemoryClass::Base, 0)?;
    let report = reconstructor.finish_with_memory(Some(lease))?;
    let retained = budget.snapshot()?.used(MemoryClass::Base);
    assert!(retained > 0);
    let _other = budget.try_reserve(MemoryClass::Cache, 1_000_000 - retained)?;

    let waiting_budget = budget.clone();
    let waiter = thread::spawn(move || {
        waiting_budget.wait_reserve(
            MemoryClass::Executor,
            1,
            None,
            Instant::now() + Duration::from_secs(5),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while budget.snapshot()?.waiting == 0 {
        if Instant::now() >= deadline {
            return Err("worker did not start waiting".into());
        }
        thread::yield_now();
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let dropper = thread::spawn(move || {
        PROBE.with(|slot| {
            *slot.borrow_mut() = Some(Probe {
                entered: entered_tx,
                resume: resume_rx,
            });
        });
        drop(report);
    });
    entered_rx.recv_timeout(Duration::from_secs(5))?;
    let base_during_span_drop = budget.snapshot()?.used(MemoryClass::Base);
    let admitted_while_live = budget.try_reserve(MemoryClass::Case, 1).is_ok();

    resume_tx.send(())?;
    dropper.join().map_err(|_| "drop worker panicked")?;
    drop(waiter.join().map_err(|_| "waiting worker panicked")??);
    assert!(
        base_during_span_drop > 0,
        "span allocation outlived its memory lease"
    );
    assert!(
        !admitted_while_live,
        "memory was admitted while the charged span was live"
    );
    Ok(())
}
