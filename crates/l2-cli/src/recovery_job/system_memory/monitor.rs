//! Observe kernel memory independently of progress rendering and cache writes

use super::Reader;
use crate::recovery_job::MEMORY_OBSERVATION_INTERVAL;
use l2_workbench::job::MemoryBudget;
use std::{
    error::Error,
    io,
    path::Path,
    sync::mpsc::{self, Sender},
    thread::{self, JoinHandle},
};

pub(in crate::recovery_job) struct Monitor {
    stop: Sender<()>,
    worker: Option<JoinHandle<Result<(), l2_workbench::job::MemoryError>>>,
}

impl Monitor {
    pub(in crate::recovery_job) fn start(memory: &MemoryBudget) -> Result<Self, Box<dyn Error>> {
        // Record the first attempt before recovery can admit a Case, even if the read fails
        observe(memory)?;
        let memory = memory.clone();
        let (stop, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("l2-memory-pressure".to_owned())
            .spawn(move || {
                loop {
                    match receiver.recv_timeout(MEMORY_OBSERVATION_INTERVAL) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => observe_ignoring_busy(&memory)?,
                    }
                }
                // Include final publication and cache-cleanup usage in the last snapshot
                observe_ignoring_busy(&memory)
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub(in crate::recovery_job) fn finish(mut self) -> Result<(), Box<dyn Error>> {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("memory observation worker panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // Signal and join the worker so an early return never leaks a background thread
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn observe_ignoring_busy(memory: &MemoryBudget) -> Result<(), l2_workbench::job::MemoryError> {
    match observe(memory) {
        Ok(()) | Err(l2_workbench::job::MemoryError::SystemObservationBusy) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(in crate::recovery_job) fn observe(
    memory: &MemoryBudget,
) -> Result<(), l2_workbench::job::MemoryError> {
    // Reopen proc metadata so moving the process between cgroups cannot leave an old path active
    memory.try_observe_system_memory_with(|| {
        Reader::open(Path::new("/proc/self")).and_then(|reader| reader.sample())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn monitor_drop_joins_worker_and_final_observe_ignores_busy() -> Result<(), Box<dyn Error>> {
        let budget = MemoryBudget::new(16 * 1024 * 1024);
        // Start and drop without calling finish(); Drop must join cleanly without hanging
        let monitor = Monitor::start(&budget)?;
        drop(monitor);

        // Hold the system observation slot in another thread to trigger SystemObservationBusy
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let budget_bg = budget.clone();
        let entered_bg = Arc::clone(&entered);
        let release_bg = Arc::clone(&release);
        let holder = thread::spawn(move || {
            let _ = budget_bg.try_observe_system_memory_with(|| -> io::Result<_> {
                entered_bg.wait();
                release_bg.wait();
                Reader::open(Path::new("/proc/self")).and_then(|reader| reader.sample())
            });
        });
        entered.wait();
        // observe_ignoring_busy must swallow SystemObservationBusy instead of failing shutdown
        observe_ignoring_busy(&budget)?;
        release.wait();
        let _ = holder.join();
        Ok(())
    }
}
