//! Parse and hash one bounded snapshot at a time, in sensor order

use super::{Report, Sensor, bounded_json, input, output};
use sha2::{Digest, Sha256};
use std::{
    cell::OnceCell,
    error::Error,
    sync::{Arc, mpsc},
    thread,
};

struct Worker {
    input: mpsc::SyncSender<Arc<Vec<u8>>>,
    result: mpsc::Receiver<[u8; 32]>,
}

impl Worker {
    fn start<'scope>(scope: &'scope thread::Scope<'scope, '_>) -> Option<Self> {
        if thread::available_parallelism().ok()?.get() == 1 {
            return None;
        }
        let (input, requests) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (results, result) = mpsc::sync_channel(1);
        // At most one request is outstanding. Dropping the reader ends the loop
        thread::Builder::new()
            .spawn_scoped(scope, move || {
                while let Ok(bytes) = requests.recv() {
                    let digest = Sha256::digest(bytes.as_slice());
                    // Release the shared buffer before the next read can resize it
                    drop(bytes);
                    if results.send(digest.into()).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Self { input, result })
    }
}

pub(super) struct Reader<'scope, 'env> {
    scope: &'scope thread::Scope<'scope, 'env>,
    bytes: Arc<Vec<u8>>,
    worker: OnceCell<Option<Worker>>,
}

impl<'scope, 'env> Reader<'scope, 'env> {
    pub(super) fn new(scope: &'scope thread::Scope<'scope, 'env>) -> Self {
        Self {
            scope,
            bytes: Arc::default(),
            worker: OnceCell::new(),
        }
    }

    pub(super) fn read<'a>(
        &mut self,
        file: input::InputFile,
        label: &'a str,
    ) -> Result<Sensor<'a>, Box<dyn Error>> {
        const PARALLEL_BYTES: usize = 512 * 1024;
        let limit = u64::try_from(output::MAX_SURVEY_JSON_BYTES)?;
        let bytes = Arc::get_mut(&mut self.bytes).ok_or("report buffer still in use")?;
        // Metadata is only a capacity hint. The read probes beyond the limit even for a growing file
        if let Ok(metadata) = file.metadata() {
            let capacity = usize::try_from(metadata.len().min(limit))? + 1;
            bytes.try_reserve_exact(capacity.saturating_sub(bytes.len()))?;
        }
        bounded_json::read_into(file, limit, bytes)?;
        // Create at most one worker, and only when a report is large enough
        let worker = if bytes.len() >= PARALLEL_BYTES {
            self.worker
                .get_or_init(|| Worker::start(self.scope))
                .as_ref()
        } else {
            None
        };
        if let Some(worker) = worker {
            worker
                .input
                .send(Arc::clone(&self.bytes))
                .map_err(|_| "report digest worker failed")?;
        }
        let report: Report =
            serde_json::from_slice(&self.bytes).map_err(|_| "invalid assessment report")?;
        let digest = match worker {
            Some(worker) => worker
                .result
                .recv()
                .map_err(|_| "report digest worker failed")?,
            None => Sha256::digest(self.bytes.as_slice()).into(),
        };
        report.summarize(label, l2_core::hex::encode_hex(&digest))
    }
}
