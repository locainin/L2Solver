use super::{JobChunk, send_and_drain};
use std::{
    collections::BTreeMap,
    io,
    sync::{Mutex, mpsc},
};

#[test]
fn delayed_first_chunk_keeps_the_dispatch_window_full() {
    let (jobs, queued) = mpsc::sync_channel(2);
    let (results, rx) = mpsc::channel();
    // Chunk one finished first. Losing the worker for chunk zero must stop dispatch
    drop(results);
    let mut ready = BTreeMap::from([(1, Ok(vec![1]))]);
    let mut active = 1;
    let mut next = 0;
    let result = send_and_drain(
        JobChunk {
            chunk_id: 2,
            jobs: vec![],
        },
        &jobs,
        &rx,
        &mut ready,
        &mut active,
        2,
        &mut next,
        &Mutex::default(),
        &mut io::sink(),
    );
    assert!(result.is_err());
    assert!(queued.try_recv().is_err());
}
