//! Streaming and parallel chunked serialization for published blob records

use super::{
    arena_json::JsonArena,
    canonical::{BlobRecords, Pass},
    receipts::{DecodeScratch, Receipt},
    scratch::Scratch,
    view::View,
};
use crate::{
    evidence::{
        Case, GraphRead,
        case::payloads::{Descriptor, EXTERNAL},
    },
    job::MemoryBudget,
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    io::{self, Write},
    sync::{Mutex, mpsc},
};

const PARALLEL_MIN_BLOBS: usize = 16;
const PARALLEL_HEADROOM_MIN: u64 = 32 * 1024 * 1024;
const CHUNK_MAX_ITEMS: usize = 8;
const CHUNK_MAX_SCRATCH_BYTES: u64 = 1024 * 1024;

const WORKER_REUSABLE_LEASE_CAP: u64 = 2 * 1024 * 1024;

pub(super) fn write_blobs<W: Write>(
    blobs: &BlobRecords<'_>,
    pass: Pass,
    budget: Option<&MemoryBudget>,
    max_workers: usize,
    writer: &mut W,
) -> io::Result<()> {
    let workers = parallel_worker_count(blobs, budget, max_workers);
    if workers > 1
        && let View::Memory(case) = blobs.view
    {
        return write_blobs_parallel(case, blobs, pass, budget, workers, writer);
    }
    write_blobs_sequential(blobs, pass, writer)
}

fn parallel_worker_count(
    blobs: &BlobRecords<'_>,
    budget: Option<&MemoryBudget>,
    max_workers: usize,
) -> usize {
    if max_workers <= 1
        || !matches!(blobs.view, View::Memory(_))
        || blobs.index.len() < PARALLEL_MIN_BLOBS
    {
        return 1;
    }
    if let Some(budget) = budget {
        let Ok(snapshot) = budget.snapshot() else {
            return 1;
        };
        if snapshot.limit_bytes.saturating_sub(snapshot.used_bytes) < PARALLEL_HEADROOM_MIN {
            return 1;
        }
    }
    std::thread::available_parallelism().map_or(1, |n| n.get().min(max_workers))
}

fn write_blobs_sequential<W: Write>(
    blobs: &BlobRecords<'_>,
    pass: Pass,
    writer: &mut W,
) -> io::Result<()> {
    let mut decoder = DecodeScratch::new();
    let mut arena = JsonArena::new(blobs.scratch);
    let mut out = Vec::new();
    let mut first = true;
    for row in blobs.index.flags() {
        let (index, flags) = row?;
        out.clear();
        if matches!(pass, Pass::Identity) && !first {
            out.push(b',');
        }
        first = false;
        format_one_view(
            blobs.view,
            blobs,
            index,
            flags,
            pass,
            blobs.scratch,
            &mut decoder,
            &mut arena,
            &mut out,
        )?;
        writer.write_all(&out)?;
    }
    Ok(())
}

struct BlobJob<'a> {
    index: usize,
    id: &'a str,
    raw: &'a [u8],
    flags: Option<bool>,
    packed: Option<Receipt>,
    needs_comma: bool,
}

struct JobChunk<'a> {
    chunk_id: usize,
    jobs: Vec<BlobJob<'a>>,
}

#[expect(
    clippy::too_many_lines,
    reason = "Coordinates scoped worker threads, chunk batching, buffer recycling, and ordered flushing"
)]
fn write_blobs_parallel<W: Write>(
    case: &Case,
    blobs: &BlobRecords<'_>,
    pass: Pass,
    budget: Option<&MemoryBudget>,
    workers: usize,
    writer: &mut W,
) -> io::Result<()> {
    let max_in_flight = workers * 2;
    let (job_tx, job_rx) = mpsc::sync_channel::<JobChunk<'_>>(max_in_flight);
    let shared_rx = Mutex::new(job_rx);
    let (res_tx, res_rx) = mpsc::sync_channel::<(usize, io::Result<Vec<u8>>)>(max_in_flight);
    // Recycle chunk output buffers back to workers so jemalloc dirty_decay_ms=0
    // does not madvise/TLB-shootdown hundreds of MiB across threads
    let recycle_pool = Mutex::new(Vec::<Vec<u8>>::with_capacity(max_in_flight + workers));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let rx = &shared_rx;
            let tx = res_tx.clone();
            let recycle = &recycle_pool;
            scope.spawn(move || {
                let Ok(scratch) = Scratch::with_reusable_cap(budget, WORKER_REUSABLE_LEASE_CAP)
                else {
                    return;
                };
                let mut decoder = DecodeScratch::new();
                let mut arena = JsonArena::new(&scratch);
                loop {
                    let chunk = {
                        let Ok(guard) = rx.lock() else {
                            return;
                        };
                        guard.recv()
                    };
                    let Ok(chunk) = chunk else {
                        let _ = scratch.flush_reusable();
                        return;
                    };
                    let mut out = recycle
                        .lock()
                        .ok()
                        .and_then(|mut pool| pool.pop())
                        .unwrap_or_default();
                    out.clear();
                    let result = (|| {
                        for job in chunk.jobs {
                            if job.needs_comma {
                                out.push(b',');
                            }
                            format_one_memory(
                                case,
                                job,
                                pass,
                                &scratch,
                                &mut decoder,
                                &mut arena,
                                &mut out,
                            )?;
                        }
                        scratch.check()?;
                        Ok(out)
                    })();
                    if tx.send((chunk.chunk_id, result)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(res_tx);

        let mut ready = BTreeMap::<usize, io::Result<Vec<u8>>>::new();
        let mut next_chunk_id = 0usize;
        let mut next_to_write = 0usize;
        let mut in_flight = 0usize;
        let mut pending_jobs = Vec::with_capacity(CHUNK_MAX_ITEMS);
        let mut pending_scratch = 0u64;
        let mut first_blob = true;

        let dispatch_result: io::Result<()> = (|| {
            for row in blobs.index.flags() {
                let (index, flags) = row?;
                let blob = case
                    .blobs()
                    .get(index)
                    .ok_or_else(|| io::Error::other("missing blob"))?;
                let id = blob.id.as_str();
                if blobs.index.is_original(id)? {
                    return Err(io::Error::other("duplicate recovery receipt blob"));
                }
                let packed = blobs.index.report(Some(id))?.map(Cow::into_owned);
                let job_scratch = packed.as_ref().map_or_else(
                    || {
                        if flags.is_some() {
                            blob.bytes.len() as u64
                        } else {
                            0
                        }
                    },
                    Receipt::scratch_bytes,
                );
                let needs_comma = matches!(pass, Pass::Identity) && !first_blob;
                first_blob = false;

                if !pending_jobs.is_empty()
                    && (pending_jobs.len() >= CHUNK_MAX_ITEMS
                        || pending_scratch.saturating_add(job_scratch) > CHUNK_MAX_SCRATCH_BYTES)
                {
                    let chunk = JobChunk {
                        chunk_id: next_chunk_id,
                        jobs: std::mem::replace(
                            &mut pending_jobs,
                            Vec::with_capacity(CHUNK_MAX_ITEMS),
                        ),
                    };
                    next_chunk_id += 1;
                    pending_scratch = 0;
                    send_and_drain(
                        chunk,
                        &job_tx,
                        &res_rx,
                        &mut ready,
                        &mut in_flight,
                        max_in_flight,
                        &mut next_to_write,
                        &recycle_pool,
                        writer,
                    )?;
                }
                pending_scratch = pending_scratch.saturating_add(job_scratch);
                pending_jobs.push(BlobJob {
                    index,
                    id,
                    raw: blob.bytes.as_slice(),
                    flags,
                    packed,
                    needs_comma,
                });
            }
            if !pending_jobs.is_empty() {
                let chunk = JobChunk {
                    chunk_id: next_chunk_id,
                    jobs: pending_jobs,
                };
                send_and_drain(
                    chunk,
                    &job_tx,
                    &res_rx,
                    &mut ready,
                    &mut in_flight,
                    max_in_flight,
                    &mut next_to_write,
                    &recycle_pool,
                    writer,
                )?;
            }
            Ok(())
        })();

        drop(job_tx);
        if let Err(err) = dispatch_result {
            while res_rx.recv().is_ok() {}
            return Err(err);
        }
        while in_flight > 0 {
            let (id, result) = res_rx
                .recv()
                .map_err(|_| io::Error::other("blob worker exited unexpectedly"))?;
            in_flight -= 1;
            ready.insert(id, result);
            flush_ready(&mut ready, &mut next_to_write, &recycle_pool, writer)?;
        }
        Ok(())
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Coordinates bounded pipeline backpressure between feeder and ordered writer"
)]
fn send_and_drain<'a, W: Write>(
    chunk: JobChunk<'a>,
    job_tx: &mpsc::SyncSender<JobChunk<'a>>,
    res_rx: &mpsc::Receiver<(usize, io::Result<Vec<u8>>)>,
    ready: &mut BTreeMap<usize, io::Result<Vec<u8>>>,
    in_flight: &mut usize,
    max_in_flight: usize,
    next_to_write: &mut usize,
    recycle_pool: &Mutex<Vec<Vec<u8>>>,
    writer: &mut W,
) -> io::Result<()> {
    // Completed chunks still occupy the window until the ordered writer consumes them
    while *in_flight + ready.len() >= max_in_flight {
        let (id, result) = res_rx
            .recv()
            .map_err(|_| io::Error::other("blob worker exited unexpectedly"))?;
        *in_flight -= 1;
        ready.insert(id, result);
        flush_ready(ready, next_to_write, recycle_pool, writer)?;
    }
    while let Ok((id, result)) = res_rx.try_recv() {
        *in_flight -= 1;
        ready.insert(id, result);
        flush_ready(ready, next_to_write, recycle_pool, writer)?;
    }
    job_tx
        .send(chunk)
        .map_err(|_| io::Error::other("blob worker channel closed"))?;
    *in_flight += 1;
    Ok(())
}

fn flush_ready<W: Write>(
    ready: &mut BTreeMap<usize, io::Result<Vec<u8>>>,
    next_to_write: &mut usize,
    recycle_pool: &Mutex<Vec<Vec<u8>>>,
    writer: &mut W,
) -> io::Result<()> {
    while let Some(result) = ready.remove(next_to_write) {
        let mut bytes = result?;
        writer.write_all(&bytes)?;
        // Return bounded-capacity buffers to workers for reuse
        if bytes.capacity() <= 4 * 1024 * 1024
            && let Ok(mut pool) = recycle_pool.lock()
            && pool.len() < 24
        {
            bytes.clear();
            pool.push(bytes);
        }
        *next_to_write += 1;
    }
    Ok(())
}

fn format_one_memory(
    case: &Case,
    job: BlobJob<'_>,
    pass: Pass,
    scratch: &Scratch,
    decoder: &mut DecodeScratch,
    arena: &mut JsonArena<'_>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let inline = job.flags.is_some();
    let schema = job.flags.unwrap_or_default();
    if let Some(report) = job.packed {
        let _expanded = scratch.claim(report.scratch_bytes())?;
        let decode = matches!(pass, Pass::Identity) || inline;
        let is_external = job.raw.starts_with(EXTERNAL);
        // Pass::Identity verified resident immutable Case bytes; Pass::Output only reauthenticates external files
        let verify_sha = matches!(pass, Pass::Identity) || is_external;
        let decoded_slice = if is_external {
            let descriptor = Descriptor::parse(job.raw).map_err(io::Error::other)?;
            let _packed = scratch.claim(descriptor.length as u64)?;
            let package = case
                .payloads
                .read(job.index, &descriptor)
                .map_err(io::Error::other)?;
            if decode {
                Some(decoder.decode_into(&report, &package, verify_sha, !inline)?)
            } else {
                None
            }
        } else if decode {
            Some(decoder.decode_into(&report, job.raw, verify_sha, !inline)?)
        } else {
            None
        };
        return emit_blob_record(
            &report.id,
            report.length,
            decoded_slice.unwrap_or(&[]),
            inline,
            schema,
            pass,
            scratch,
            arena,
            out,
        );
    }
    emit_blob_record(
        job.id,
        job.raw.len(),
        job.raw,
        inline,
        schema,
        pass,
        scratch,
        arena,
        out,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Sequential fallback shares reusable decoder, arena, and output buffers across blobs"
)]
fn format_one_view(
    view: View<'_>,
    blobs: &BlobRecords<'_>,
    index: usize,
    flags: Option<bool>,
    pass: Pass,
    scratch: &Scratch,
    decoder: &mut DecodeScratch,
    arena: &mut JsonArena<'_>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let inline = flags.is_some();
    let schema = flags.unwrap_or_default();
    let mut disk_charge = None;
    let (id, length, mut raw_bytes) = match view {
        View::Memory(case) => {
            let blob = case
                .blobs()
                .get(index)
                .ok_or_else(|| io::Error::other("missing blob"))?;
            (
                Cow::Borrowed(blob.id.as_str()),
                blob.bytes.len(),
                Cow::Borrowed(blob.bytes.as_slice()),
            )
        }
        View::Disk(graph) => {
            let (id, length) = graph.blob_descriptor(index)?;
            (Cow::Owned(id), length, Cow::Owned(Vec::new()))
        }
    };
    let packed = blobs.index.report(Some(&id))?;
    if let View::Disk(graph) = view
        && (inline || packed.is_some())
    {
        disk_charge = Some(scratch.claim(length as u64)?);
        let buffer = raw_bytes.to_mut();
        buffer.try_reserve_exact(length).map_err(io::Error::other)?;
        while buffer.len() < length {
            let count = (length - buffer.len()).min(64 * 1024);
            buffer.extend(graph.blob_range(&id, buffer.len() as u64, count)?);
        }
    }
    if blobs.index.is_original(&id)? {
        return Err(io::Error::other("duplicate recovery receipt blob"));
    }
    if let Some(report) = packed {
        let _expanded = scratch.claim(report.scratch_bytes())?;
        let decode = matches!(pass, Pass::Identity) || inline;
        let is_external = raw_bytes.starts_with(EXTERNAL);
        let verify_sha =
            matches!(pass, Pass::Identity) || is_external || matches!(view, View::Disk(_));
        let decoded_slice = if is_external {
            let descriptor = Descriptor::parse(&raw_bytes).map_err(io::Error::other)?;
            let _packed = scratch.claim(descriptor.length as u64)?;
            let package = match view {
                View::Memory(case) => case
                    .payloads
                    .read(index, &descriptor)
                    .map_err(io::Error::other)?,
                View::Disk(graph) => graph.read_package(index, &descriptor)?,
            };
            if decode {
                Some(decoder.decode_into(&report, &package, verify_sha, !inline)?)
            } else {
                None
            }
        } else if decode {
            Some(decoder.decode_into(&report, &raw_bytes, verify_sha, !inline)?)
        } else {
            None
        };
        drop(disk_charge);
        return emit_blob_record(
            &report.id,
            report.length,
            decoded_slice.unwrap_or(&[]),
            inline,
            schema,
            pass,
            scratch,
            arena,
            out,
        );
    }
    let result = emit_blob_record(
        &id, length, &raw_bytes, inline, schema, pass, scratch, arena, out,
    );
    drop(disk_charge);
    result
}

#[expect(
    clippy::too_many_arguments,
    reason = "Direct byte emitter avoids intermediate serialization wrappers per blob"
)]
fn emit_blob_record(
    id: &str,
    length: usize,
    payload: &[u8],
    inline: bool,
    schema: bool,
    pass: Pass,
    scratch: &Scratch,
    arena: &mut JsonArena<'_>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let normalized = matches!(pass, Pass::Output);
    if normalized {
        out.extend_from_slice(b"{\"record\":\"blob\",\"value\":{\"id\":");
    } else {
        out.extend_from_slice(b"{\"id\":");
    }
    write_json_str(id, out)?;
    out.extend_from_slice(b",\"byte_length\":");
    write_usize(length, out);
    if inline {
        arena.parse(payload, scratch)?;
        if schema && normalized && arena.within_schema_depth() {
            out.extend_from_slice(b",\"schema_payload\":");
            arena.write_schema(payload, scratch, out)?;
        } else {
            out.extend_from_slice(b",\"inline_payload\":");
            arena.write_canonical(payload, out)?;
        }
    }
    if normalized {
        out.extend_from_slice(b"}}\n");
    } else {
        out.push(b'}');
    }
    Ok(())
}

fn write_json_str(value: &str, out: &mut Vec<u8>) -> io::Result<()> {
    if value.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
        out.push(b'"');
        out.extend_from_slice(value.as_bytes());
        out.push(b'"');
        return Ok(());
    }
    serde_json::to_writer(out, value).map_err(io::Error::other)
}

fn write_usize(value: usize, out: &mut Vec<u8>) {
    let mut buf = [0_u8; 20];
    let mut n = value;
    let mut pos = buf.len();
    loop {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            let [digit, ..] = (n % 10).to_le_bytes();
            *slot = b'0' + digit;
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(pos..) {
        out.extend_from_slice(digits);
    }
}

#[cfg(test)]
#[path = "../../../tests/evidence/published/blob_stream.rs"]
mod tests;
