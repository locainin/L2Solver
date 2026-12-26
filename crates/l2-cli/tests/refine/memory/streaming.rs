use std::{error::Error, fs};

use crate::arguments::RecoveryOptions;
use l2_workbench::job::{Job, MemoryBudget, MemoryClass, MemoryError};

fn gzip_payload(plaintext: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(plaintext)?;
    Ok(encoder.finish()?)
}

fn observe_stream_bytes(
    bytes: &[u8],
) -> Result<crate::refine::range_transform::Observation, Box<dyn Error>> {
    let mut observed = crate::refine::range_transform::ObservingReader::new(bytes, true);
    std::io::copy(&mut observed, &mut std::io::sink())?;
    observed
        .finish()
        .ok_or_else(|| "observation missing".into())
}

fn partial_stream_report(bytes: &[u8]) -> l2_workbench::artifact::ArtifactAnalysis {
    l2_workbench::artifact::ArtifactAnalysis {
        source_sha256: l2_workbench::sha256(bytes),
        source_length: bytes.len(),
        artifacts: Vec::new(),
        status: l2_workbench::artifact::AnalysisStatus::Partial,
        omissions: Vec::new(),
        region_transform_reports: Vec::new(),
        work_bytes: 0,
        zip_expanded_work_bytes: 0,
    }
}

#[test]
fn streaming_transform_admits_io_buffer_before_allocating_writer() -> Result<(), Box<dyn Error>> {
    use crate::refine::{
        analysis::AnalyzedSources,
        file_artifact::STREAM_METADATA_BYTES,
        policy::RefinePolicy,
        range_transform::{STREAM_IO_BUFFER_BYTES, StreamContext, StreamingBudget, append_streams},
    };
    use l2_workbench::{artifact::ArtifactAnalysisOptions, job::Counter};

    let bytes = gzip_payload(b"streaming io buffer admission payload")?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("payload.gz");
    fs::write(&path, &bytes)?;
    let input = crate::refine::prepare_input_set(&path)?;
    let sources = crate::refine::read_sources(&input, 1, 1, &Job::new("setup"))?;
    let source = sources.first().ok_or("source missing")?;
    let io_buffer_bytes = u64::try_from(STREAM_IO_BUFFER_BYTES)?;
    // Admit the stream metadata lease, then fall one byte short of the 64 KiB I/O buffer
    let memory = MemoryBudget::new(STREAM_METADATA_BYTES + io_buffer_bytes - 1);
    let mut report_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omission_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut analysis = AnalyzedSources::new(4096, 0, &memory)?;
    let mut report = partial_stream_report(&bytes);
    let policy = RefinePolicy::new(&RecoveryOptions::default(), false)?;
    let mut budget = StreamingBudget::new(&policy, &sources)?;
    let job = Job::new("stream io buffer admission");
    let error = append_streams(StreamContext {
        analysis: &mut analysis,
        input: &input,
        source_index: 0,
        source,
        observation: observe_stream_bytes(&bytes)?,
        report: &mut report,
        options: ArtifactAnalysisOptions::default(),
        job: &job,
        memory: &memory,
        report_memory: &mut report_memory,
        omission_memory: &mut omission_memory,
        budget: &mut budget,
        profile: crate::arguments::RecoveryProfile::Normal,
    })
    .err()
    .ok_or("streaming transform bypassed I/O buffer memory admission")?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { requested, .. }) if requested == io_buffer_bytes
    ));
    assert_eq!(
        job.snapshot()?
            .counters
            .get(&Counter::SourceReadBytes)
            .copied()
            .unwrap_or(0),
        0
    );
    drop((analysis, report_memory, omission_memory));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

fn derived_gzip_object(
    bytes: &[u8],
    memory: &MemoryBudget,
) -> Result<(crate::refine::range_transform::StreamObject, fs::File), Box<dyn Error>> {
    use crate::refine::{file_artifact::DerivedFile, range_transform::StreamObject};
    use l2_workbench::derivation::{Operation, StreamReceipt};
    use std::io::Write;

    let digest = l2_workbench::sha256(bytes);
    let mut spool = tempfile::tempfile()?;
    spool.write_all(bytes)?;
    let spool_probe = spool.try_clone()?;
    let receipt = StreamReceipt {
        operation: Operation::GzipDecompress {},
        input_length: bytes.len(),
        input_sha256: digest.clone(),
        output_length: bytes.len(),
        output_sha256: digest,
        work_bytes: bytes.len(),
    };
    let object = StreamObject {
        observation: observe_stream_bytes(bytes)?,
        derived: DerivedFile::new(
            spool,
            memory.try_reserve(MemoryClass::Executor, 0)?,
            vec![receipt],
        ),
    };
    Ok((object, spool_probe))
}

#[test]
fn streaming_derived_object_admits_combined_io_buffers_before_allocating()
-> Result<(), Box<dyn Error>> {
    use crate::refine::{
        analysis::AnalyzedSources,
        file_artifact::STREAM_METADATA_BYTES,
        policy::RefinePolicy,
        range_transform::{
            STREAM_IO_BUFFER_BYTES, StreamContext, StreamingBudget, transform_object,
        },
    };
    use l2_workbench::{artifact::ArtifactAnalysisOptions, derivation::Operation};
    use std::io::Seek;

    let bytes = gzip_payload(b"derived object io buffer admission payload")?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("payload.gz");
    fs::write(&path, &bytes)?;
    let input = crate::refine::prepare_input_set(&path)?;
    let sources = crate::refine::read_sources(&input, 1, 1, &Job::new("setup"))?;
    let source = sources.first().ok_or("source missing")?;
    let combined_io_bytes = u64::try_from(2 * STREAM_IO_BUFFER_BYTES)?;
    assert_eq!(combined_io_bytes, 128 * 1024);
    // Admit the child metadata lease, then fall one byte short of the 128 KiB reader+writer pair
    let memory = MemoryBudget::new(STREAM_METADATA_BYTES + combined_io_bytes - 1);
    let mut report_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omission_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut analysis = AnalyzedSources::new(4096, 0, &memory)?;
    let mut report = partial_stream_report(&bytes);
    let (object, mut spool_probe) = derived_gzip_object(&bytes, &memory)?;
    let policy = RefinePolicy::new(&RecoveryOptions::default(), false)?;
    let mut budget = StreamingBudget::new(&policy, &sources)?;
    let job = Job::new("derived stream io buffer admission");
    let mut context = StreamContext {
        analysis: &mut analysis,
        input: &input,
        source_index: 0,
        source,
        observation: observe_stream_bytes(&bytes)?,
        report: &mut report,
        options: ArtifactAnalysisOptions::default(),
        job: &job,
        memory: &memory,
        report_memory: &mut report_memory,
        omission_memory: &mut omission_memory,
        budget: &mut budget,
        profile: crate::arguments::RecoveryProfile::Normal,
    };
    let error = transform_object(&mut context, &object, &Operation::GzipDecompress {})
        .err()
        .ok_or("derived stream transform bypassed combined I/O buffer admission")?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { requested, .. }) if requested == combined_io_bytes
    ));
    // Denial happens before cloning or rewinding the spool for BufReader/BufWriter allocation
    assert_eq!(spool_probe.stream_position()?, u64::try_from(bytes.len())?);
    drop((
        spool_probe,
        object,
        analysis,
        report_memory,
        omission_memory,
    ));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}
