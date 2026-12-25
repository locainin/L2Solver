use super::super::{run, structural_png};
use crate::arguments::{RecoveryOptions, RefineOptions};
use std::{error::Error, fs, io::Read};

#[test]
fn streamed_range_reader_checks_job_cancellation_between_reads() -> Result<(), Box<dyn Error>> {
    use crate::refine::{input::CancellableReader, read_budget::SourceReadBudget};
    use l2_workbench::{
        artifact::{ArtifactAnalysisOptions, analyze_artifacts_from_reader},
        job::{Counter, Job},
    };
    use std::io;

    const LENGTH: u64 = 1024 * 1024 * 1024;

    struct CancelAfterRead<'a> {
        job: &'a Job,
        reads: usize,
    }
    impl Read for CancelAfterRead<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            buffer.fill(0);
            self.job.request_cancel();
            Ok(buffer.len())
        }
    }
    let job = Job::new("cancel range read");
    let budget = SourceReadBudget::new(LENGTH + 1);
    budget.reserve(LENGTH + 1)?;
    let inner = CancelAfterRead {
        job: &job,
        reads: 0,
    };
    let mut reader = CancellableReader::new(inner, &job);
    let mut options = ArtifactAnalysisOptions::default();
    options.limits.max_input_bytes = 512;
    let error = analyze_artifacts_from_reader(&mut reader, usize::try_from(LENGTH)?, options)
        .err()
        .ok_or("cancelled range scan completed")?;
    assert!(error.to_string().contains("cancellation"));
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::SourceReadBytes),
        Some(&512)
    );
    Ok(())
}

#[test]
fn short_source_read_counts_only_bytes_actually_returned() -> Result<(), Box<dyn Error>> {
    use crate::refine::{input::CancellableReader, read_budget::SourceReadBudget};
    use l2_workbench::{
        artifact::{ArtifactAnalysisOptions, analyze_artifacts_from_reader},
        job::{Counter, Job},
    };

    let job = Job::new("short read");
    let budget = SourceReadBudget::new(4097);
    budget.reserve(4097)?;
    let mut reader = CancellableReader::new(std::io::Cursor::new(vec![1_u8; 17]), &job);
    assert!(
        analyze_artifacts_from_reader(&mut reader, 4096, ArtifactAnalysisOptions::default())
            .is_err()
    );
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::SourceReadBytes),
        Some(&17)
    );
    Ok(())
}

#[test]
fn exhausted_shared_case_memory_fails_without_publishing_a_result() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let inputs = directory.path().join("inputs");
    let destination = directory.path().join("result");
    fs::create_dir(&inputs)?;
    let mut artifacts = Vec::new();
    for index in 0_u8..2 {
        let mut bytes = Vec::new();
        for value in [index * 2, index * 2 + 1] {
            let mut png = structural_png()?;
            let end = png.len().checked_sub(12).ok_or("missing PNG end")?;
            png.truncate(end);
            super::super::append_png_chunk(&mut png, *b"tEXt", &[value; 40])?;
            super::super::append_png_chunk(&mut png, *b"IEND", &[])?;
            bytes.extend_from_slice(&png);
        }
        bytes.resize(251, 0);
        let name = format!("source-{index}.bin");
        fs::write(inputs.join(&name), &bytes)?;
        artifacts.push(serde_json::json!({"file": name, "byte_length": bytes.len()}));
    }
    fs::write(inputs.join("small.bin"), vec![3_u8; 100])?;
    artifacts.push(serde_json::json!({"file": "small.bin", "byte_length": 100}));
    fs::write(
        inputs.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "artifacts": artifacts
        }))?,
    )?;
    let options = RefineOptions {
        input: inputs,
        output: Some(destination.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            memory_limit: 1000,
            ..RecoveryOptions::default()
        },
    };
    let error = run(&options, &mut Vec::new())
        .err()
        .ok_or("case memory pressure was ignored")?;
    assert!(matches!(
        error.downcast_ref::<l2_workbench::job::MemoryError>(),
        Some(l2_workbench::job::MemoryError::Limit { .. })
    ));
    assert!(!destination.exists(), "memory pressure published a result");
    Ok(())
}

#[test]
fn exhausted_case_marks_a_later_memory_source_partial() -> Result<(), Box<dyn Error>> {
    use crate::refine::{
        analysis::analyze_sources, input::prepare_input_set, policy::RefinePolicy,
    };
    use l2_workbench::{
        artifact::AnalysisOmission,
        job::{Job, Phase},
    };

    let directory = tempfile::tempdir()?;
    let input = directory.path().join("input.bin");
    let png = structural_png()?;
    fs::write(&input, &png)?;
    let set = prepare_input_set(&input)?;
    let sources = [
        super::super::loaded_source("first", &png),
        super::super::loaded_source("second", b"later"),
    ];
    let recovery = RecoveryOptions::default();
    let mut policy = RefinePolicy::new(&recovery, false)?;
    policy.case_blob_limit = png.len();
    let job = Job::new("case limit");
    job.start(Phase::Expansion, None)?;
    job.start(Phase::TransformDiscovery, Some(2))?;
    let report = analyze_sources(
        &sources,
        &set,
        &policy,
        &recovery,
        None,
        &job,
        &l2_workbench::job::MemoryBudget::new(u64::MAX),
    )?;
    let later = report.source_records.get(1).ok_or("later source missing")?;
    assert!(later.omissions.iter().any(|omission| matches!(omission, AnalysisOmission::CaseBlobLimit { maximum } if *maximum == png.len())));
    assert_eq!(later.work_bytes_charged, Some(b"later".len()));
    assert!(!report.complete);
    Ok(())
}

#[test]
fn range_source_omission_memory_remains_charged_while_source_record_is_live()
-> Result<(), Box<dyn Error>> {
    use crate::refine::{
        analysis::analyze_sources, input::prepare_input_set, policy::RefinePolicy,
    };
    use l2_workbench::{
        artifact::AnalysisOmission,
        job::{Job, MemoryBudget, Phase},
    };

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("source.bin");
    fs::write(&path, [0x91; 8192])?;
    let input = prepare_input_set(&path)?;
    let job = Job::new("retained range source omissions");
    job.start(Phase::Expansion, None)?;
    job.start(Phase::TransformDiscovery, Some(1))?;
    let sources = super::super::read_sources(&input, 1, 1, &job)?;
    let recovery = RecoveryOptions::default();
    let policy = RefinePolicy::new(&recovery, false)?;
    let memory = MemoryBudget::new(8 * 1024 * 1024);
    let mut analyzed = analyze_sources(&sources, &input, &policy, &recovery, None, &job, &memory)?;
    let record = analyzed
        .source_records
        .pop()
        .ok_or("source record missing")?;
    assert!(
        record
            .omissions
            .iter()
            .any(|omission| matches!(omission, AnalysisOmission::SourceStreamTransform { .. }))
    );
    let records = record.omissions.capacity() * std::mem::size_of::<AnalysisOmission>();
    let messages = record
        .omissions
        .iter()
        .map(|omission| match omission {
            AnalysisOmission::SourceStreamTransform { reason, .. }
            | AnalysisOmission::SourceRangeValidationLimit { reason, .. } => reason.capacity(),
            _ => 0,
        })
        .sum::<usize>();
    let metadata = record.label.capacity()
        + record.sha256.as_ref().map_or(0, String::capacity)
        + record.reason.as_ref().map_or(0, String::capacity);
    let minimum = u64::try_from(records + messages + metadata)?;
    let live = memory.snapshot()?.used_bytes;
    assert!(live >= minimum);
    drop(record);
    assert!(memory.snapshot()?.used_bytes <= live - minimum);
    drop(analyzed);
    Ok(())
}
