use std::{error::Error, fs};

use crate::arguments::{RecoveryOptions, RefineOptions};
use l2_workbench::job::{Job, MemoryBudget, MemoryClass, MemoryError};

#[test]
fn range_scanner_scratch_shares_the_job_budget_and_fails_before_publication()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("large.bin");
    let output = directory.path().join("result");
    fs::File::create(&input)?.set_len(5 * 1024 * 1024)?;
    let options = RefineOptions {
        input,
        output: Some(output.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            memory_limit: 8 * 1024 * 1024,
            ..RecoveryOptions::default()
        },
    };
    let budget = MemoryBudget::new(options.recovery.memory_limit);
    let held = budget.try_reserve(MemoryClass::Cache, 6 * 1024 * 1024)?;
    let error = crate::refine::run_with_memory_budget(
        &options,
        &mut Vec::new(),
        &Job::new("blocked range scan"),
        &budget,
    )
    .err()
    .ok_or("range scan ignored shared pressure")?;
    assert!(matches!(
        error.downcast_ref::<MemoryError>(),
        Some(MemoryError::Limit { .. })
    ));
    assert!(!output.exists());
    drop(held);
    assert!(!crate::refine::run_with_memory_budget(
        &options,
        &mut Vec::new(),
        &Job::new("range scan retry"),
        &budget
    )?);
    let snapshot = budget.snapshot()?;
    assert!(snapshot.peak_bytes > 6 * 1024 * 1024 && snapshot.peak_bytes <= snapshot.limit_bytes);
    assert_eq!(snapshot.used_bytes, 0);
    Ok(())
}

#[test]
fn range_scan_does_not_reserve_unused_maximum_output() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("large.bin");
    let output = directory.path().join("result");
    fs::File::create(&input)?.set_len(5 * 1024 * 1024)?;
    let mut options = RefineOptions {
        input,
        output: Some(output.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            memory_limit: 8 * 1024 * 1024,
            ..RecoveryOptions::default()
        },
    };
    let budget = MemoryBudget::new(options.recovery.memory_limit);
    let held = budget.try_reserve(MemoryClass::Cache, 4 * 1024 * 1024)?;
    assert!(!crate::refine::run_with_memory_budget(
        &options,
        &mut Vec::new(),
        &Job::new("bounded range scan"),
        &budget
    )?);
    assert!(output.join("manifest.json").is_file());
    assert_eq!(budget.snapshot()?.used_bytes, held.bytes());
    let first: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json"))?)?;
    drop(held);
    let retry = directory.path().join("retry");
    options.output = Some(retry.clone());
    assert!(!crate::refine::run_with_memory_budget(
        &options,
        &mut Vec::new(),
        &Job::new("uncontended range scan"),
        &budget
    )?);
    let second: serde_json::Value =
        serde_json::from_slice(&fs::read(retry.join("manifest.json"))?)?;
    assert_eq!(first.get("sources"), second.get("sources"));
    assert_eq!(first.get("artifacts"), second.get("artifacts"));
    Ok(())
}

#[test]
fn range_zip_expansion_is_admitted_before_member_reads_and_retries_without_omissions()
-> Result<(), Box<dyn Error>> {
    use l2_workbench::artifact::{ArtifactAnalysisOptions, analyze_artifacts};
    use l2_workbench::job::Counter;

    let directory = tempfile::tempdir()?;
    let input_path = directory.path().join("large.zip");
    let png = super::super::structural_png()?;
    super::super::large_formats::write_large_archive(&input_path, 7, &png)?;
    let source_length = usize::try_from(fs::metadata(&input_path)?.len())?;
    let digest = l2_workbench::sha256(&fs::read(&input_path)?);
    let options = ArtifactAnalysisOptions::default();
    let mut report = analyze_artifacts(b"", options)?;
    report.source_sha256.clone_from(&digest);
    report.source_length = source_length;

    // Keep parser work eligible so that a work omission cannot hide missing memory admission
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let job = Job::new("ZIP member pressure");
    let input =
        crate::refine::input::prepare_input_set_with_limit(&input_path, u64::MAX, &job, &memory)?;
    let mut file = fs::File::open(&input_path)?;
    let mut retained = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omissions = memory.try_reserve(MemoryClass::Executor, 0)?;
    let held = memory.try_reserve(MemoryClass::Cache, 11 * 1024 * 1024)?;
    let before = memory.snapshot()?.used_bytes;
    let error = crate::refine::range_zip::inspect(
        &mut file,
        source_length,
        &digest,
        &mut report,
        options,
        &input,
        &job,
        &mut retained,
        &mut omissions,
    )
    .err()
    .ok_or("ZIP expansion ignored shared pressure")?;
    assert!(matches!(
        error.downcast_ref::<MemoryError>(),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(report.zip_expanded_work_bytes, 0);
    assert_eq!(report.omissions.len(), 0);
    let reads = job
        .snapshot()?
        .counters
        .get(&Counter::SourceReadBytes)
        .copied()
        .unwrap_or(0);
    assert!(
        reads < 2 * 1024 * 1024,
        "member was read before admission: {reads}"
    );
    assert_eq!(memory.snapshot()?.used_bytes, before);

    drop(held);
    let archive = crate::refine::range_zip::inspect(
        &mut file,
        source_length,
        &digest,
        &mut report,
        options,
        &input,
        &job,
        &mut retained,
        &mut omissions,
    )?
    .ok_or("retry did not inspect the ZIP")?;
    assert_eq!(archive.extracted_entry_count, 2);
    assert_eq!(archive.omitted_entry_count, 0);
    let [large, small] = archive.entries.as_slice() else {
        return Err("expected both ZIP members".into());
    };
    let large = large.content.as_deref().ok_or("large member is missing")?;
    assert_eq!(large.len(), 320 * 16 * 1024);
    assert!(large.iter().all(|byte| *byte == 7));
    assert_eq!(small.content.as_deref(), Some(png.as_slice()));
    assert!(retained.bytes() >= u64::try_from(large.len())?);
    drop(archive);
    drop(retained);
    drop(omissions);
    drop(input);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn refinement_vector_growth_requires_memory_for_both_live_buffers() -> Result<(), Box<dyn Error>> {
    let budget = MemoryBudget::new(128);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let mut values = Vec::<u64>::new();
    crate::refine::analysis_memory::grow_vec(&mut values, &mut lease, 1)?;
    values.extend([1, 2, 3, 4]);
    crate::refine::analysis_memory::grow_vec(&mut values, &mut lease, 1)?;
    assert!(budget.snapshot()?.peak_bytes >= 96);
    assert_eq!(values, [1, 2, 3, 4]);
    values.extend([5, 6, 7, 8]);
    let old_charge = lease.bytes();
    let blocker = budget.try_reserve(MemoryClass::Cache, 128 - old_charge)?;
    let error = crate::refine::analysis_memory::grow_vec(&mut values, &mut lease, 1)
        .err()
        .ok_or("replacement bypassed the shared memory limit")?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(values, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(lease.bytes(), old_charge);
    drop(blocker);
    drop(values);
    drop(lease);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn zip_member_analysis_requires_memory_before_copying_the_member() -> Result<(), Box<dyn Error>> {
    use l2_workbench::artifact::{
        ArtifactAnalysisOptions, analyze_artifacts,
        zip::{ZipArtifactLimits, inspect_zip_at_depth_with_memory},
    };
    use std::io::{Cursor, Write};

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer.start_file("payload.bin", stored)?;
    writer.write_all(&[0x91])?;
    let archive_bytes = writer.finish()?.into_inner();
    let memory = MemoryBudget::new(2 * 1024 * 1024);
    let mut retained = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omissions = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut work = 1024;
    let archive = inspect_zip_at_depth_with_memory(
        &archive_bytes,
        ZipArtifactLimits::default(),
        0,
        &mut work,
        &mut retained,
    )?;
    let options = ArtifactAnalysisOptions::default();
    let mut report = analyze_artifacts(b"", options)?;
    report.artifacts.clear();
    report.omissions.clear();
    let snapshot = memory.snapshot()?;
    let blocker = memory.try_reserve(
        MemoryClass::Cache,
        snapshot.limit_bytes - snapshot.used_bytes,
    )?;
    let error = crate::refine::range_members::append_members(
        &mut report,
        archive,
        0,
        options,
        &mut omissions,
    )
    .err()
    .ok_or("member analysis copied bytes despite exhausted shared memory")?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(report.artifacts.len(), 0);
    drop(blocker);
    Ok(())
}

#[test]
fn failed_zip_read_retains_expansion_work_already_charged() -> Result<(), Box<dyn Error>> {
    use l2_workbench::{
        artifact::{ArtifactAnalysisOptions, analyze_artifacts},
        job::{Counter, cache::SourceFingerprint},
    };
    use std::io::Write;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("archive.zip");
    let mut writer = zip::ZipWriter::new(fs::File::create(&path)?);
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer.start_file("small.bin", stored)?;
    writer.write_all(b"small member")?;
    writer.start_file("large.bin", stored)?;
    for _ in 0..128 {
        writer.write_all(&[7_u8; 16 * 1024])?;
    }
    writer.finish()?.sync_all()?;
    let bytes = fs::read(&path)?;
    let length = u64::try_from(bytes.len())?;
    let read_limit = length
        .checked_add(1)
        .and_then(|value| value.checked_add(SourceFingerprint::sample_read_bytes(length) * 3))
        .and_then(|value| value.checked_add(512 * 1024))
        .ok_or("read limit overflows")?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let job = Job::new("limited ZIP reader");
    let input =
        crate::refine::input::prepare_input_set_with_limit(&path, read_limit, &job, &memory)?;
    let options = ArtifactAnalysisOptions::default();
    let mut report = analyze_artifacts(b"", options)?;
    let digest = l2_workbench::sha256(&bytes);
    report.source_sha256.clone_from(&digest);
    report.source_length = bytes.len();
    let mut retained = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omissions = memory.try_reserve(MemoryClass::Executor, 0)?;
    let result = crate::refine::range_zip::inspect(
        &mut fs::File::open(&path)?,
        bytes.len(),
        &digest,
        &mut report,
        options,
        &input,
        &job,
        &mut retained,
        &mut omissions,
    )?;
    assert!(
        result.is_none(),
        "the bounded ZIP read unexpectedly completed"
    );
    assert!(report.zip_expanded_work_bytes >= b"small member".len());
    assert!(report.omissions.iter().any(|omission| matches!(
        omission,
        l2_workbench::artifact::AnalysisOmission::SourceRangeValidationLimit { reason, .. }
            if reason.contains("ZIP read")
    )));
    let reads = job
        .snapshot()?
        .counters
        .get(&Counter::SourceReadBytes)
        .copied()
        .unwrap_or(0);
    assert!(reads <= 512 * 1024);
    Ok(())
}
