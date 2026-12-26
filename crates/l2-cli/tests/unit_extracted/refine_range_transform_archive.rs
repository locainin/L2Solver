use super::*;
use crate::arguments::{RecoveryOptions, RecoveryProfile};
use crate::refine::{
    analysis::AnalyzedSources,
    file_artifact::{DerivedFile, FileArtifact},
    input,
    policy::RefinePolicy,
    range_transform::{ObservingReader, StreamingBudget},
};
use l2_workbench::{
    artifact::{ArtifactAnalysisOptions, analyze_artifacts, zip::inspect_zip},
    derivation::{Operation, StreamReceipt},
    job::{Job, MemoryBudget, MemoryClass},
};
use std::io::Write;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn make_zip(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("member.bin", options)?;
        writer.write_all(payload)?;
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

#[test]
fn retain_archive_releases_report_memory_when_artifact_limit_is_full() -> Result<(), Box<dyn Error>>
{
    let zip_bytes = make_zip(b"archive payload bytes")?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("source.bin");
    std::fs::write(&path, &zip_bytes)?;
    let input_set = input::prepare_input_set(&path)?;
    let job = Job::new("test");
    let sources = input::read_sources_with_test_budget(&input_set, 1, 1, &job)?;
    let source = sources.first().ok_or("source missing")?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let mut report_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omission_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut analysis = AnalyzedSources::new(4096, 1, &memory)?;
    let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
    let mut options = ArtifactAnalysisOptions::default();
    // Fill the artifact limit with the existing report artifact
    options.limits.max_artifacts = report.artifacts.len();
    let policy = RefinePolicy::new(&RecoveryOptions::default(), false)?;
    let mut budget = StreamingBudget::new(&policy, &sources)?;
    budget.begin_source()?;
    let mut spool = tempfile::tempfile()?;
    spool.write_all(&zip_bytes)?;
    let digest = l2_workbench::sha256(&zip_bytes);
    let object = StreamObject {
        // Read through the observer so the ZIP signature lands in the prefix
        observation: {
            let mut observer = ObservingReader::new(zip_bytes.as_slice(), true);
            std::io::copy(&mut observer, &mut std::io::sink())?;
            observer.finish().ok_or("observation missing")?
        },
        derived: DerivedFile::new(
            spool,
            memory.try_reserve(MemoryClass::Executor, 0)?,
            vec![StreamReceipt {
                operation: Operation::GzipDecompress {},
                input_length: zip_bytes.len(),
                input_sha256: digest.clone(),
                output_length: zip_bytes.len(),
                output_sha256: digest,
                work_bytes: zip_bytes.len(),
            }],
        ),
    };
    let before = report_memory.bytes();
    let mut context = StreamContext {
        analysis: &mut analysis,
        input: &input_set,
        source_index: 0,
        source,
        observation: ObservingReader::new(b"".as_slice(), true)
            .finish()
            .ok_or("observation missing")?,
        report: &mut report,
        options,
        job: &job,
        memory: &memory,
        report_memory: &mut report_memory,
        omission_memory: &mut omission_memory,
        budget: &mut budget,
        profile: RecoveryProfile::Normal,
    };
    inspect_archive(&mut context, &object)?;
    assert_eq!(context.report_memory.bytes(), before);
    assert!(
        context
            .report
            .omissions
            .iter()
            .any(|o| matches!(o, AnalysisOmission::ArtifactLimit { .. }))
    );
    Ok(())
}

#[test]
fn merge_members_subtracts_file_artifacts_signature_scan_bytes() -> Result<(), Box<dyn Error>> {
    let zip_bytes = make_zip(b"payload")?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("source.bin");
    std::fs::write(&path, &zip_bytes)?;
    let input_set = input::prepare_input_set(&path)?;
    let job = Job::new("test");
    let sources = input::read_sources_with_test_budget(&input_set, 1, 1, &job)?;
    let source = sources.first().ok_or("source missing")?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let mut report_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut omission_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut analysis = AnalyzedSources::new(4096, 1, &memory)?;
    let mut scanned_file =
        FileArtifact::zip(1, 0, 0, 100, &l2_workbench::sha256(b"x"), 0, &memory)?;
    scanned_file.signatures_scanned = true;
    analysis.file_artifacts.push(scanned_file);
    let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
    report.artifacts.clear();
    report.omissions.clear();
    let mut options = ArtifactAnalysisOptions::default();
    options.limits.max_signature_scan_bytes = 100;
    let policy = RefinePolicy::new(&RecoveryOptions::default(), false)?;
    let mut budget = StreamingBudget::new(&policy, &sources)?;
    budget.begin_source()?;
    let archive = inspect_zip(&zip_bytes)?;
    let mut context = StreamContext {
        analysis: &mut analysis,
        input: &input_set,
        source_index: 0,
        source,
        observation: ObservingReader::new(b"".as_slice(), true)
            .finish()
            .ok_or("observation missing")?,
        report: &mut report,
        options,
        job: &job,
        memory: &memory,
        report_memory: &mut report_memory,
        omission_memory: &mut omission_memory,
        budget: &mut budget,
        profile: RecoveryProfile::Normal,
    };
    merge_members(&mut context, archive, 1, 1, 1)?;
    // With 100/100 signature bytes spent on file_artifacts, member must not be signature-scanned
    let member = context.report.artifacts.first().ok_or("member missing")?;
    assert!(!member.signatures_scanned);
    assert!(
        context
            .report
            .omissions
            .iter()
            .any(|o| matches!(o, AnalysisOmission::SignatureScanLimit { remaining: 0, .. }))
    );
    Ok(())
}
