use super::*;
use l2_workbench::{
    artifact::{analyze_artifacts, zip::inspect_zip},
    job::{MemoryBudget, MemoryClass},
};
use std::io::{Cursor, Write};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn zip_with_entries(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, bytes) in entries {
            writer.start_file(*name, options)?;
            writer.write_all(bytes)?;
        }
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

#[test]
fn empty_zip_member_when_output_budget_is_full_records_omission_without_error()
-> Result<(), Box<dyn Error>> {
    let archive = inspect_zip(&zip_with_entries(&[
        ("first.bin", b"abcd"),
        ("empty.bin", b""),
    ])?)?;
    let mut options = ArtifactAnalysisOptions::default();
    options.limits.max_total_output_bytes = 4;
    let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
    report.artifacts.clear();
    report.omissions.clear();
    report.work_bytes = 0;
    let budget = MemoryBudget::new(1024 * 1024);
    let mut omissions = budget.try_reserve(MemoryClass::Executor, 0)?;
    append_members(&mut report, archive, 0, options, &mut omissions)?;
    assert_eq!(report.artifacts.len(), 1);
    assert!(report.omissions.iter().any(|omission| matches!(
        omission,
        AnalysisOmission::OutputLimit {
            parent_index: 0,
            length: 0,
            remaining: 0,
        }
    )));
    Ok(())
}

#[test]
fn unanalyzed_duplicate_members_deduplicate_artifacts() -> Result<(), Box<dyn Error>> {
    let archive = inspect_zip(&zip_with_entries(&[
        ("a.bin", b"duplicate"),
        ("b.bin", b"duplicate"),
    ])?)?;
    let mut options = ArtifactAnalysisOptions::default();
    options.limits.max_depth = 0;
    let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
    report.artifacts.clear();
    report.omissions.clear();
    report.work_bytes = 0;
    let budget = MemoryBudget::new(1024 * 1024);
    let mut omissions = budget.try_reserve(MemoryClass::Executor, 0)?;
    append_members(&mut report, archive, 0, options, &mut omissions)?;
    assert_eq!(report.artifacts.len(), 1);
    assert_eq!(
        report
            .artifacts
            .first()
            .map(|artifact| artifact.origins.len()),
        Some(2)
    );
    Ok(())
}
