use std::{
    error::Error,
    ffi::OsStr,
    io::{Cursor, Write},
};

use l2_workbench::{
    artifact::DerNode,
    evidence::Case,
    job::{MemoryBudget, MemoryError},
};
use serde_json::json;

use super::{ArtifactCollection, ArtifactLimits, recovered_test_context};

const MEMBER_BYTES: usize = 128 * 1024;
const DER_CHILDREN: usize = 512;
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn native_archive_case() -> TestResult<Case> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive.start_file(
        "member.bin",
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
    )?;
    archive.write_all(&vec![7; MEMBER_BYTES])?;
    native_case(&archive.finish()?.into_inner())
}

fn native_der_case() -> TestResult<Case> {
    let mut bytes = vec![0x30, 0x82, 0x04, 0x00];
    bytes.extend([0x05, 0x00].repeat(DER_CHILDREN));
    native_case(&bytes)
}

fn native_case(bytes: &[u8]) -> TestResult<Case> {
    let mut case = Case::new();
    case.add_bytes_node(
        "http_body",
        bytes,
        Vec::new(),
        json!({"status": "complete", "framing_complete": true}),
    )?;
    Ok(case)
}

fn collect(
    case: &Case,
    budget: Option<&MemoryBudget>,
) -> TestResult<(tempfile::TempDir, ArtifactCollection)> {
    let temporary = tempfile::tempdir()?;
    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    super::super::collection::collect_case_artifacts_with_context(
        &mut artifacts,
        case,
        budget,
        |_, _| Ok(recovered_test_context()),
    )?;
    Ok((temporary, artifacts))
}

fn assert_rejects_small_budget(case: &Case, limit: u64, label: &str) -> TestResult {
    let temporary = tempfile::tempdir()?;
    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    let budget = MemoryBudget::new(limit);
    let error = super::super::collection::collect_case_artifacts_with_context(
        &mut artifacts,
        case,
        Some(&budget),
        |_, _| Ok(recovered_test_context()),
    )
    .err()
    .ok_or(label)?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(artifacts.coverage().references_selected, 0);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

fn assert_releases_after_publication(
    case: &Case,
    limit: u64,
    expected_name: &str,
    min_peak: u64,
) -> TestResult {
    let budget = MemoryBudget::new(limit);
    let (_dir, artifacts) = collect(case, Some(&budget))?;
    assert_eq!(artifacts.coverage().references_selected, 1);
    assert!(artifacts.file_names()?.contains(OsStr::new(expected_name)));
    assert!(budget.snapshot()?.peak_bytes >= min_peak);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn native_zip_and_der_validation_enforce_and_release_shared_memory() -> TestResult {
    let zip = native_archive_case()?;
    assert_rejects_small_budget(
        &zip,
        32 * 1024,
        "native ZIP validation ignored shared memory",
    )?;
    assert_releases_after_publication(
        &zip,
        2 * 1024 * 1024,
        "000001-http.zip",
        u64::try_from(MEMBER_BYTES)?,
    )?;

    let der = native_der_case()?;
    assert_rejects_small_budget(&der, 4 * 1024, "native DER fallback ignored shared memory")?;
    let inventory = (DER_CHILDREN + 1) * std::mem::size_of::<DerNode>();
    assert_releases_after_publication(
        &der,
        1024 * 1024,
        "000001-http.der",
        u64::try_from(inventory)?,
    )?;
    Ok(())
}

#[test]
fn native_zip_and_der_names_remain_available_without_a_job_budget() -> TestResult {
    for (case, expected) in [
        (native_archive_case()?, "000001-http.zip"),
        (native_der_case()?, "000001-http.der"),
    ] {
        let (_dir, artifacts) = collect(&case, None)?;
        assert_eq!(artifacts.coverage().references_selected, 1);
        assert!(artifacts.file_names()?.contains(OsStr::new(expected)));
    }
    Ok(())
}
