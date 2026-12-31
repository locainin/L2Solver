//! Exercise file-position and accounting boundaries without generating a huge capture

use super::{Case, EvidenceSidecar, SIDECAR_FILE_NAME};
use crate::export::artifact_collection::ArtifactLimits;
use flate2::read::GzDecoder;
use serde_json::json;
use std::{
    error::Error,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
};

#[test]
fn streaming_member_crosses_the_disposable_ceiling_without_a_spool() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let mut sidecar = EvidenceSidecar::new(dir.path(), u64::MAX, None)?;
    // A sparse prefix simulates a committed position just below the old cutoff
    let offset = ArtifactLimits::default().evidence_bytes - 1;
    sidecar.file.set_len(offset)?;
    sidecar.file.seek(SeekFrom::Start(offset))?;
    sidecar.coverage.retained_bytes = offset;
    fs::write(
        dir.path().join(".l2solver-evidence-case-1.member.gz"),
        b"occupied",
    )?;
    let case = Case::new();
    let receipt = sidecar.record_case(&case, &json!({"kind":"flow"}))?;
    sidecar.finish()?;
    assert!(receipt.retained);
    let mut file = File::open(dir.path().join(SIDECAR_FILE_NAME))?;
    assert_eq!(file.metadata()?.len(), offset + receipt.compressed_bytes);
    assert_eq!(sidecar.coverage().retained_bytes, file.metadata()?.len());
    file.seek(SeekFrom::Start(offset))?;
    let mut member = String::new();
    GzDecoder::new(file).read_to_string(&mut member)?;
    assert_eq!(u64::try_from(member.len())?, receipt.encoded_bytes);
    assert!(member.contains(&receipt.case_id));
    Ok(())
}

#[test]
fn failed_accounting_restores_the_previous_member_and_ordinal() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let mut sidecar = EvidenceSidecar::new(dir.path(), u64::MAX, None)?;
    let case = Case::new();
    let scope = json!({"kind":"flow"});
    sidecar.record_case(&case, &scope)?;
    let path = dir.path().join(SIDECAR_FILE_NAME);
    let before = fs::read(&path)?;
    let logical = sidecar.coverage.raw_retained_bytes;
    // Force overflow after compression and a successful underlying write
    sidecar.coverage.raw_retained_bytes = u64::MAX;
    assert!(sidecar.record_case(&case, &scope).is_err());
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(sidecar.coverage().selected_cases, 1);
    assert_eq!(sidecar.coverage().retained_cases, 1);
    assert_eq!(sidecar.coverage().omitted_cases, 0);
    sidecar.coverage.raw_retained_bytes = logical;
    let retry = sidecar.record_case(&case, &scope)?;
    sidecar.finish()?;
    assert_eq!(sidecar.coverage().selected_cases, 2);
    assert_eq!(
        fs::metadata(path)?.len(),
        u64::try_from(before.len())? + retry.compressed_bytes
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn full_disk_fails_publication_without_counting_an_omission() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let mut sidecar = EvidenceSidecar::new(dir.path(), u64::MAX, None)?;
    sidecar.file = File::options().write(true).open("/dev/full")?;
    let error = sidecar
        .record_case(&Case::new(), &json!({"kind":"flow"}))
        .err()
        .ok_or("write to full device succeeded")?;
    assert_eq!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::StorageFull)
    );
    assert_eq!(sidecar.coverage().selected_cases, 0);
    assert_eq!(sidecar.coverage().retained_cases, 0);
    assert_eq!(sidecar.coverage().omitted_cases, 0);
    Ok(())
}

#[test]
fn omitted_worker_member_counts_bytes_without_staging_them() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let case = Case::new();
    let scope = json!({"kind":"flow"});
    let mut sidecar = EvidenceSidecar::new(dir.path(), 1, None)?;
    let pre = super::precompress_case_member((&case).into(), &scope, 1, 1, dir.path(), None)?;
    assert!(pre.file.metadata()?.len() <= 1);
    let measured = pre.compressed_bytes;
    let result = sidecar.record_precompressed(pre)?;
    assert!(!result.retained);
    assert!(measured > 1);
    assert_eq!(sidecar.coverage().omitted_bytes, measured);
    Ok(())
}

#[test]
fn exact_fit_worker_member_matches_serial_output() -> Result<(), Box<dyn Error>> {
    let direct = tempfile::tempdir()?;
    let staged = tempfile::tempdir()?;
    let case = Case::new();
    let scope = json!({"kind":"flow"});
    let mut reference = EvidenceSidecar::new(direct.path(), u64::MAX, None)?;
    let size = reference.record_case(&case, &scope)?.compressed_bytes;
    reference.finish()?;
    let mut sidecar =
        EvidenceSidecar::new(staged.path(), reference.coverage().retained_bytes, None)?;
    let pre = super::precompress_case_member((&case).into(), &scope, 1, size, staged.path(), None)?;
    assert!(sidecar.record_precompressed(pre)?.retained);
    sidecar.finish()?;
    assert_eq!(
        fs::read(direct.path().join(SIDECAR_FILE_NAME))?,
        fs::read(staged.path().join(SIDECAR_FILE_NAME))?
    );
    Ok(())
}
