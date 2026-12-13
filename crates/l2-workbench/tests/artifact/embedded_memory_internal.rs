use super::{TestResult, png_with_chunks, zip_support};
use crate::{
    artifact::{
        EmbeddedCandidate, EmbeddedDiscoveryLimits, EmbeddedDiscoveryReport, EmbeddedFormat,
        EmbeddedValidationEvidence, EmbeddedValidationFailure, PngError, PngLimits,
        embedded::{
            EmbeddedDiscoveryMemoryError,
            discover_embedded_objects_with_work_and_skip_start_with_memory,
        },
        zip::ZipArtifactLimits,
    },
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use std::mem::size_of;

fn limits(length: usize) -> EmbeddedDiscoveryLimits {
    EmbeddedDiscoveryLimits {
        max_scan_bytes: length,
        max_validation_attempts: 32,
        max_candidates: 32,
        png_limits: PngLimits::default(),
        zip_limits: ZipArtifactLimits::default(),
        max_zip_operation_expanded_bytes: 1024,
    }
}

fn discover(
    source: &[u8],
    policy: EmbeddedDiscoveryLimits,
    skip: Option<EmbeddedFormat>,
    lease: &mut MemoryLease,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryMemoryError> {
    discover_embedded_objects_with_work_and_skip_start_with_memory(
        source,
        policy,
        usize::MAX,
        skip,
        lease,
    )
}

fn assert_pressure(
    source: &[u8],
    policy: EmbeddedDiscoveryLimits,
    limit: u64,
    initial: u64,
    expect_peak: bool,
) -> TestResult {
    let budget = MemoryBudget::new(limit);
    let mut lease = budget.try_reserve(MemoryClass::Executor, initial)?;
    assert!(matches!(
        discover(source, policy, None, &mut lease),
        Err(EmbeddedDiscoveryMemoryError::Memory(
            MemoryError::Limit { .. }
        ))
    ));
    let snap = budget.snapshot()?;
    if expect_peak {
        assert!(snap.peak_bytes > initial);
    }
    assert_eq!((lease.bytes(), snap.used_bytes), (initial, initial));
    Ok(())
}

#[test]
fn discovery_memory_pressure_and_markerless_fast_path() -> TestResult {
    let plain = b"ordinary source bytes";
    let zero = MemoryBudget::new(0);
    let mut lease = zero.try_reserve(MemoryClass::Executor, 0)?;
    let report = discover(plain, limits(plain.len()), None, &mut lease)?;
    assert_eq!(
        (
            report.candidates.len(),
            report.validation_attempt_count,
            lease.bytes(),
            zero.snapshot()?.used_bytes
        ),
        (0, 0, 0, 0)
    );

    let small_png = [b"prefix".as_slice(), &png_with_chunks(0)?].concat();
    assert_pressure(&small_png, limits(small_png.len()), 7, 7, false)?;

    let large_png = [b"prefix".as_slice(), &png_with_chunks(100)?].concat();
    assert_pressure(&large_png, limits(large_png.len()), 1_024, 17, false)?;

    let payload = vec![0x7e; 8_192];
    let archive = zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", &payload)])?;
    let zip_src = [b"prefix".as_slice(), &archive].concat();
    let mut policy = limits(zip_src.len());
    policy.max_candidates = 1;
    policy.max_validation_attempts = 1;
    assert_pressure(&zip_src, policy, 4 * 1024, 7, true)?;
    Ok(())
}

#[test]
fn discovered_objects_corrupt_zip_and_working_set_accounting() -> TestResult {
    let mut corrupt_zip =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", b"payload")])?;
    let central = corrupt_zip
        .windows(4)
        .position(|p| p == b"PK\x01\x02")
        .ok_or("missing central directory")?;
    *corrupt_zip
        .get_mut(central)
        .ok_or("missing central signature")? = 0;
    let src = [b"prefix".as_slice(), &corrupt_zip].concat();
    let budget = MemoryBudget::new(100_000);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 7)?;
    let report = discover(&src, limits(src.len()), None, &mut lease)?;
    assert!(matches!(
        report
            .candidates
            .first()
            .ok_or("missing ZIP candidate")?
            .validation,
        Err(EmbeddedValidationFailure::Zip(_))
    ));
    let retained = report.candidates.capacity() * size_of::<EmbeddedCandidate>();
    assert_eq!(lease.bytes(), 7 + u64::try_from(retained)?);
    drop((report, lease));

    let png = png_with_chunks(1)?;
    let archive =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", b"payload")])?;
    let src = [b"prefix".as_slice(), &png, b"gap", &archive, b"suffix"].concat();
    let zip_offset = 6 + png.len() + 3;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 17)?;
    let report = discover(&src, limits(src.len()), None, &mut lease)?;
    let png_cand = report
        .candidates
        .iter()
        .find(|c| c.offset == 6)
        .ok_or("missing PNG")?;
    assert_eq!(png_cand.range.length, png.len());
    assert!(matches!(
        png_cand.validation,
        Ok(EmbeddedValidationEvidence::Png { chunk_count: 3, .. })
    ));
    let zip_cand = report
        .candidates
        .iter()
        .find(|c| c.offset == zip_offset)
        .ok_or("missing ZIP")?;
    assert_eq!(zip_cand.range.length, archive.len());
    let Ok(EmbeddedValidationEvidence::Zip {
        archive_sha256,
        expanded_byte_count,
        ..
    }) = &zip_cand.validation
    else {
        return Err("expected ZIP evidence".into());
    };
    assert_eq!(
        (
            *expanded_byte_count,
            report.zip_work_bytes,
            archive_sha256.as_str()
        ),
        (7, 7, crate::sha256(&archive).as_str())
    );
    let retained =
        report.candidates.capacity() * size_of::<EmbeddedCandidate>() + archive_sha256.capacity();
    assert!(lease.bytes() >= 17 + u64::try_from(retained)?);
    assert_eq!(budget.snapshot()?.used_bytes, lease.bytes());
    drop((report, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn sparse_markers_skipped_start_and_zero_zip_work_budget() -> TestResult {
    let mut sparse = vec![0; 8 * 1024];
    sparse.extend_from_slice(&png_with_chunks(0)?);
    let mut policy = limits(sparse.len());
    policy.max_candidates = sparse.len();
    policy.max_validation_attempts = sparse.len();
    let root = MemoryBudget::new(64 * 1024);
    let ws = root.try_working_set(4 * 1024)?;
    let mut lease = ws.budget().try_reserve(MemoryClass::Executor, 0)?;
    let snap = root.snapshot()?;
    let blocker = root.try_reserve(
        MemoryClass::Cache,
        snap.limit_bytes - snap.used_bytes - snap.working_sets.reserved_bytes,
    )?;
    let report = discover(&sparse, policy, None, &mut lease)?;
    assert_eq!(report.candidates.len(), 1);
    assert!(
        report
            .candidates
            .first()
            .ok_or("missing candidate")?
            .validation
            .is_ok()
    );
    drop((report, lease, blocker, ws));
    assert_eq!(root.snapshot()?.used_bytes, 0);

    let png = png_with_chunks(0)?;
    let mut corrupt = png.clone();
    *corrupt.get_mut(29).ok_or("missing PNG CRC")? ^= 1;
    let src = [png.as_slice(), b"gap", &corrupt].concat();
    let budget = MemoryBudget::new(16 * 1024);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = discover(
        &src,
        limits(src.len()),
        Some(EmbeddedFormat::Png),
        &mut lease,
    )?;
    assert_eq!(
        (report.candidates.len(), report.validation_attempt_count),
        (1, 1)
    );
    let cand = report.candidates.first().ok_or("missing candidate")?;
    assert_eq!(cand.offset, png.len() + 3);
    assert!(matches!(
        cand.validation,
        Err(EmbeddedValidationFailure::Png(
            PngError::InvalidChecksum { .. }
        ))
    ));

    let archive =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", b"payload")])?;
    let zip_src = [b"prefix".as_slice(), &archive].concat();
    let mut zero_zip = limits(zip_src.len());
    zero_zip.max_zip_operation_expanded_bytes = 0;
    let small = MemoryBudget::new(8 * 1024);
    let mut lease = small.try_reserve(MemoryClass::Executor, 0)?;
    let report = discover(&zip_src, zero_zip, None, &mut lease)?;
    assert_eq!(report.zip_work_bytes, 0);
    assert!(matches!(
        report
            .candidates
            .first()
            .ok_or("missing candidate")?
            .validation,
        Ok(EmbeddedValidationEvidence::Zip {
            expanded_byte_count: 0,
            omitted_entry_count: 1,
            ..
        })
    ));
    Ok(())
}
