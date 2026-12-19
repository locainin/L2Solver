use std::{error::Error, mem::size_of};

use crate::{
    artifact::{
        ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
        ArtifactValidationFailure, ArtifactValidationFormat, ArtifactValidationOutcome,
        ArtifactValidationPolicy, ArtifactValidator, PngChunk, PngError,
        test_support as executable_support, zip::ZipArtifactLimits,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
};

#[path = "embedded_memory_internal.rs"]
mod embedded_memory;
#[path = "png_memory_internal.rs"]
mod png_memory;
#[path = "signature_detection_internal.rs"]
mod signature_detection;
#[path = "zip_detector_memory_internal.rs"]
mod zip_detector_memory;
#[expect(
    dead_code,
    reason = "the shared archive fixtures cover additional cases"
)]
#[path = "zip_support.rs"]
mod zip_support;
#[cfg_attr(
    feature = "image-analysis",
    expect(dead_code, reason = "structural PNG tests do not use encode_png")
)]
mod image_support {
    use crate as l2_workbench;

    include!("image_support.rs");
}

type TestResult = Result<(), Box<dyn Error>>;

#[path = "der_memory_internal.rs"]
mod der_memory;

fn png_with_chunks(extra_chunks: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    image_support::structural_png(&vec![(*b"abCd", b"".as_slice()); extra_chunks])
}

fn assert_pressure_restores(bytes: &[u8], limit: u64, initial: u64) -> TestResult {
    let budget = MemoryBudget::new(limit);
    let mut lease = budget.try_reserve(MemoryClass::Executor, initial)?;
    let mut zip_work = 50;
    assert!(matches!(
        ArtifactValidator::default().validate_with_zip_budget_and_memory(
            bytes,
            &mut zip_work,
            &mut lease,
        ),
        Err(MemoryError::Limit { .. })
    ));
    assert_eq!(
        (lease.bytes(), budget.snapshot()?.used_bytes, zip_work),
        (initial, initial, 50)
    );
    Ok(())
}

#[test]
fn executable_validation_admits_parser_metadata_and_preserves_results() -> TestResult {
    let validator = ArtifactValidator::new(ArtifactValidationPolicy::default())?;
    for image in [
        executable_support::minimal_pe()?,
        executable_support::minimal_elf()?,
    ] {
        let expected = validator.validate(&image);
        let budget = MemoryBudget::new(65_536);
        let blocker = budget.try_reserve(MemoryClass::Cache, 65_536)?;
        let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
        let mut zip_work = 1024;
        assert!(matches!(
            validator.validate_with_zip_budget_and_memory(&image, &mut zip_work, &mut lease),
            Err(MemoryError::Limit { .. })
        ));
        assert_eq!(lease.bytes(), 0);
        drop(blocker);
        let result =
            validator.validate_with_zip_budget_and_memory(&image, &mut zip_work, &mut lease)?;
        assert_eq!(result, expected);
        assert!(lease.bytes() > 0);
        drop((result, lease));
        assert_eq!(budget.snapshot()?.used_bytes, 0);
    }
    Ok(())
}

#[test]
fn png_validation_memory_pressure_retention_working_set_and_corruption() -> TestResult {
    let validator = ArtifactValidator::default();
    assert_pressure_restores(&png_with_chunks(0)?, 7, 7)?;

    let png = png_with_chunks(1)?;
    let source = [png.as_slice(), b"overlay"].concat();
    let budget = MemoryBudget::new(16 * 1024);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 9)?;
    let mut zip_work = 50;
    let outcome =
        validator.validate_with_zip_budget_and_memory(&source, &mut zip_work, &mut lease)?;
    let ArtifactValidationOutcome::Validated {
        format: ArtifactValidationFormat::Png,
        boundary: ArtifactBoundaryEvidence::PngIend,
        range,
        structure: ArtifactStructure::Png(report),
    } = &outcome
    else {
        return Err("expected a validated PNG".into());
    };
    assert_eq!(
        (range.length, report.bytes_after_iend, report.chunks.len()),
        (png.len(), b"overlay".as_slice(), 3)
    );
    let retained = report.chunks.capacity() * size_of::<PngChunk<'_>>();
    assert!(lease.bytes() >= 9 + u64::try_from(retained)?);
    assert_eq!(
        (budget.snapshot()?.used_bytes, zip_work),
        (lease.bytes(), 50)
    );
    drop((outcome, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Validated PNG skips ZIP tail detection inside a full working set
    let mut padded = png_with_chunks(0)?;
    padded.resize(32 * 1024, 0);
    let root = MemoryBudget::new(64 * 1024);
    let ws = root.try_working_set(2 * 1024)?;
    let mut lease = ws.budget().try_reserve(MemoryClass::Executor, 0)?;
    let snap = root.snapshot()?;
    let blocker = root.try_reserve(
        MemoryClass::Cache,
        snap.limit_bytes - snap.used_bytes - snap.working_sets.reserved_bytes,
    )?;
    let outcome =
        validator.validate_with_zip_budget_and_memory(&padded, &mut zip_work, &mut lease)?;
    assert!(matches!(
        outcome,
        ArtifactValidationOutcome::Validated {
            format: ArtifactValidationFormat::Png,
            ..
        }
    ));
    assert_eq!(zip_work, 50);
    drop((outcome, lease, blocker, ws));
    assert_eq!(root.snapshot()?.used_bytes, 0);

    let mut corrupt = png_with_chunks(0)?;
    *corrupt.get_mut(29).ok_or("missing PNG CRC")? ^= 1;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 11)?;
    let outcome =
        validator.validate_with_zip_budget_and_memory(&corrupt, &mut zip_work, &mut lease)?;
    assert!(matches!(
        outcome,
        ArtifactValidationOutcome::Rejected {
            format: ArtifactValidationFormat::Png,
            reason: ArtifactValidationFailure::Png(PngError::InvalidChecksum { .. }),
            ..
        }
    ));
    assert_eq!((lease.bytes(), zip_work), (11, 50));
    Ok(())
}

#[test]
fn zip_validation_memory_pressure_retention_corruption_limits_and_superseding() -> TestResult {
    let validator = ArtifactValidator::default();
    let archive =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", b"payload")])?;
    assert_pressure_restores(&archive, 20, 7)?;

    let budget = MemoryBudget::new(100_000);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 7)?;
    let mut zip_work = 50;
    let outcome =
        validator.validate_with_zip_budget_and_memory(&archive, &mut zip_work, &mut lease)?;
    let ArtifactValidationOutcome::Validated {
        structure: ArtifactStructure::Zip(report),
        ..
    } = &outcome
    else {
        return Err("expected a validated ZIP".into());
    };
    let member = report.entries.first().ok_or("missing ZIP member")?;
    assert_eq!(member.content.as_deref(), Some(b"payload".as_slice()));
    assert!(
        lease.bytes()
            >= 7 + u64::try_from(member.content.as_ref().ok_or("missing content")?.capacity())?
    );
    assert_eq!(
        (zip_work, budget.snapshot()?.used_bytes),
        (43, lease.bytes())
    );
    drop((outcome, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let corrupt_zip =
        zip_support::build_zip(&[
            zip_support::FixtureEntry::stored(b"file", b"payload").with_crc(0)
        ])?;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    zip_work = 50;
    let ArtifactValidationOutcome::Validated {
        structure: ArtifactStructure::Zip(report),
        ..
    } = validator.validate_with_zip_budget_and_memory(&corrupt_zip, &mut zip_work, &mut lease)?
    else {
        return Err("expected a ZIP report".into());
    };
    assert_eq!(
        (
            report.omitted_entry_count,
            report.extracted_entry_count,
            zip_work
        ),
        (1, 0, 43)
    );
    Ok(())
}

#[test]
fn zip_validation_entry_limit_and_prefixed_superseding() -> TestResult {
    let validator = ArtifactValidator::default();
    let archive =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"file", b"payload")])?;
    let budget = MemoryBudget::new(100_000);
    let two = zip_support::build_zip(&[
        zip_support::FixtureEntry::stored(b"one", b"1"),
        zip_support::FixtureEntry::stored(b"two", b"2"),
    ])?;
    let capped = ArtifactValidator::new(ArtifactValidationPolicy {
        zip_limits: ZipArtifactLimits {
            max_entries: 1,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 13)?;
    let mut zip_work = 50;
    assert!(matches!(
        capped.validate_with_zip_budget_and_memory(&two, &mut zip_work, &mut lease)?,
        ArtifactValidationOutcome::Omitted {
            reason: ArtifactResourceOmissionReason::ZipEntryLimit {
                count: 2,
                maximum: 1
            },
            ..
        }
    ));
    assert_eq!((lease.bytes(), zip_work), (13, 50));

    let mut prefixed = png_with_chunks(0)?;
    *prefixed.get_mut(29).ok_or("missing PNG CRC")? ^= 1;
    prefixed.extend_from_slice(&archive);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let outcome =
        validator.validate_with_zip_budget_and_memory(&prefixed, &mut zip_work, &mut lease)?;
    assert!(matches!(
        outcome,
        ArtifactValidationOutcome::Validated { format: ArtifactValidationFormat::Zip, range, .. }
            if range.length == prefixed.len()
    ));
    assert_eq!(zip_work, 43);
    Ok(())
}
