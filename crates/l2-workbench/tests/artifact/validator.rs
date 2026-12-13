use l2_workbench::artifact::zip::ZipArtifactLimits;
use l2_workbench::artifact::{
    ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
    ArtifactValidationFailure, ArtifactValidationFormat, ArtifactValidationOutcome,
    ArtifactValidationPolicy, ArtifactValidationPolicyError, ArtifactValidator, DerError,
    DerLimits, FileRange, PNG_SIGNATURE, PngError, PngLimits,
};
use l2_workbench::job::{MemoryBudget, MemoryClass, MemoryError};
use std::error::Error;

use super::{png, support, zip_support};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn png_and_zip_validation_prove_exact_boundaries_and_reject_bare_signatures() -> TestResult {
    let validator = ArtifactValidator::default();
    let img = png::minimal_png()?;
    let mut input = img.clone();
    input.extend_from_slice(b"trailing bytes");
    let ArtifactValidationOutcome::Validated {
        format,
        range,
        boundary,
        structure: ArtifactStructure::Png(report),
    } = validator.validate(&input)
    else {
        return Err("expected structurally validated PNG".into());
    };
    assert_eq!(
        (format, range, boundary, report.bytes_after_iend),
        (
            ArtifactValidationFormat::Png,
            FileRange {
                offset: 0,
                length: img.len()
            },
            ArtifactBoundaryEvidence::PngIend,
            b"trailing bytes".as_slice(),
        )
    );

    assert!(matches!(
        validator.validate(&PNG_SIGNATURE),
        ArtifactValidationOutcome::Rejected {
            format: ArtifactValidationFormat::Png,
            reason: ArtifactValidationFailure::Png(PngError::MissingIend),
            ..
        }
    ));
    assert!(matches!(
        validator.validate(b"PK\x03\x04"),
        ArtifactValidationOutcome::Rejected {
            format: ArtifactValidationFormat::Zip,
            reason: ArtifactValidationFailure::Zip(_),
            ..
        }
    ));

    let zip =
        zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"member.txt", b"content")])?;
    let ArtifactValidationOutcome::Validated {
        format,
        range,
        boundary,
        structure: ArtifactStructure::Zip(report),
    } = validator.validate(&zip)
    else {
        return Err("expected structurally validated ZIP".into());
    };
    assert_eq!(
        (format, range, boundary, report.archive_size),
        (
            ArtifactValidationFormat::Zip,
            FileRange {
                offset: 0,
                length: zip.len()
            },
            ArtifactBoundaryEvidence::ZipEndRecord,
            zip.len(),
        )
    );
    Ok(())
}

#[test]
fn der_explicit_validation_rejection_and_memory_accounting() -> TestResult {
    let validator = ArtifactValidator::default();
    let der = [0x04, 0x01, 0x7f];
    assert!(matches!(
        validator.validate(&der),
        ArtifactValidationOutcome::Unsupported { .. }
    ));
    assert!(matches!(
        validator.validate_as(ArtifactValidationFormat::Der, &der),
        ArtifactValidationOutcome::Validated {
            format: ArtifactValidationFormat::Der,
            range: FileRange {
                offset: 0,
                length: 3
            },
            boundary: ArtifactBoundaryEvidence::DerEncodedLength,
            structure: ArtifactStructure::Der(_),
        }
    ));
    assert!(matches!(
        validator.validate_as(ArtifactValidationFormat::Der, &[0x04, 0x02, 0x7f]),
        ArtifactValidationOutcome::Rejected {
            format: ArtifactValidationFormat::Der,
            reason: ArtifactValidationFailure::Der(DerError::InvalidDer),
            ..
        }
    ));

    let budget = MemoryBudget::new(64 * 1024);
    let mut lease = budget.try_reserve(MemoryClass::Publication, 11)?;
    let blocker = budget.try_reserve(MemoryClass::Cache, budget.snapshot()?.limit_bytes - 11)?;
    let valid = [0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03];
    assert!(matches!(
        validator.validate_as_with_memory(ArtifactValidationFormat::Der, &valid, &mut lease),
        Err(MemoryError::Limit { .. })
    ));
    assert_eq!(lease.bytes(), 11);
    drop(blocker);

    // The second child ends before its declared value can be read
    let truncated = [0x30, 0x04, 0x05, 0x00, 0x05, 0x01];
    let outcome =
        validator.validate_as_with_memory(ArtifactValidationFormat::Der, &truncated, &mut lease)?;
    assert!(matches!(
        outcome,
        ArtifactValidationOutcome::Rejected {
            format: ArtifactValidationFormat::Der,
            reason: ArtifactValidationFailure::Der(DerError::InvalidDer),
            ..
        }
    ));
    assert_eq!(lease.bytes(), 11);
    drop((outcome, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn policy_limits_and_zip_expansion_budget_enforced() -> TestResult {
    let img = png::minimal_png()?;
    let png_validator = ArtifactValidator::new(ArtifactValidationPolicy {
        png_limits: PngLimits {
            max_input_bytes: img.len() - 1,
            ..PngLimits::default()
        },
        ..ArtifactValidationPolicy::default()
    })?;
    assert!(matches!(
        png_validator.validate(&img),
        ArtifactValidationOutcome::Omitted {
            format: Some(ArtifactValidationFormat::Png),
            reason: ArtifactResourceOmissionReason::InputTooLarge { length, maximum },
            ..
        } if length == img.len() && maximum == img.len() - 1
    ));

    assert!(matches!(
        ArtifactValidator::new(ArtifactValidationPolicy {
            der_limits: DerLimits {
                max_object_bytes: 0,
                ..DerLimits::default()
            },
            ..ArtifactValidationPolicy::default()
        }),
        Err(ArtifactValidationPolicyError::InvalidLimit {
            field: "DER object bytes"
        })
    ));

    let content = b"payload whose checksum will fail";
    let bad_zip =
        zip_support::build_zip(&[
            zip_support::FixtureEntry::stored(b"member.txt", content).with_crc(0)
        ])?;
    let mut remaining = content.len();
    let ArtifactValidationOutcome::Validated {
        structure: ArtifactStructure::Zip(report),
        ..
    } = ArtifactValidator::default().validate_as_with_zip_budget(
        ArtifactValidationFormat::Zip,
        &bad_zip,
        &mut remaining,
    )
    else {
        return Err("expected ZIP structure with one failed member".into());
    };
    assert_eq!(
        (
            remaining,
            report.expanded_work_byte_count,
            report.omitted_entry_count
        ),
        (0, content.len(), 1)
    );

    let two_zip = zip_support::build_zip(&[
        zip_support::FixtureEntry::stored(b"one", b"1"),
        zip_support::FixtureEntry::stored(b"two", b"2"),
    ])?;
    let zip_validator = ArtifactValidator::new(ArtifactValidationPolicy {
        zip_limits: ZipArtifactLimits {
            max_entries: 1,
            ..ZipArtifactLimits::default()
        },
        ..ArtifactValidationPolicy::default()
    })?;
    assert!(matches!(
        zip_validator.validate(&two_zip),
        ArtifactValidationOutcome::Omitted {
            format: Some(ArtifactValidationFormat::Zip),
            reason: ArtifactResourceOmissionReason::ZipEntryLimit { maximum: 1, .. },
            ..
        }
    ));
    Ok(())
}

#[test]
fn unsupported_bytes_and_executable_boundaries_remain_explicit() -> TestResult {
    let validator = ArtifactValidator::default();
    assert!(matches!(
        validator.validate(b"ordinary bytes"),
        ArtifactValidationOutcome::Unsupported {
            input_range: FileRange {
                offset: 0,
                length: 14
            }
        }
    ));
    let elf = support::minimal_elf()?;
    for bytes in [&elf, &support::minimal_pe()?] {
        assert!(matches!(
            validator.validate(bytes),
            ArtifactValidationOutcome::BoundaryUnproven {
                format: ArtifactValidationFormat::Elf
                    | ArtifactValidationFormat::PortableExecutable,
                ..
            }
        ));
    }
    assert!(matches!(
        validator.validate_as(ArtifactValidationFormat::PortableExecutable, &elf),
        ArtifactValidationOutcome::Unsupported { .. }
    ));
    Ok(())
}
