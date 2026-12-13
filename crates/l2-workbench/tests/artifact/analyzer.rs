use std::error::Error;

use l2_workbench::artifact::{
    AnalysisFormat, AnalysisOmission, AnalysisStatus, AnalyzerError, AnalyzerLimits,
    ArtifactAnalysis, ArtifactAnalysisOptions, ArtifactOrigin, ArtifactValidationFormat,
    ArtifactValidationOutcome, ArtifactValidationState, ArtifactValidator, FileRange, RecoveryMode,
    analyze_artifacts, analyze_artifacts_with_source_sha256,
    zip::{ZipArtifactLimits, ZipArtifactOmissionReason, inspect_zip_with_limits},
};
use l2_workbench::derivation::Operation;
use l2_workbench::recovery::{proposals::TransformAssessmentResult, regions::RegionCueOrigin};

use super::{
    image_support::structural_png,
    zip_support::{self, FixtureEntry, build_zip},
};

type TestResult = Result<(), Box<dyn Error>>;

fn analyze(bytes: &[u8]) -> Result<ArtifactAnalysis, Box<dyn Error>> {
    Ok(analyze_artifacts(
        bytes,
        ArtifactAnalysisOptions::default(),
    )?)
}

fn find_bytes<'a>(
    report: &'a ArtifactAnalysis,
    bytes: &[u8],
) -> Result<&'a l2_workbench::artifact::AnalyzedArtifact, Box<dyn Error>> {
    report
        .artifacts
        .iter()
        .find(|artifact| artifact.bytes == bytes)
        .ok_or_else(|| "expected artifact is missing".into())
}

#[test]
fn oversized_zip_directory_produces_a_typed_discovery_omission() -> TestResult {
    let report = analyze(&zip_support::entry_count_limited_zip())?;
    assert!(
        report
            .artifacts
            .iter()
            .all(|a| a.validation.state != ArtifactValidationState::Validated)
    );
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::EmbeddedDiscovery { zip_entry_count_limited, .. } if *zip_entry_count_limited > 0
    )));
    Ok(())
}

#[test]
fn standalone_png_and_zip_match_parser_boundaries_and_determinism() -> TestResult {
    let png = structural_png(&[])?;
    assert!(matches!(
        ArtifactValidator::default().validate(&png),
        ArtifactValidationOutcome::Validated { format: ArtifactValidationFormat::Png, range, .. }
            if range.length == png.len()
    ));
    let report = analyze(&png)?;
    assert_eq!(report, analyze(&png)?);
    let art = report.artifacts.first().ok_or("source artifact missing")?;
    assert_eq!(
        (
            art.validation.state,
            art.validation.format,
            art.validation.range,
            art.validation.structure_count,
        ),
        (
            ArtifactValidationState::Validated,
            Some(AnalysisFormat::Png),
            Some(FileRange {
                offset: 0,
                length: png.len()
            }),
            2,
        )
    );
    assert_eq!(art.bytes, png);

    let content = b"member payload";
    let archive = build_zip(&[FixtureEntry::stored(b"member.bin", content)])?;
    let structural = inspect_zip_with_limits(&archive, ZipArtifactLimits::default())?;
    let report = analyze(&archive)?;
    assert_eq!(report.zip_expanded_work_bytes, content.len());
    let src = report.artifacts.first().ok_or("source archive missing")?;
    assert_eq!(
        (
            src.validation.format,
            src.validation.structure_count,
            src.validation.range
        ),
        (
            Some(AnalysisFormat::Zip),
            structural.entry_count,
            Some(FileRange {
                offset: 0,
                length: archive.len()
            }),
        )
    );
    assert!(report.artifacts.iter().any(|a| {
        a.bytes == content
            && a.origins
                .iter()
                .any(|o| matches!(o, ArtifactOrigin::ArchiveMember { entry_index: 0, .. }))
    }));
    Ok(())
}

#[test]
fn encoded_input_carves_valid_object_and_metadata_round_trips() -> TestResult {
    let png = structural_png(&[])?;
    let decoded = [b"unrelated prefix".as_slice(), &png, b"unrelated suffix"].concat();
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &decoded);
    let report = analyze(encoded.as_bytes())?;

    let transformed = find_bytes(&report, &decoded)?;
    let carved = find_bytes(&report, &png)?;
    assert!(
        transformed
            .origins
            .iter()
            .any(|o| matches!(o, ArtifactOrigin::Transformation { .. }))
    );
    assert!(carved.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::EmbeddedObject { range, .. } if range.length == png.len()
    )));

    let metadata: ArtifactAnalysis = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
    assert_eq!(
        (
            metadata.source_sha256,
            metadata.artifacts.len(),
            metadata.status
        ),
        (report.source_sha256, report.artifacts.len(), report.status)
    );
    assert_eq!(
        metadata
            .artifacts
            .first()
            .ok_or("first artifact missing")?
            .bytes
            .len(),
        0
    );
    for (cached, orig) in metadata.artifacts.iter().zip(&report.artifacts) {
        assert_eq!(
            (
                cached.index,
                &cached.sha256,
                &cached.origins,
                &cached.validation,
                cached.bytes.len()
            ),
            (orig.index, &orig.sha256, &orig.origins, &orig.validation, 0)
        );
    }
    Ok(())
}

#[test]
fn embedded_objects_keep_parent_origins_without_self_ranges() -> TestResult {
    let png = structural_png(&[])?;
    let zip = build_zip(&[FixtureEntry::stored(b"member.bin", b"member payload")])?;
    for bytes in [&png, &zip] {
        let input = [b"prefix".as_slice(), bytes, b"suffix"].concat();
        let report = analyze(&input)?;
        let art = find_bytes(&report, bytes)?;
        assert!(art.origins.iter().any(|o| matches!(
            o,
            ArtifactOrigin::EmbeddedObject { parent_index: 0, range, .. }
                if range.offset == 6 && range.length == bytes.len()
        )));
        assert!(!art.origins.iter().any(|o| matches!(
            o,
            ArtifactOrigin::EmbeddedObject { parent_index, range, .. }
                if *parent_index == art.index && range.offset == 0 && range.length == bytes.len()
        )));
    }

    let nested_zip = build_zip(&[FixtureEntry::stored(b"image.png", &png)])?;
    let input = [
        b"prefix".as_slice(),
        &png,
        b"separator",
        &nested_zip,
        b"suffix",
    ]
    .concat();
    let report = analyze(&input)?;
    let image = find_bytes(&report, &png)?;
    let archive = find_bytes(&report, &nested_zip)?;
    assert!(image.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::EmbeddedObject { parent_index: 0, range, .. }
            if range.offset == 6 && range.length == png.len()
    )));
    assert!(image.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::ArchiveMember { parent_index, entry_index: 0, .. }
            if *parent_index == archive.index
    )));
    assert!(!image.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::EmbeddedObject { parent_index, range, .. }
            if *parent_index == image.index && range.offset == 0 && range.length == png.len()
    )));
    Ok(())
}

#[test]
fn encoded_and_invalid_regions_preserve_exact_assessment_ranges() -> TestResult {
    let png = structural_png(&[])?;
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &png);
    let input = [b"\x01\x02|".as_slice(), encoded.as_bytes(), b"|\xfe\x03"].concat();
    let report = analyze(&input)?;
    let transformed = find_bytes(&report, &png)?;
    let src_regions = report
        .region_transform_reports
        .iter()
        .find(|e| e.artifact_index == 0)
        .ok_or("source region report missing")?;
    let payload_region = src_regions
        .report
        .regions
        .iter()
        .find(|r| r.range.start == 3 && r.range.end == 3 + encoded.len())
        .ok_or("payload region missing")?;
    assert_eq!(
        report.artifacts.first().ok_or("source missing")?.bytes,
        input
    );
    assert!(src_regions.report.coverage.complete);
    assert_eq!(payload_region.proposal_report.assessments.len(), 7);
    assert!(transformed.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::Transformation {
            input_range,
            operation: Operation::Base64Decode { .. },
            cue_origins,
            ..
        } if input_range.offset == 3
            && input_range.length == encoded.len()
            && cue_origins.iter().any(|c| matches!(c, RegionCueOrigin::EncodingRun))
    )));

    let invalid = b"\x01\x02|SGVsbG8=bad|\xfe";
    let report = analyze(invalid)?;
    let src_regions = report
        .region_transform_reports
        .iter()
        .find(|e| e.artifact_index == 0)
        .ok_or("source region report missing")?;
    let region = src_regions
        .report
        .regions
        .iter()
        .find(|r| r.range.start == 3 && r.range.end == 3 + b"SGVsbG8=bad".len())
        .ok_or("invalid encoded range missing")?;
    assert!(src_regions.report.coverage.complete);
    assert_eq!(
        (
            region.proposal_report.proposals.len(),
            report.artifacts.len()
        ),
        (0, 1)
    );
    assert!(
        region
            .proposal_report
            .assessments
            .iter()
            .filter(|a| matches!(a.operation, Operation::Base64Decode { .. }))
            .all(|a| matches!(a.result, TransformAssessmentResult::Ineligible { .. }))
    );
    Ok(())
}

#[test]
fn invalid_magic_and_nested_archives_keep_accurate_lineage() -> TestResult {
    let report = analyze(b"prefix\x89PNG\r\n\x1a\ntruncated")?;
    let src = report.artifacts.first().ok_or("source missing")?;
    assert_eq!(report.artifacts.len(), 1);
    assert_ne!(src.validation.state, ArtifactValidationState::Validated);
    assert!(
        src.origins
            .iter()
            .any(|o| matches!(o, ArtifactOrigin::Source))
    );

    let deepest = b"nested member bytes";
    let inner = build_zip(&[FixtureEntry::stored(b"deep.bin", deepest)])?;
    let outer = build_zip(&[FixtureEntry::stored(b"nested.zip", &inner)])?;
    let report = analyze(&outer)?;
    let member = find_bytes(&report, &inner)?;
    let nested = find_bytes(&report, deepest)?;
    assert!(member.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::ArchiveMember {
            parent_index: 0,
            ..
        }
    )));
    assert!(nested.origins.iter().any(|o| matches!(
        o,
        ArtifactOrigin::ArchiveMember { parent_index, .. } if *parent_index == member.index
    )));
    Ok(())
}

#[test]
fn source_digest_validation_and_limits_enforced() -> TestResult {
    let png = structural_png(&[])?;
    let digest = l2_workbench::sha256(&png);
    let report =
        analyze_artifacts_with_source_sha256(&png, &digest, ArtifactAnalysisOptions::default())?;
    assert_eq!(report.source_sha256, digest);
    assert!(matches!(
        analyze_artifacts_with_source_sha256(
            b"source",
            "not-a-sha256",
            ArtifactAnalysisOptions::default()
        ),
        Err(AnalyzerError::InvalidSourceHash)
    ));

    let archive = build_zip(&[FixtureEntry::stored(b"member.bin", b"member data")])?;
    let report = analyze_artifacts(
        &archive,
        ArtifactAnalysisOptions {
            limits: AnalyzerLimits {
                max_artifacts: 1,
                max_total_work_bytes: 0,
                ..AnalyzerLimits::default()
            },
            recovery: RecoveryMode::Conservative,
        },
    )?;
    assert_eq!(
        (report.artifacts.len(), report.status),
        (1, AnalysisStatus::Partial)
    );
    assert_ne!(report.omissions, []);

    let tiny = build_zip(&[FixtureEntry::stored(b"member.bin", b"x")])?;
    let report = analyze_artifacts(
        &tiny,
        ArtifactAnalysisOptions {
            limits: AnalyzerLimits {
                max_zip_expanded_bytes: 0,
                ..AnalyzerLimits::default()
            },
            recovery: RecoveryMode::Conservative,
        },
    )?;
    assert!(!report.artifacts.iter().any(|a| a.bytes == b"x"));
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::ZipMember {
            reason: ZipArtifactOmissionReason::OperationExpandedByteLimit,
            ..
        }
    )));
    Ok(())
}

#[test]
fn input_limit_reports_partial_source_omission() -> TestResult {
    let input = b"plain bytes";
    let report = analyze_artifacts(
        input,
        ArtifactAnalysisOptions {
            limits: AnalyzerLimits {
                max_input_bytes: input.len() - 1,
                ..AnalyzerLimits::default()
            },
            ..ArtifactAnalysisOptions::default()
        },
    )?;
    assert_eq!(
        (
            report.artifacts.len(),
            report.source_sha256,
            report.source_length,
            report.status
        ),
        (
            0,
            l2_workbench::sha256(input),
            input.len(),
            AnalysisStatus::Partial
        )
    );
    assert!(
        report
            .omissions
            .iter()
            .any(AnalysisOmission::is_input_limit)
    );
    Ok(())
}

#[test]
fn salvage_mode_reports_unsupported_repair_or_keeps_complete_objects() -> TestResult {
    let salvage = ArtifactAnalysisOptions {
        recovery: RecoveryMode::Salvage,
        ..ArtifactAnalysisOptions::default()
    };
    let input = b"damaged section with no complete object";
    let report = analyze_artifacts(input, salvage)?;
    assert_eq!(
        report.artifacts.first().ok_or("source missing")?.bytes,
        input
    );
    assert_eq!(report.status, AnalysisStatus::Partial);
    assert!(
        report
            .omissions
            .iter()
            .any(AnalysisOmission::is_salvage_unsupported)
    );

    let png = structural_png(&[])?;
    let report = analyze_artifacts(&png, salvage)?;
    assert_eq!(
        (report.status, report.omissions.len()),
        (AnalysisStatus::Complete, 0)
    );
    assert_eq!(report.artifacts.first().ok_or("PNG missing")?.bytes, png);
    Ok(())
}
