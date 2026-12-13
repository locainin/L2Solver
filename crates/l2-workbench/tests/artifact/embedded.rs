use std::error::Error;

use l2_workbench::artifact::zip::ZipArtifactLimits;
use l2_workbench::artifact::{
    self, EmbeddedCandidate, EmbeddedDiscoveryLimits, EmbeddedDiscoveryReport, EmbeddedFormat,
    EmbeddedValidationEvidence, EmbeddedValidationFailure, PngLimits,
};

use super::{
    image_support::structural_png,
    zip_support::{self, FixtureEntry, build_zip},
};

type TestResult = Result<(), Box<dyn Error>>;

fn discovery_limits(scan_bytes: usize) -> EmbeddedDiscoveryLimits {
    EmbeddedDiscoveryLimits {
        max_scan_bytes: scan_bytes,
        max_validation_attempts: 32,
        max_candidates: 32,
        png_limits: PngLimits::default(),
        zip_limits: ZipArtifactLimits::default(),
        max_zip_operation_expanded_bytes: 1024,
    }
}

fn discover(bytes: &[u8]) -> Result<EmbeddedDiscoveryReport, Box<dyn Error>> {
    Ok(artifact::discover_embedded_objects(
        bytes,
        discovery_limits(bytes.len()),
    )?)
}

fn valid_candidate(
    report: &EmbeddedDiscoveryReport,
    format: EmbeddedFormat,
) -> Result<&EmbeddedCandidate, Box<dyn Error>> {
    report
        .candidates
        .iter()
        .find(|c| c.format == format && c.validation.is_ok())
        .ok_or_else(|| "missing validated candidate".into())
}

#[test]
fn oversized_zip_directory_is_omitted_before_any_validation_claim() -> TestResult {
    let report = discover(&zip_support::entry_count_limited_zip())?;
    assert_eq!(
        (
            report.omissions.zip_entry_count_limited,
            report.omissions.unvalidated_candidate_count
        ),
        (1, 1)
    );
    assert!(report.candidates.iter().any(|c| matches!(
        c.validation,
        Err(EmbeddedValidationFailure::ZipEntryCountLimit {
            count: 4097,
            maximum: 4096
        })
    )));
    Ok(())
}

#[test]
fn embedded_zip_png_empty_zip_and_multiple_candidates() -> TestResult {
    let archive = build_zip(&[FixtureEntry::stored(b"sample.bin", b"data")])?;
    let blob = [b"capture prefix".as_slice(), &archive, b"capture suffix"].concat();
    let report = discover(&blob)?;
    assert_eq!(report.candidates.len(), 1);
    let cand = valid_candidate(&report, EmbeddedFormat::Zip)?;
    assert_eq!(
        (cand.offset, cand.range.offset, cand.range.length),
        (14, 14, archive.len())
    );
    assert!(matches!(
        cand.validation,
        Ok(EmbeddedValidationEvidence::Zip { entry_count: 1, .. })
    ));

    let png = structural_png(&[])?;
    let blob = [
        b"unrelated prefix".as_slice(),
        &png,
        b"tail bytes are outside the PNG",
    ]
    .concat();
    let report = discover(&blob)?;
    let cand = valid_candidate(&report, EmbeddedFormat::Png)?;
    assert_eq!((cand.range.offset, cand.range.length), (16, png.len()));
    assert!(matches!(
        cand.validation,
        Ok(EmbeddedValidationEvidence::Png { trailing_range: Some(range), .. })
            if range.offset == 16 + png.len() && range.length == blob.len() - range.offset
    ));

    let empty_zip = [b"PK\x05\x06".as_slice(), &[0; 18]].concat();
    let blob = [b"prefix".as_slice(), &empty_zip].concat();
    let report = discover(&blob)?;
    let cand = valid_candidate(&report, EmbeddedFormat::Zip)?;
    assert_eq!((cand.offset, cand.range.length), (6, empty_zip.len()));
    assert!(matches!(
        cand.validation,
        Ok(EmbeddedValidationEvidence::Zip { entry_count: 0, .. })
    ));

    let other_zip = build_zip(&[FixtureEntry::stored(b"other.bin", b"other data")])?;
    let multi = [
        b"unrelated".as_slice(),
        &png,
        b"interstitial bytes",
        &other_zip,
    ]
    .concat();
    let report = discover(&multi)?;
    assert!(valid_candidate(&report, EmbeddedFormat::Png).is_ok());
    assert!(valid_candidate(&report, EmbeddedFormat::Zip).is_ok());
    Ok(())
}

#[test]
fn embedded_magic_corrupt_and_truncated_candidates_are_rejected() -> TestResult {
    let magic = [
        b"ordinary bytes".as_slice(),
        b"PK\x03\x04random marker",
        &artifact::PNG_SIGNATURE,
        b"still not an object",
    ]
    .concat();
    let report = discover(&magic)?;
    assert_ne!(report.candidates, []);
    assert!(report.candidates.iter().all(|c| c.validation.is_err()));

    let mut corrupt_png = structural_png(&[])?;
    let crc_offset = artifact::PNG_SIGNATURE.len() + 8 + 13 + 3;
    *corrupt_png
        .get_mut(crc_offset)
        .ok_or("PNG CRC byte missing")? ^= 1;
    let truncated_png = [
        artifact::PNG_SIGNATURE.as_slice(),
        &[0, 0, 0, 20, b'I', b'H', b'D', b'R'],
    ]
    .concat();
    let mut corrupt_zip = build_zip(&[FixtureEntry::stored(b"bad.bin", b"bad data")])?;
    let central = corrupt_zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .ok_or("central directory header missing")?;
    *corrupt_zip
        .get_mut(central)
        .ok_or("central signature missing")? = 0;
    let blob = [
        b"synthetic".as_slice(),
        &corrupt_png,
        b"gap",
        &truncated_png,
        b"more gap",
        &corrupt_zip,
        b"final gap",
        b"PK\x03\x04\x14\0",
    ]
    .concat();
    let report = discover(&blob)?;
    assert!(report.candidates.len() >= 4);
    assert!(report.candidates.iter().all(|c| c.validation.is_err()));
    Ok(())
}

#[test]
fn embedded_zip_and_discovery_budgets_report_typed_omissions() -> TestResult {
    let archive = build_zip(&[FixtureEntry::stored(b"budget.bin", b"data")])?;
    let blob = [b"prefix".as_slice(), &archive].concat();
    let mut policy = discovery_limits(blob.len());
    policy.max_zip_operation_expanded_bytes = 0;
    let report = artifact::discover_embedded_objects(&blob, policy)?;
    let cand = valid_candidate(&report, EmbeddedFormat::Zip)?;
    assert!(matches!(
        cand.validation,
        Ok(EmbeddedValidationEvidence::Zip {
            expanded_byte_count: 0,
            omitted_entry_count: 1,
            ..
        })
    ));

    let png = structural_png(&[])?;
    let pair = [b"prefix".as_slice(), &png, b"between", &png].concat();

    let mut out_lim = discovery_limits(pair.len());
    out_lim.max_candidates = 1;
    assert_eq!(
        artifact::discover_embedded_objects(&pair, out_lim)?
            .omissions
            .output_candidate_count,
        1
    );

    let mut work_lim = discovery_limits(pair.len());
    work_lim.max_validation_attempts = 0;
    let report = artifact::discover_embedded_objects(&pair, work_lim)?;
    assert_eq!(report.omissions.unvalidated_candidate_count, 2);
    assert!(report.candidates.iter().all(|c| matches!(
        c.validation,
        Err(EmbeddedValidationFailure::ValidationAttemptsExhausted)
    )));

    let mut scan_lim = discovery_limits(pair.len());
    scan_lim.max_scan_bytes = 8;
    let unscanned = artifact::discover_embedded_objects(&pair, scan_lim)?
        .omissions
        .unscanned_range;
    assert_eq!(
        unscanned.map(|r| (r.offset, r.length)),
        Some((8, pair.len() - 8))
    );

    let doubled = [png.as_slice(), &png].concat();
    let report = artifact::discover_embedded_objects_with_work(
        &doubled,
        discovery_limits(doubled.len()),
        doubled.len(),
    )?;
    assert_eq!(
        (
            report.validation_attempt_count,
            report.validation_input_bytes,
            report.omissions.unvalidated_candidate_count,
        ),
        (1, doubled.len(), 1)
    );
    assert!(report.candidates.iter().any(|c| matches!(
        c.validation,
        Err(EmbeddedValidationFailure::ValidationWorkExhausted)
    )));
    Ok(())
}
