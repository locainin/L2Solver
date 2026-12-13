use std::{
    error::Error,
    io::{self, Cursor, Read},
};

use super::{image_support::structural_png, zip_support};
use l2_workbench::artifact::{
    AnalysisFormat, AnalysisOmission, AnalysisStatus, ArtifactAnalysis, ArtifactAnalysisOptions,
    ArtifactOrigin, ArtifactValidationState, EmbeddedFormat, FileRange, StreamMemory,
    StreamSourceAnalysis, ZipEndScanLimits, analyze_artifacts_from_reader,
    analyze_artifacts_observing_zip_ends,
};
use l2_workbench::job::{MemoryBudget, MemoryClass, MemoryError};

type TestResult = Result<(), Box<dyn Error>>;

const NO_ZIP_SCAN: ZipEndScanLimits = ZipEndScanLimits {
    max_scan_bytes: 0,
    max_candidates: 0,
};

struct TestReader<'a> {
    cursor: Cursor<&'a [u8]>,
    max_chunk: Option<usize>,
    bytes: usize,
    largest: usize,
    calls: usize,
}

impl<'a> TestReader<'a> {
    const fn new(source: &'a [u8], max_chunk: Option<usize>) -> Self {
        Self {
            cursor: Cursor::new(source),
            max_chunk,
            bytes: 0,
            largest: 0,
            calls: 0,
        }
    }
}

impl Read for TestReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        self.largest = self.largest.max(buffer.len());
        let slice = match self.max_chunk {
            Some(cap) => {
                let count = buffer.len().min(cap);
                buffer
                    .get_mut(..count)
                    .ok_or_else(|| io::Error::other("invalid test buffer"))?
            }
            None => buffer,
        };
        let count = self.cursor.read(slice)?;
        self.bytes += count;
        Ok(count)
    }
}

fn options() -> ArtifactAnalysisOptions {
    let mut opts = ArtifactAnalysisOptions::default();
    opts.limits.max_input_bytes = 512;
    opts.limits.max_total_output_bytes = 4096;
    opts.limits.max_total_work_bytes = 32_768;
    opts.limits.max_artifacts = 16;
    opts
}

fn observe_with_checkpoint(
    reader: &mut impl Read,
    len: usize,
    opts: ArtifactAnalysisOptions,
    checkpoint: Option<usize>,
    scan_png: bool,
) -> io::Result<StreamSourceAnalysis> {
    analyze_artifacts_observing_zip_ends(reader, len, opts, checkpoint, scan_png, NO_ZIP_SCAN, None)
}

fn analyze_bytes(bytes: &[u8], opts: ArtifactAnalysisOptions) -> io::Result<ArtifactAnalysis> {
    analyze_artifacts_from_reader(&mut Cursor::new(bytes), bytes.len(), opts)
}

#[test]
fn retained_range_bytes_grow_the_shared_report_lease() -> TestResult {
    let png = structural_png(&[])?;
    let source = [b"prefix".as_slice(), png.as_slice()].concat();

    let budget = MemoryBudget::new(4096);
    let mut png_mem = budget.try_reserve(MemoryClass::Executor, 0)?;
    let mut report_mem = budget.try_reserve(MemoryClass::Executor, 0)?;
    let result = analyze_artifacts_observing_zip_ends(
        &mut Cursor::new(&source),
        source.len(),
        options(),
        None,
        false,
        NO_ZIP_SCAN,
        Some(StreamMemory {
            png_metadata: &mut png_mem,
            report: &mut report_mem,
        }),
    )?;
    assert!(result.analysis.artifacts.iter().any(|a| a.bytes == png));
    assert!(report_mem.bytes() >= u64::try_from(png.len())?);
    drop((result, report_mem, png_mem));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let tiny = MemoryBudget::new(1);
    let mut png_mem = tiny.try_reserve(MemoryClass::Executor, 0)?;
    let mut report_mem = tiny.try_reserve(MemoryClass::Executor, 0)?;
    let error = analyze_artifacts_observing_zip_ends(
        &mut Cursor::new(&source),
        source.len(),
        options(),
        None,
        false,
        NO_ZIP_SCAN,
        Some(StreamMemory {
            png_metadata: &mut png_mem,
            report: &mut report_mem,
        }),
    )
    .err()
    .ok_or("range output ignored memory pressure")?;
    assert!(matches!(
        error
            .get_ref()
            .and_then(|s| s.downcast_ref::<MemoryError>()),
        Some(MemoryError::Limit { .. })
    ));
    Ok(())
}

#[test]
fn zip_end_observation_crosses_short_reads_and_captures_the_prefix_hash() -> TestResult {
    let mut source = b"prefixPK\x05\x06".to_vec();
    source.extend_from_slice(&[0_u8; 18]);
    let boundary = source.len();
    source.extend_from_slice(&[9_u8; 300]);
    let mut reader = TestReader::new(&source, Some(3));
    let result = analyze_artifacts_observing_zip_ends(
        &mut reader,
        source.len(),
        options(),
        None,
        false,
        ZipEndScanLimits {
            max_scan_bytes: source.len(),
            max_candidates: 4,
        },
        None,
    )?;
    let obs = result.zip_observation.ok_or("ZIP observation missing")?;
    assert_eq!(obs.candidates.len(), 1);
    let cand = obs.candidates.first().ok_or("candidate missing")?;
    assert_eq!(cand.end, boundary);
    assert_eq!(
        cand.sha256,
        l2_workbench::sha256(source.get(..boundary).ok_or("prefix missing")?)
    );
    assert_eq!(reader.bytes, source.len());
    assert_eq!(result.analysis.source_sha256, l2_workbench::sha256(&source));
    Ok(())
}

#[test]
fn zip_end_observation_reports_candidate_and_scan_limits() -> TestResult {
    let mut source = Vec::new();
    for _ in 0..3 {
        source.extend_from_slice(b"PK\x05\x06");
        source.extend_from_slice(&[0_u8; 18]);
    }
    let obs = analyze_artifacts_observing_zip_ends(
        &mut Cursor::new(&source),
        source.len(),
        options(),
        None,
        false,
        ZipEndScanLimits {
            max_scan_bytes: source.len(),
            max_candidates: 1,
        },
        None,
    )?
    .zip_observation
    .ok_or("ZIP observation missing")?;
    assert_eq!((obs.candidates.len(), obs.omitted_candidates), (1, 2));

    let obs = analyze_artifacts_observing_zip_ends(
        &mut Cursor::new(&source),
        source.len(),
        options(),
        None,
        false,
        ZipEndScanLimits {
            max_scan_bytes: 10,
            max_candidates: 4,
        },
        None,
    )?
    .zip_observation
    .ok_or("ZIP observation missing")?;
    assert_eq!(
        (obs.scanned_bytes, obs.candidates.len(), obs.unscanned_bytes),
        (10, 0, source.len())
    );
    Ok(())
}

#[test]
fn png_iend_and_zip_end_hashes_remain_exact_with_shared_lookahead() -> TestResult {
    let png = structural_png(&[])?;
    let mut source = png.clone();
    source.extend_from_slice(b"PK\x05\x06");
    let mut fields = [0_u8; 18];
    *fields.get_mut(16).ok_or("comment length missing")? = 7;
    source.extend_from_slice(&fields);
    source.extend_from_slice(b"comment");
    let zip_end = source.len();
    source.extend_from_slice(b"after ZIP");
    let result = analyze_artifacts_observing_zip_ends(
        &mut Cursor::new(&source),
        source.len(),
        options(),
        Some(zip_end),
        true,
        ZipEndScanLimits {
            max_scan_bytes: source.len(),
            max_candidates: 4,
        },
        None,
    )?;
    assert_eq!(
        result.png.ok_or("PNG missing")?.sha256,
        l2_workbench::sha256(&png)
    );
    let obs = result.zip_observation.ok_or("ZIP observation missing")?;
    let end = obs.candidates.first().ok_or("ZIP end missing")?;
    assert_eq!(end.end, zip_end);
    assert_eq!(
        end.sha256,
        l2_workbench::sha256(source.get(..zip_end).ok_or("ZIP prefix missing")?)
    );
    assert_eq!(result.prefix_sha256.as_deref(), Some(end.sha256.as_str()));
    Ok(())
}

#[test]
fn prefix_checkpoint_and_full_source_hash_share_one_reader_pass() -> TestResult {
    let source = structural_png(&[])?;
    let checkpoint = 17;
    let prefix_hash = l2_workbench::sha256(source.get(..checkpoint).ok_or("prefix missing")?);
    let source_hash = l2_workbench::sha256(&source);
    for scan_png in [false, true] {
        let result = observe_with_checkpoint(
            &mut Cursor::new(&source),
            source.len(),
            options(),
            Some(checkpoint),
            scan_png,
        )?;
        assert_eq!(result.prefix_sha256.as_deref(), Some(prefix_hash.as_str()));
        assert_eq!(result.analysis.source_sha256, source_hash);
        assert_eq!(result.png.is_some(), scan_png);
    }
    let small = [0_u8; 8];
    assert!(
        observe_with_checkpoint(
            &mut Cursor::new(&small),
            small.len(),
            options(),
            Some(9),
            false
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn streamed_png_hashing_crc_and_work_limit() -> TestResult {
    let png = structural_png(&[])?;
    let source = [png.as_slice(), b"unchanged trailing bytes"].concat();
    let mut reader = TestReader::new(&source, None);
    let mut settings = options();
    settings.limits.max_input_bytes = 256;
    let result = observe_with_checkpoint(&mut reader, source.len(), settings, None, true)?;
    let boundary = result.png.ok_or("valid PNG was not identified")?;
    assert_eq!(
        (boundary.range, boundary.chunk_count, reader.bytes),
        (
            FileRange {
                offset: 0,
                length: png.len()
            },
            2,
            source.len()
        )
    );
    assert_eq!(boundary.sha256, l2_workbench::sha256(&png));
    assert_eq!(result.analysis.source_sha256, l2_workbench::sha256(&source));

    let mut bad = png.clone();
    *bad.last_mut().ok_or("PNG is empty")? ^= 1;
    let res = observe_with_checkpoint(&mut Cursor::new(&bad), bad.len(), options(), None, true)?;
    assert!(res.png.is_none());
    assert_eq!(res.analysis.source_sha256, l2_workbench::sha256(&bad));

    let mut limited = options();
    limited.limits.max_total_work_bytes = 8;
    let res = observe_with_checkpoint(&mut Cursor::new(&png), png.len(), limited, None, true)?;
    assert!(res.png.is_none());
    assert_eq!(res.analysis.source_sha256, l2_workbench::sha256(&png));
    assert!(res.analysis.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeValidationLimit {
            format: AnalysisFormat::Png,
            ..
        }
    )));
    Ok(())
}

#[test]
fn rolling_ranges_validate_objects_across_windows_and_keep_duplicate_origins() -> TestResult {
    let png = structural_png(&[])?;
    let zip = zip_support::build_zip(&[zip_support::FixtureEntry::stored(b"member", b"payload")])?;
    let mut bytes = vec![0_u8; 1536];
    let png_offsets = [252_usize, 700];
    let zip_offset = 1020;
    for offset in png_offsets {
        bytes
            .get_mut(offset..offset + png.len())
            .ok_or("PNG fixture exceeds source")?
            .copy_from_slice(&png);
    }
    bytes
        .get_mut(zip_offset..zip_offset + zip.len())
        .ok_or("ZIP fixture exceeds source")?
        .copy_from_slice(&zip);
    let report = analyze_bytes(&bytes, options())?;
    assert_eq!(report.source_sha256, l2_workbench::sha256(&bytes));
    assert_eq!(report.status, AnalysisStatus::Partial);

    let png_art = report
        .artifacts
        .iter()
        .find(|a| a.bytes == png)
        .ok_or("PNG missing")?;
    assert_eq!(png_art.validation.state, ArtifactValidationState::Validated);
    for offset in png_offsets {
        assert!(png_art.origins.contains(&ArtifactOrigin::SourceRange {
            range: FileRange {
                offset,
                length: png.len()
            },
            format: EmbeddedFormat::Png,
        }));
    }
    let zip_art = report
        .artifacts
        .iter()
        .find(|a| a.bytes == zip)
        .ok_or("ZIP missing")?;
    assert_eq!(zip_art.validation.state, ArtifactValidationState::Validated);
    assert!(zip_art.origins.contains(&ArtifactOrigin::SourceRange {
        range: FileRange {
            offset: zip_offset,
            length: zip.len()
        },
        format: EmbeddedFormat::Zip,
    }));
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage {
            max_object_bytes: 256,
            ..
        }
    )));
    Ok(())
}

#[test]
fn rolling_ranges_work_limits_errors_and_stream_bounds() -> TestResult {
    let bytes = vec![0_u8; 4096];
    let mut opts = options();
    opts.limits.max_total_work_bytes = 1024;
    let report = analyze_bytes(&bytes, opts)?;
    assert_eq!(
        (report.source_sha256, report.status, report.artifacts.len()),
        (l2_workbench::sha256(&bytes), AnalysisStatus::Partial, 0)
    );
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage {
            uncovered_range: Some(_),
            ..
        }
    )));

    let mut opts = options();
    opts.limits.max_total_work_bytes = 768;
    let report = analyze_bytes(&bytes, opts)?;
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage {
            uncovered_range: Some(FileRange {
                offset: 256,
                length: 3840
            }),
            ..
        }
    )));

    let err = analyze_artifacts_from_reader(&mut FailedRead, 4096, options())
        .err()
        .ok_or("read failure ignored")?;
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let short = vec![0_u8; 64];
    for declared in [63, 65] {
        assert!(
            analyze_artifacts_from_reader(&mut Cursor::new(&short), declared, options()).is_err()
        );
    }
    Ok(())
}

struct FailedRead;

impl Read for FailedRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "source read failed",
        ))
    }
}

#[test]
fn rolling_ranges_reject_malformed_encoded_and_limited_objects() -> TestResult {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let png = structural_png(&[])?;
    let mut corrupt = png.clone();
    *corrupt.last_mut().ok_or("empty PNG")? ^= 1;
    let encoded = STANDARD.encode(&png);
    let source = [corrupt.as_slice(), encoded.as_bytes()].concat();
    let report = analyze_bytes(&source, options())?;
    assert_eq!(report.status, AnalysisStatus::Partial);
    assert_eq!(report.artifacts, []);

    let limited_zip = zip_support::entry_count_limited_zip();
    let report = analyze_bytes(&limited_zip, options())?;
    assert_eq!(report.artifacts, []);
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage { omitted_candidates, .. } if *omitted_candidates > 0
    )));

    let mut sig_opts = options();
    sig_opts.limits.max_signature_scan_bytes = 1;
    let report = analyze_bytes(&png, sig_opts)?;
    let art = report.artifacts.first().ok_or("PNG missing")?;
    assert_eq!(art.validation.state, ArtifactValidationState::Validated);
    assert!(!art.signatures_scanned);
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage { signature_scans_omitted, .. } if *signature_scans_omitted > 0
    )));

    let mut zero_out = options();
    zero_out.limits.max_total_output_bytes = 0;
    let report = analyze_bytes(&png, zero_out)?;
    assert_eq!(
        (report.source_sha256, report.artifacts.len()),
        (l2_workbench::sha256(&png), 0)
    );
    assert!(report.omissions.iter().any(|o| matches!(
        o,
        AnalysisOmission::SourceRangeCoverage { omitted_candidates, .. } if *omitted_candidates > 0
    )));
    Ok(())
}

#[test]
fn rolling_ranges_bound_window_and_exhausted_tail_reads() -> TestResult {
    let bytes = vec![0_u8; 4096];
    let mut reader = TestReader::new(&bytes, None);
    analyze_artifacts_from_reader(&mut reader, bytes.len(), options())?;
    assert!(reader.largest <= options().limits.max_input_bytes);

    let mut reader = TestReader::new(&bytes, None);
    let mut opts = options();
    opts.limits.max_input_bytes = 2;
    opts.limits.max_total_work_bytes = 1;
    let report = analyze_artifacts_from_reader(&mut reader, bytes.len(), opts)?;
    assert_eq!(report.source_sha256, l2_workbench::sha256(&bytes));
    assert!(
        reader.calls <= 4,
        "exhausted tail required {} reads",
        reader.calls
    );
    Ok(())
}
