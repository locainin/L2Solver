use std::{
    error::Error,
    fs,
    io::{self, Write},
    path::Path,
};

use super::{
    file_sha256, manifest_artifacts, no_cache_options, read_manifest, source_omissions,
    string_field,
};
use crate::arguments::RefineOptions;
use l2_workbench::job::{Counter, Job, cache::SourceIdentity};
use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn write_large_archive(path: &Path, fill: u8, png: &[u8]) -> TestResult {
    write_archive_blocks(path, fill, png, 320)
}

pub(super) fn write_archive_blocks(path: &Path, fill: u8, png: &[u8], blocks: usize) -> TestResult {
    let mut writer = zip::ZipWriter::new(fs::File::create(path)?);
    writer.start_file(
        "large.bin",
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
    )?;
    for _ in 0..blocks {
        writer.write_all(&[fill; 16 * 1024])?;
    }
    writer.start_file(
        "small.png",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )?;
    writer.write_all(png)?;
    writer.finish()?.sync_all()?;
    Ok(())
}

pub(super) fn write_large_png(path: &Path, blocks: usize, valid_crc: bool) -> TestResult<u64> {
    let basic = super::structural_png()?;
    let mut file = fs::File::create(path)?;
    file.write_all(basic.get(..33).ok_or("PNG header missing")?)?;
    let payload_length = blocks.checked_mul(16 * 1024).ok_or("PNG size overflow")?;
    file.write_all(&u32::try_from(payload_length)?.to_be_bytes())?;
    file.write_all(b"rUST")?;
    let mut crc = crc32fast::Hasher::new();
    crc.update(b"rUST");
    for _ in 0..blocks {
        let bytes = [7_u8; 16 * 1024];
        crc.update(&bytes);
        file.write_all(&bytes)?;
    }
    let checksum = if valid_crc {
        crc.finalize()
    } else {
        crc.finalize() ^ 1
    };
    file.write_all(&checksum.to_be_bytes())?;
    file.write_all(basic.get(33..).ok_or("PNG IEND missing")?)?;
    let png_length = fs::metadata(path)?.len();
    file.write_all(b"trailing bytes are not part of the PNG")?;
    file.sync_all()?;
    Ok(png_length)
}

fn budgeted_options(
    input: &Path,
    output: &Path,
    mem_mib: u64,
    read_mib: Option<u64>,
) -> RefineOptions {
    let mut opts = no_cache_options(input.to_owned(), output.to_owned());
    opts.recovery.memory_limit = mem_mib * 1024 * 1024;
    if let Some(r) = read_mib {
        opts.recovery.source_read_limit = r * 1024 * 1024;
    }
    opts
}

fn read_counter(job: &Job) -> TestResult<u64> {
    job.snapshot()?
        .counters
        .get(&Counter::SourceReadBytes)
        .copied()
        .ok_or_else(|| "read counter missing".into())
}

#[cfg(target_os = "linux")]
#[test]
fn large_png_is_published_to_iend_after_one_source_pass() -> TestResult {
    if super::reexec_if_parent(
        "L2_TEST_LARGE_PNG_READS_CHILD",
        "refine::tests::large_formats::large_png_is_published_to_iend_after_one_source_pass",
    )? {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let (input, output) = (dir.path().join("large.png"), dir.path().join("result"));
    let png_length = write_large_png(&input, 70 * 64, true)?;
    let source_length = fs::metadata(&input)?.len();
    assert!(png_length > 64 * 1024 * 1024);
    let options = budgeted_options(&input, &output, 128, Some(160));
    let job = Job::new("large PNG read accounting");
    let before = super::range_analysis::process_read_bytes()?;
    assert!(!super::run_with_job(&options, &mut Vec::new(), &job)?);
    let observed = super::range_analysis::process_read_bytes()? - before;
    let reads = read_counter(&job)?;
    assert!(
        reads >= source_length + png_length
            && reads <= source_length + png_length + 2 * 1024 * 1024
    );
    assert!(reads <= options.recovery.source_read_limit);
    assert!(
        observed >= reads.saturating_sub(16) && observed <= reads + 128 * 1024,
        "accounted {reads}, observed {observed}"
    );

    let manifest = read_manifest(&output)?;
    let png = manifest_artifacts(&manifest)?
        .iter()
        .find(|i| i.get("byte_length").and_then(Value::as_u64) == Some(png_length))
        .ok_or("large PNG missing")?;
    let name = string_field(png, "file")?;
    assert_eq!(
        Path::new(name)
            .extension()
            .and_then(std::ffi::OsStr::to_str),
        Some("png")
    );
    assert_eq!(
        string_field(png, "sha256")?,
        file_sha256(&output.join(name))?
    );
    assert_eq!(
        png.pointer("/origins/0/validation/boundary")
            .and_then(Value::as_str),
        Some("png_iend")
    );
    assert_eq!(
        png.pointer("/nodes/0/validated_as").and_then(Value::as_str),
        Some("png_structure")
    );
    assert_eq!(
        manifest
            .pointer("/sources/0/sha256")
            .and_then(Value::as_str),
        Some(file_sha256(&input)?.as_str())
    );
    Ok(())
}

#[test]
fn large_png_bad_crc_and_read_limit_omissions() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Bad CRC not published
    let bad_in = dir.path().join("corrupt.png");
    let bad_out = dir.path().join("bad-result");
    let bad_len = write_large_png(&bad_in, 320, false)?;
    assert!(!super::run(
        &budgeted_options(&bad_in, &bad_out, 16, None),
        &mut Vec::new()
    )?);
    assert!(
        !manifest_artifacts(&read_manifest(&bad_out)?)?
            .iter()
            .any(|i| i.get("byte_length").and_then(Value::as_u64) == Some(bad_len))
    );

    // Read limit records explicit omission
    let lim_in = dir.path().join("large.png");
    let lim_out = dir.path().join("lim-result");
    let lim_len = write_large_png(&lim_in, 320, true)?;
    assert!(!super::run(
        &budgeted_options(&lim_in, &lim_out, 16, Some(7)),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&lim_out)?;
    assert!(
        !manifest_artifacts(&manifest)?
            .iter()
            .any(|i| i.get("byte_length").and_then(Value::as_u64) == Some(lim_len))
    );
    assert!(
        source_omissions(&manifest)?.iter().any(
            |i| i.get("kind").and_then(Value::as_str) == Some("source_range_output_read_limit")
        )
    );
    Ok(())
}

#[test]
fn archive_above_sixty_four_mib_keeps_its_exact_boundary_and_small_member() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (input, output) = (dir.path().join("large.zip"), dir.path().join("result"));
    let png = super::structural_png()?;
    write_archive_blocks(&input, 7, &png, 70 * 64)?;
    let length = fs::metadata(&input)?.len();
    assert!(length > 64 * 1024 * 1024);
    assert!(!super::run(
        &budgeted_options(&input, &output, 8, Some(160)),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&output)?;
    let artifacts = manifest_artifacts(&manifest)?;
    let archive = artifacts
        .iter()
        .find(|i| i.get("byte_length").and_then(Value::as_u64) == Some(length))
        .ok_or("large archive missing")?;
    assert_eq!(
        SourceIdentity::sha256_file(output.join(string_field(archive, "file")?))?,
        SourceIdentity::sha256_file(&input)?
    );
    assert!(
        artifacts
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str)
                == Some(l2_workbench::sha256(&png).as_str()))
    );
    Ok(())
}

#[test]
fn prefixed_archive_with_overlay_keeps_exact_zip_range_and_member_origin() -> TestResult {
    let dir = tempfile::tempdir()?;
    let archive_path = dir.path().join("archive.zip");
    let (input, output) = (
        dir.path().join("prefixed-with-overlay.bin"),
        dir.path().join("result"),
    );
    let png = super::structural_png()?;
    write_archive_blocks(&archive_path, 3, &png, 70 * 64)?;
    let mut source = fs::File::create(&input)?;
    source.write_all(b"executable prefix")?;
    io::copy(&mut fs::File::open(archive_path)?, &mut source)?;
    source.sync_all()?;
    let archive_length = fs::metadata(&input)?.len();
    let archive_hash = file_sha256(&input)?;
    source.write_all(b"overlay after ZIP boundary")?;
    source.sync_all()?;

    assert!(!super::run(
        &budgeted_options(&input, &output, 8, Some(160)),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&output)?;
    let artifacts = manifest_artifacts(&manifest)?;
    let archive = artifacts
        .iter()
        .find(|i| i.get("sha256").and_then(Value::as_str) == Some(archive_hash.as_str()))
        .ok_or("exact ZIP range missing")?;
    assert_eq!(
        archive.get("byte_length").and_then(Value::as_u64),
        Some(archive_length)
    );
    assert_eq!(
        archive
            .pointer("/origins/0/origin/range/length")
            .and_then(Value::as_u64),
        Some(archive_length)
    );
    assert_eq!(
        file_sha256(&output.join(string_field(archive, "file")?))?,
        archive_hash
    );
    assert_ne!(
        manifest
            .pointer("/sources/0/sha256")
            .and_then(Value::as_str),
        Some(archive_hash.as_str())
    );
    let member = artifacts
        .iter()
        .find(|i| {
            i.get("sha256").and_then(Value::as_str) == Some(l2_workbench::sha256(&png).as_str())
        })
        .ok_or("member missing")?;
    assert_eq!(
        member
            .pointer("/origins/0/origin/archive_range/length")
            .and_then(Value::as_u64),
        Some(archive_length)
    );
    Ok(())
}

#[test]
fn multiple_plausible_zip_end_boundaries_are_reported_as_partial() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (input, output) = (dir.path().join("ambiguous.zip"), dir.path().join("result"));
    write_large_archive(&input, 4, &super::structural_png()?)?;
    let mut source = fs::OpenOptions::new().append(true).open(&input)?;
    source.write_all(b"PK\x05\x06")?;
    source.write_all(&[0_u8; 18])?;
    source.sync_all()?;
    assert!(!super::run(
        &budgeted_options(&input, &output, 8, Some(16)),
        &mut Vec::new()
    )?);
    assert!(source_omissions(&read_manifest(&output)?)?.iter().any(|i| {
        i.get("kind").and_then(Value::as_str) == Some("source_range_validation_limit")
            && i.get("reason")
                .and_then(Value::as_str)
                .is_some_and(|r| r.contains("multiple ZIP end boundaries"))
    }));
    Ok(())
}

#[test]
fn zip_before_a_large_overlay_is_found_during_the_source_pass() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (input, output) = (
        dir.path().join("archive-with-overlay.bin"),
        dir.path().join("result"),
    );
    write_archive_blocks(&input, 5, &super::structural_png()?, 70 * 64)?;
    let archive_length = fs::metadata(&input)?.len();
    let archive_digest = file_sha256(&input)?;
    let mut source = fs::OpenOptions::new().append(true).open(&input)?;
    for _ in 0..64 {
        source.write_all(&[0_u8; 16 * 1024])?;
    }
    source.sync_all()?;
    let source_length = fs::metadata(&input)?.len();
    let job = Job::new("large ZIP overlay");
    assert!(!super::run_with_job(
        &budgeted_options(&input, &output, 192, Some(160)),
        &mut Vec::new(),
        &job
    )?);
    let reads = read_counter(&job)?;
    assert!(
        reads >= source_length + archive_length
            && reads <= source_length + archive_length + 1024 * 1024
    );
    let manifest = read_manifest(&output)?;
    let artifact = manifest_artifacts(&manifest)?
        .iter()
        .find(|i| i.get("sha256").and_then(Value::as_str) == Some(archive_digest.as_str()))
        .ok_or("ZIP before large overlay missed")?;
    assert_eq!(
        artifact.get("byte_length").and_then(Value::as_u64),
        Some(archive_length)
    );
    Ok(())
}

#[test]
fn file_backed_zip_publishes_exact_archive_and_handles_read_limit() -> TestResult {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("large.zip");
    let png = super::structural_png()?;
    write_large_archive(&input, 0, &png)?;
    let length = fs::metadata(&input)?.len();
    let source_hash = file_sha256(&input)?;

    // Sufficient budget publishes exact archive and small PNG member
    let out_ok = dir.path().join("ok");
    let opts_ok = budgeted_options(&input, &out_ok, 8, Some(16));
    let job_ok = Job::new("large archive refinement");
    assert!(!super::run_with_job(&opts_ok, &mut Vec::new(), &job_ok)?);
    let manifest = read_manifest(&out_ok)?;
    assert_eq!(
        manifest
            .pointer("/sources/0/sha256")
            .and_then(Value::as_str),
        Some(source_hash.as_str())
    );
    let artifacts = manifest_artifacts(&manifest)?;
    let archive = artifacts
        .iter()
        .find(|i| i.get("sha256").and_then(Value::as_str) == Some(source_hash.as_str()))
        .ok_or("ZIP missing")?;
    assert_eq!(
        archive.get("byte_length").and_then(Value::as_u64),
        Some(length)
    );
    let filename = string_field(archive, "file")?;
    assert!(Path::new(filename).extension().is_some_and(|e| e == "zip"));
    assert_eq!(
        SourceIdentity::sha256_file(out_ok.join(filename))?,
        SourceIdentity::sha256_file(&input)?
    );
    assert!(artifacts.iter().any(|i| {
        i.get("sha256").and_then(Value::as_str) == Some(l2_workbench::sha256(&png).as_str())
            && i.get("file")
                .and_then(Value::as_str)
                .is_some_and(|n| Path::new(n).extension().is_some_and(|e| e == "png"))
    }));
    assert!(
        source_omissions(&manifest)?
            .iter()
            .any(|i| i.get("kind").and_then(Value::as_str) == Some("zip_member"))
    );
    let reads = read_counter(&job_ok)?;
    assert!(reads >= length * 2 && reads <= opts_ok.recovery.source_read_limit);

    // Tight read limit reports omission but still keeps small member
    let out_lim = dir.path().join("lim");
    let opts_lim = budgeted_options(&input, &out_lim, 8, Some(7));
    let job_lim = Job::new("archive copy limit");
    assert!(!super::run_with_job(&opts_lim, &mut Vec::new(), &job_lim)?);
    let m2 = read_manifest(&out_lim)?;
    let a2 = manifest_artifacts(&m2)?;
    assert!(
        !a2.iter()
            .any(|i| i.get("byte_length").and_then(Value::as_u64) == Some(length))
    );
    assert!(
        a2.iter().any(|i| i.get("sha256").and_then(Value::as_str)
            == Some(l2_workbench::sha256(&png).as_str()))
    );
    assert!(
        source_omissions(&m2)?.iter().any(
            |i| i.get("kind").and_then(Value::as_str) == Some("source_range_output_read_limit")
        )
    );
    assert!(read_counter(&job_lim)? <= opts_lim.recovery.source_read_limit);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn multiple_file_backed_archives_count_metadata_and_publication_reads() -> TestResult {
    if super::reexec_if_parent(
        "L2_TEST_MULTIPLE_ARCHIVE_READS_CHILD",
        "refine::tests::large_formats::multiple_file_backed_archives_count_metadata_and_publication_reads",
    )? {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let (input, output) = (dir.path().join("inputs"), dir.path().join("result"));
    fs::create_dir(&input)?;
    let png = super::structural_png()?;
    let (first, second) = (input.join("first.zip"), input.join("second.zip"));
    write_large_archive(&first, 0, &png)?;
    write_large_archive(&second, 1, &png)?;
    let total_length = fs::metadata(&first)?.len() + fs::metadata(&second)?.len();
    fs::write(
        input.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "artifacts": [
                {"file": "first.zip", "byte_length": fs::metadata(&first)?.len()},
                {"file": "second.zip", "byte_length": fs::metadata(&second)?.len()}
            ]
        }))?,
    )?;
    let options = budgeted_options(&input, &output, 8, Some(30));
    let job = Job::new("multiple file-backed archive reads");
    let before = super::range_analysis::process_read_bytes()?;
    assert!(!super::run_with_job(&options, &mut Vec::new(), &job)?);
    let observed = super::range_analysis::process_read_bytes()? - before;
    let reads = read_counter(&job)?;
    assert!(reads > 2 * total_length && reads <= options.recovery.source_read_limit);
    assert!(
        observed >= reads.saturating_sub(16) && observed <= reads + 128 * 1024,
        "accounted {reads}, observed {observed}"
    );

    let manifest = read_manifest(&output)?;
    let artifacts = manifest_artifacts(&manifest)?;
    for path in [first, second] {
        let digest = file_sha256(&path)?;
        let artifact = artifacts
            .iter()
            .find(|i| i.get("sha256").and_then(Value::as_str) == Some(digest.as_str()))
            .ok_or("archive missing")?;
        assert_eq!(
            SourceIdentity::sha256_file(output.join(string_field(artifact, "file")?))?,
            SourceIdentity::sha256_file(&path)?
        );
    }
    Ok(())
}
