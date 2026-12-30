use base64::{engine::general_purpose::STANDARD, write::EncoderWriter};
use flate2::{Compression, GzBuilder, write::GzEncoder};
use l2_workbench::job::{Job, cache::SourceIdentity};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use super::{
    file_sha256, manifest_artifacts, no_cache_options, read_manifest, source_omissions,
    string_field,
};
use crate::arguments::{RecoveryProfile, RefineOptions};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn gzip_base64_encode(src: &Path, dst: &Path, corrupt_tail: bool) -> TestResult {
    let base64 = EncoderWriter::new(File::create(dst)?, &STANDARD);
    let mut gzip = GzEncoder::new(base64, Compression::none());
    io::copy(&mut File::open(src)?, &mut gzip)?;
    let mut encoded = gzip.finish()?.finish()?;
    if corrupt_tail {
        encoded.write_all(b"!")?;
    }
    encoded.sync_all()?;
    Ok(())
}

fn write_encoded_archive(dir: &Path, corrupt_tail: bool) -> TestResult<(Vec<u8>, String)> {
    let png = super::structural_png()?;
    let archive = dir.join("independent.zip");
    super::large_formats::write_archive_blocks(&archive, 0xa7, &png, 17 * 64)?;
    let hash = file_sha256(&archive)?;
    gzip_base64_encode(&archive, &dir.join("encoded.txt"), corrupt_tail)?;
    Ok((png, hash))
}

fn options(input: &Path, output: &Path) -> RefineOptions {
    let mut opts = no_cache_options(input.to_owned(), output.to_owned());
    opts.recovery.memory_limit = 64 * 1024 * 1024;
    opts.recovery.source_read_limit = 256 * 1024 * 1024;
    opts
}

fn has_png_output(artifacts: &[Value], output: &Path, png: &[u8]) -> bool {
    artifacts.iter().any(|item| {
        item.get("file")
            .and_then(Value::as_str)
            .filter(|n| Path::new(n).extension().is_some_and(|e| e == "png"))
            .and_then(|n| fs::read(output.join(n)).ok())
            .is_some_and(|bytes| bytes == png)
    })
}

#[test]
fn gzip_members_refine_to_one_validated_object() -> TestResult {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("parts.gz");
    let output = dir.path().join("result");
    let png = super::structural_png()?;
    let mut compressed = Vec::new();
    // Neither member alone is a complete image
    for piece in png.chunks(png.len().div_ceil(2)) {
        let mut member = GzEncoder::new(&mut compressed, Compression::default());
        member.write_all(piece)?;
        member.finish()?;
    }
    fs::write(&input, &compressed)?;
    let mut settings = options(&input, &output);
    settings.recovery.profile = RecoveryProfile::Deep;
    super::run(&settings, &mut Vec::new())?;
    let manifest = read_manifest(&output)?;
    assert!(has_png_output(
        manifest_artifacts(&manifest)?,
        &output,
        &png
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_stream_job_stats(
    input: &Path,
    settings: &RefineOptions,
    job: &Job,
    reads_before: u64,
) -> TestResult {
    use l2_workbench::job::Counter;

    let observed = super::range_analysis::process_read_bytes()? - reads_before;
    let snap = job.snapshot()?;
    let source_reads = snap
        .counters
        .get(&Counter::SourceReadBytes)
        .copied()
        .ok_or("read counter")?;
    assert!(
        snap.counters
            .get(&Counter::Transforms)
            .copied()
            .unwrap_or(0)
            >= 4
    );
    assert!(
        snap.counters
            .get(&Counter::ValidatedArtifacts)
            .copied()
            .unwrap_or(0)
            >= 2
    );
    let source_length = fs::metadata(input)?.len();
    assert!(source_reads <= settings.recovery.source_read_limit);
    assert!(observed >= source_reads.saturating_sub(16));
    eprintln!(
        "stream fixture: source_bytes={source_length} source_read_bytes={source_reads} process_read_bytes={observed}"
    );
    Ok(())
}

#[test]
fn refine_streams_large_base64_gzip_zip_and_validates_its_member() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (png, zip_hash) = write_encoded_archive(dir.path(), false)?;
    let (input, output) = (dir.path().join("encoded.txt"), dir.path().join("result"));
    let source_hash = SourceIdentity::sha256_file(&input)?;
    assert!(fs::metadata(&input)?.len() > 16 * 1024 * 1024);
    let job = Job::new("streamed encoded archive");
    let settings = options(&input, &output);
    #[cfg(target_os = "linux")]
    let reads_before = super::range_analysis::process_read_bytes()?;
    assert!(!super::run_with_job(&settings, &mut Vec::new(), &job)?);
    #[cfg(target_os = "linux")]
    assert_stream_job_stats(&input, &settings, &job, reads_before)?;
    assert_eq!(SourceIdentity::sha256_file(&input)?, source_hash);

    let manifest = read_manifest(&output)?;
    let artifacts = manifest_artifacts(&manifest)?;
    let zip = artifacts
        .iter()
        .find(|i| i.get("sha256").and_then(Value::as_str) == Some(&zip_hash))
        .ok_or("derived archive missing")?;
    let steps = zip
        .pointer("/origins/0/origin/steps")
        .and_then(Value::as_array)
        .ok_or("steps missing")?;
    assert_eq!(steps.len(), 2);
    assert_eq!(
        steps
            .first()
            .and_then(|s| s.pointer("/operation/kind"))
            .and_then(Value::as_str),
        Some("base64_decode")
    );
    assert_eq!(
        steps
            .get(1)
            .and_then(|s| s.pointer("/operation/kind"))
            .and_then(Value::as_str),
        Some("gzip_decompress")
    );
    assert_eq!(
        file_sha256(&output.join(string_field(zip, "file")?))?,
        zip_hash
    );
    assert!(has_png_output(artifacts, &output, &png));
    Ok(())
}

#[test]
fn refine_streams_large_encoded_png_and_publishes_exact_iend_prefix() -> TestResult {
    let dir = tempfile::tempdir()?;
    let png_path = dir.path().join("independent.png");
    let png_length = super::large_formats::write_large_png(&png_path, 17 * 64, true)?;
    let expected = dir.path().join("expected.png");
    io::copy(
        &mut File::open(&png_path)?.take(png_length),
        &mut File::create(&expected)?,
    )?;
    let (expected_hash, full_hash) = (file_sha256(&expected)?, file_sha256(&png_path)?);
    assert_ne!(expected_hash, full_hash);

    let (input, output) = (dir.path().join("encoded.txt"), dir.path().join("result"));
    gzip_base64_encode(&png_path, &input, false)?;
    assert!(fs::metadata(&input)?.len() > 16 * 1024 * 1024);
    let original = SourceIdentity::sha256_file(&input)?;
    assert!(!super::run(&options(&input, &output), &mut Vec::new())?);
    assert_eq!(SourceIdentity::sha256_file(&input)?, original);

    let manifest = read_manifest(&output)?;
    let artifact = manifest_artifacts(&manifest)?
        .iter()
        .find(|i| {
            i.get("byte_length").and_then(Value::as_u64) == Some(png_length)
                && i.pointer("/origins/0/validation/boundary") == Some(&json!("png_iend"))
        })
        .ok_or("derived PNG boundary missing")?;
    assert_eq!(string_field(artifact, "sha256")?, expected_hash);
    assert_eq!(
        file_sha256(&output.join(string_field(artifact, "file")?))?,
        expected_hash
    );
    assert_eq!(
        artifact.pointer("/origins/0/origin/output_range/length"),
        Some(&json!(png_length))
    );
    assert_eq!(
        artifact
            .pointer("/origins/0/origin/steps/1/output_sha256")
            .and_then(Value::as_str),
        Some(full_hash.as_str())
    );
    Ok(())
}

fn write_large_decoded_payload(path: &Path, png: &[u8], zip: &[u8]) -> TestResult<(u64, u64, u64)> {
    let mut payload = File::create(path)?;
    payload.write_all(&[0x91; 128])?;
    for _ in 0..17 * 64 {
        payload.write_all(&[0x91; 16 * 1024])?;
    }
    let png_off = fs::metadata(path)?.len();
    payload.write_all(png)?;
    payload.write_all(&[0x91; 64])?;
    let second_png_off = png_off + u64::try_from(png.len())? + 64;
    payload.write_all(png)?;
    payload.write_all(&[0x91; 64])?;
    let zip_off = second_png_off + u64::try_from(png.len())? + 64;
    payload.write_all(zip)?;
    payload.write_all(&[0x91; 32])?;
    payload.sync_all()?;
    Ok((png_off, second_png_off, zip_off))
}

#[test]
fn refine_carves_interior_png_and_zip_from_a_large_decoded_stream() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (png, zip) = (super::structural_png()?, super::structural_zip()?);
    let decoded = dir.path().join("decoded.bin");
    let (png_off, second_png_off, zip_off) = write_large_decoded_payload(&decoded, &png, &zip)?;

    let decoded_hash = file_sha256(&decoded)?;
    let (input, output) = (dir.path().join("encoded.txt"), dir.path().join("result"));
    gzip_base64_encode(&decoded, &input, false)?;
    assert!(fs::metadata(&input)?.len() > 16 * 1024 * 1024);
    let source_hash = SourceIdentity::sha256_file(&input)?;
    assert!(!super::run(&options(&input, &output), &mut Vec::new())?);
    assert_eq!(SourceIdentity::sha256_file(&input)?, source_hash);

    let manifest = read_manifest(&output)?;
    let artifacts = manifest_artifacts(&manifest)?;
    for (bytes, offset, format) in [
        (png.as_slice(), png_off, "png"),
        (zip.as_slice(), zip_off, "zip"),
    ] {
        let a = artifacts
            .iter()
            .find(|i| {
                i.pointer("/origins/0/origin/output_range/offset") == Some(&json!(offset))
                    && i.pointer("/origins/0/origin/steps/1/output_sha256")
                        .and_then(Value::as_str)
                        == Some(decoded_hash.as_str())
                    && i.pointer("/origins/0/validation/format") == Some(&json!(format))
            })
            .ok_or("derived interior object missing")?;
        assert_eq!(a.get("sha256"), Some(&json!(l2_workbench::sha256(bytes))));
        assert_eq!(fs::read(output.join(string_field(a, "file")?))?, bytes);
        if format == "png" {
            let origins = a
                .get("origins")
                .and_then(Value::as_array)
                .ok_or("origins")?;
            assert_eq!(origins.len(), 2);
            assert!(
                origins
                    .iter()
                    .any(|o| o.pointer("/origin/output_range/offset")
                        == Some(&json!(second_png_off)))
            );
        }
    }
    assert!(
        artifacts
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str)
                == Some(l2_workbench::sha256(b"member payload").as_str()))
    );
    assert!(source_omissions(&manifest)?.iter().any(|o| {
        o.get("kind") == Some(&json!("derived_stream_range_coverage"))
            && o.get("output_sha256").and_then(Value::as_str) == Some(decoded_hash.as_str())
            && o.get("uncovered_range").is_none_or(Value::is_null)
            && o.get("max_object_bytes")
                .and_then(Value::as_u64)
                .is_some_and(|s| s <= 4 * 1024 * 1024)
    }));
    assert!(
        manifest
            .pointer("/sources/0/work_bytes_charged")
            .and_then(Value::as_u64)
            .is_some_and(|w| w > 0)
    );
    assert!(
        manifest
            .pointer("/sources/0/zip_expanded_work_bytes_charged")
            .and_then(Value::as_u64)
            .is_some_and(|w| w >= 14)
    );
    Ok(())
}

#[test]
fn derived_png_bad_crc_and_nested_png_carving() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Bad CRC derived PNG not published
    let bad_png = dir.path().join("corrupt.png");
    super::large_formats::write_large_png(&bad_png, 150, false)?;
    let (bad_in, bad_out) = (dir.path().join("bad.txt"), dir.path().join("bad-out"));
    gzip_base64_encode(&bad_png, &bad_in, false)?;
    let mut settings = options(&bad_in, &bad_out);
    settings.recovery.memory_limit = 8 * 1024 * 1024;
    assert!(!super::run(&settings, &mut Vec::new())?);
    let m = read_manifest(&bad_out)?;
    assert!(
        !manifest_artifacts(&m)?
            .iter()
            .any(|i| i.pointer("/origins/0/validation/boundary") == Some(&json!("png_iend")))
    );
    let omissions = source_omissions(&m)?;
    assert!(omissions.iter().any(|o| {
        o.get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("derived PNG validation failed"))
    }));
    assert!(omissions.iter().any(|o| {
        o.get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("retained validated format"))
    }));

    // Valid derived PNG with interior nested PNG
    let nested = super::structural_png()?;
    let outer = dir.path().join("outer.png");
    let mut file = File::create(&outer)?;
    file.write_all(nested.get(..33).ok_or("header")?)?;
    file.write_all(&u32::try_from(nested.len() + 150 * 16 * 1024)?.to_be_bytes())?;
    file.write_all(b"rUST")?;
    let mut crc = crc32fast::Hasher::new();
    crc.update(b"rUST");
    file.write_all(&nested)?;
    crc.update(&nested);
    for _ in 0..150 {
        let block = [7_u8; 16 * 1024];
        file.write_all(&block)?;
        crc.update(&block);
    }
    file.write_all(&crc.finalize().to_be_bytes())?;
    file.write_all(nested.get(33..).ok_or("IEND")?)?;
    file.sync_all()?;
    let outer_hash = file_sha256(&outer)?;
    let (ok_in, ok_out) = (dir.path().join("ok.txt"), dir.path().join("ok-out"));
    gzip_base64_encode(&outer, &ok_in, false)?;
    let mut settings = options(&ok_in, &ok_out);
    settings.recovery.memory_limit = 8 * 1024 * 1024;
    assert!(!super::run(&settings, &mut Vec::new())?);
    let manifest = read_manifest(&ok_out)?;
    let artifacts = manifest_artifacts(&manifest)?;
    assert!(
        artifacts
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str) == Some(outer_hash.as_str()))
    );
    let inner = artifacts
        .iter()
        .find(|i| {
            i.get("sha256") == Some(&json!(l2_workbench::sha256(&nested)))
                && i.pointer("/origins/0/origin/output_range/offset") == Some(&json!(41))
                && i.pointer("/origins/0/origin/steps/1/output_sha256")
                    .and_then(Value::as_str)
                    == Some(outer_hash.as_str())
        })
        .ok_or("nested PNG range missing")?;
    assert_eq!(fs::read(ok_out.join(string_field(inner, "file")?))?, nested);
    Ok(())
}

#[test]
fn streaming_limits_observation_tail_spool_and_recursion() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Long gzip header observation limit for source and derived stream
    let gz = dir.path().join("long-header.gz");
    let mut gzip = GzBuilder::new()
        .extra(vec![0xa5; 5000])
        .write(File::create(&gz)?, Compression::none());
    for _ in 0..150 {
        gzip.write_all(&[0x91; 16 * 1024])?;
    }
    gzip.finish()?.sync_all()?;
    let b64_gz = dir.path().join("b64-long-gz.txt");
    let mut enc = EncoderWriter::new(File::create(&b64_gz)?, &STANDARD);
    io::copy(&mut File::open(&gz)?, &mut enc)?;
    enc.finish()?.sync_all()?;
    for (inp, name) in [(&gz, "src-gz"), (&b64_gz, "drv-gz")] {
        let out = dir.path().join(name);
        let orig = SourceIdentity::sha256_file(inp)?;
        let mut s = options(inp, &out);
        s.recovery.memory_limit = 8 * 1024 * 1024;
        assert!(!super::run(&s, &mut Vec::new())?);
        assert_eq!(SourceIdentity::sha256_file(inp)?, orig);
        assert!(source_omissions(&read_manifest(&out)?)?.iter().any(|o| {
            o.get("reason").and_then(Value::as_str).is_some_and(|r| {
                r.contains("gzip") && r.contains("4096") && r.contains("observation")
            })
        }));
    }

    // Invalid base64 tail rejected before publication
    let bad_dir = tempfile::tempdir()?;
    let (_png, zip_hash) = write_encoded_archive(bad_dir.path(), true)?;
    let (inp, out) = (
        bad_dir.path().join("encoded.txt"),
        bad_dir.path().join("result"),
    );
    assert!(!super::run(&options(&inp, &out), &mut Vec::new())?);
    let m = read_manifest(&out)?;
    assert!(
        !manifest_artifacts(&m)?
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str) == Some(&zip_hash))
    );
    assert!(
        source_omissions(&m)?
            .iter()
            .any(|o| o.get("kind").and_then(Value::as_str) == Some("source_stream_transform"))
    );

    // Read limit & fast-profile recursion depth limit on valid encoded archive
    let ok_dir = tempfile::tempdir()?;
    let (png, zip_hash) = write_encoded_archive(ok_dir.path(), false)?;
    let inp = ok_dir.path().join("encoded.txt");
    let lim_out = ok_dir.path().join("lim");
    let mut lim_s = options(&inp, &lim_out);
    lim_s.recovery.source_read_limit = fs::metadata(&inp)?.len() + 1024 * 1024;
    assert!(!super::run(&lim_s, &mut Vec::new())?);
    let m = read_manifest(&lim_out)?;
    assert!(
        !manifest_artifacts(&m)?
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str) == Some(&zip_hash))
    );
    assert!(source_omissions(&m)?.iter().any(|o| {
        o.get("kind").and_then(Value::as_str) == Some("source_stream_transform")
            && o.get("reason")
                .and_then(Value::as_str)
                .is_some_and(|r| r.contains("source read limit"))
    }));

    let fast_out = ok_dir.path().join("fast");
    let mut fast_s = options(&inp, &fast_out);
    fast_s.recovery.profile = RecoveryProfile::Fast;
    assert!(!super::run(&fast_s, &mut Vec::new())?);
    let m = read_manifest(&fast_out)?;
    assert!(!has_png_output(manifest_artifacts(&m)?, &fast_out, &png));
    assert!(
        source_omissions(&m)?
            .iter()
            .any(|o| o.get("kind").and_then(Value::as_str) == Some("depth_limit"))
    );
    Ok(())
}

#[test]
fn streaming_spool_limit_and_concurrent_mutation_rejection() -> TestResult {
    // Nested 3x gzip spool output limit
    let dir = tempfile::tempdir()?;
    let png = super::structural_png()?;
    let mut prev = dir.path().join("nested.zip");
    super::large_formats::write_archive_blocks(&prev, 0x6d, &png, 17 * 64)?;
    let zip_hash = file_sha256(&prev)?;
    for depth in 0..3 {
        let next = dir.path().join(format!("layer-{depth}.gz"));
        let mut enc = GzEncoder::new(File::create(&next)?, Compression::none());
        io::copy(&mut File::open(&prev)?, &mut enc)?;
        enc.finish()?.sync_all()?;
        prev = next;
    }
    let inp = dir.path().join("encoded.txt");
    let mut enc = EncoderWriter::new(File::create(&inp)?, &STANDARD);
    io::copy(&mut File::open(&prev)?, &mut enc)?;
    enc.finish()?.sync_all()?;
    let out = dir.path().join("spool-out");
    let mut s = options(&inp, &out);
    s.recovery.source_read_limit = fs::metadata(&inp)?
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_add(1024 * 1024))
        .ok_or("overflow")?;
    assert!(!super::run(&s, &mut Vec::new())?);
    let m = read_manifest(&out)?;
    assert!(
        !manifest_artifacts(&m)?
            .iter()
            .any(|i| i.get("sha256").and_then(Value::as_str) == Some(&zip_hash))
    );
    assert!(source_omissions(&m)?.iter().any(|o| {
        o.get("kind").and_then(Value::as_str) == Some("source_stream_transform")
            && o.get("reason").and_then(Value::as_str).is_some_and(|r| {
                r.contains("OutputLimitExceeded") || r.contains("budget is exhausted")
            })
    }));

    // Range reader rejects concurrent file mutation
    let mut_path = dir.path().join("mut.bin");
    fs::write(&mut_path, vec![b'a'; 1024 * 1024])?;
    let job = Job::new("changed streaming source");
    let input_set = super::prepare_input_set(&mut_path)?;
    let sources = super::read_sources(&input_set, 1, 1, &job)?;
    assert!(
        sources
            .first()
            .ok_or("src")?
            .with_range_reader(&input_set, 0, &job, |_| -> io::Result<()> {
                let mut f = fs::OpenOptions::new().write(true).open(&mut_path)?;
                f.seek(SeekFrom::Start(500_000))?;
                f.write_all(b"changed")
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn streaming_unsupported_whole_source_and_sparse_tail_object() -> TestResult {
    let dir = tempfile::tempdir()?;
    let png = super::structural_png()?;

    // Unsupported whole-source streaming reported incomplete
    let unk_path = dir.path().join("unsupported.bin");
    let mut f = File::create(&unk_path)?;
    for _ in 0..320 {
        f.write_all(&[0x91; 16 * 1024])?;
    }
    f.sync_all()?;
    let unk_out = dir.path().join("unk-out");
    let mut us = options(&unk_path, &unk_out);
    us.recovery.memory_limit = 16 * 1024 * 1024;
    assert!(!super::run(&us, &mut Vec::new())?);
    assert!(
        source_omissions(&read_manifest(&unk_out)?)?
            .iter()
            .any(|o| {
                o.get("kind").and_then(Value::as_str) == Some("source_stream_transform")
                    && o.get("reason")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.contains("no supported whole-source"))
            })
    );

    // Sparse large file with valid PNG near end
    let sparse = dir.path().join("sparse.bin");
    let length = 70_u64 * 1024 * 1024;
    let mut sf = File::create(&sparse)?;
    sf.set_len(length)?;
    sf.seek(SeekFrom::Start(length - u64::try_from(png.len())? - 32))?;
    sf.write_all(&png)?;
    sf.sync_all()?;
    let sparse_out = dir.path().join("sparse-out");
    let mut ss = options(&sparse, &sparse_out);
    ss.recovery.memory_limit = 48 * 1024 * 1024;
    ss.recovery.source_read_limit = 160 * 1024 * 1024;
    assert!(!super::run(&ss, &mut Vec::new())?);
    assert!(has_png_output(
        manifest_artifacts(&read_manifest(&sparse_out)?)?,
        &sparse_out,
        &png
    ));
    Ok(())
}
