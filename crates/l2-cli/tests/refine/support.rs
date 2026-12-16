use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use l2_cli::arguments::{RecoveryOptions, RefineOptions};
use l2_workbench::job::{Job, cache::SourceIdentity};
use serde_json::Value;

use super::super::LoadedSource;
use super::super::input::SourceData;
use super::run_with_job;

pub(in crate::refine) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn run(
    options: &RefineOptions,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let job = Job::new("refine test");
    run_with_job(options, output, &job)
}

pub(super) fn no_cache_options(input: PathBuf, output: PathBuf) -> RefineOptions {
    RefineOptions {
        input,
        output: Some(output),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            ..RecoveryOptions::default()
        },
    }
}

pub(super) fn read_manifest(output: &Path) -> TestResult<Value> {
    Ok(serde_json::from_slice(&fs::read(
        output.join("manifest.json"),
    )?)?)
}

pub(super) fn manifest_artifacts(manifest: &Value) -> TestResult<&[Value]> {
    manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "artifacts missing".into())
}

pub(super) fn source_omissions(manifest: &Value) -> TestResult<&[Value]> {
    manifest
        .pointer("/sources/0/omissions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "source omissions missing".into())
}

pub(super) fn file_sha256(path: &Path) -> TestResult<String> {
    serde_json::to_value(SourceIdentity::sha256_file(path)?)?
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "file digest missing".into())
}

#[cfg(target_os = "linux")]
pub(super) fn reexec_if_parent(marker: &str, test_name: &str) -> TestResult<bool> {
    if std::env::var_os(marker).is_some() {
        return Ok(false);
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([test_name, "--exact"])
        .env(marker, "1")
        .output()?;
    assert!(
        output.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(true)
}

pub(super) fn manifest_entry<'a>(
    manifest: &'a Value,
    array_name: &str,
    index: usize,
) -> TestResult<&'a Value> {
    manifest
        .get(array_name)
        .and_then(Value::as_array)
        .and_then(|entries| entries.get(index))
        .ok_or_else(|| format!("manifest {array_name} entry {index} is missing").into())
}

pub(super) fn string_field<'a>(value: &'a Value, field: &str) -> TestResult<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("manifest field {field} is missing or not a string").into())
}

pub(in crate::refine) fn structural_png() -> TestResult<Vec<u8>> {
    let mut bytes = l2_workbench::artifact::PNG_SIGNATURE.to_vec();
    let mut header = [0_u8; 13];
    header[..4].copy_from_slice(&1_u32.to_be_bytes());
    header[4..8].copy_from_slice(&1_u32.to_be_bytes());
    header[8..].copy_from_slice(&[8, 2, 0, 0, 0]);
    append_png_chunk(&mut bytes, *b"IHDR", &header)?;
    append_png_chunk(&mut bytes, *b"IEND", &[])?;
    Ok(bytes)
}

pub(in crate::refine) fn structural_zip() -> TestResult<Vec<u8>> {
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    archive.start_file(
        "member.bin",
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
    )?;
    archive.write_all(b"member payload")?;
    Ok(archive.finish()?.into_inner())
}

pub(super) fn loaded_source(label: &str, bytes: &[u8]) -> LoadedSource {
    LoadedSource {
        label: label.to_owned(),
        data: SourceData::Memory {
            bytes: bytes.to_vec(),
            sha256: l2_workbench::sha256(bytes),
            _memory: None,
        },
    }
}

pub(super) fn append_png_chunk(bytes: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) -> TestResult {
    bytes.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&kind);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&crc32fast::hash(&[kind.as_slice(), payload].concat()).to_be_bytes());
    Ok(())
}
