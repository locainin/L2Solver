//! Distinguish recovered content from optional search work

use super::{
    TestResult, manifest_artifacts, no_cache_options, read_manifest, run, source_omissions,
    string_field,
};
use flate2::{Compression, write::GzEncoder};
use l2_cli::arguments::RecoveryProfile;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Cursor, Write},
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

#[test]
fn deep_refine_admits_large_gzip_input_and_output() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source.gz");
    let expected = vec![0x91; 1_159_821];
    let mut gzip = GzEncoder::new(fs::File::create(&source)?, Compression::none());
    gzip.write_all(&expected)?;
    gzip.finish()?;
    assert!(source.metadata()?.len() > 1 << 20);

    let ordinary = root.path().join("normal");
    let mut options = no_cache_options(source, ordinary.clone());
    assert!(!run(&options, &mut Vec::new())?);
    assert!(
        source_omissions(&read_manifest(&ordinary)?)?
            .iter()
            .any(|item| item.get("kind") == Some(&json!("transform_input_limit")))
    );

    let deep = root.path().join("deep");
    options.output = Some(deep.clone());
    options.recovery.profile = RecoveryProfile::Deep;
    run(&options, &mut Vec::new())?;
    let manifest = read_manifest(&deep)?;
    let child = manifest_artifacts(&manifest)?
        .iter()
        .find(|item| {
            item.pointer("/origins/0/origin/operation/kind") == Some(&json!("gzip_decompress"))
        })
        .ok_or("missing decoded gzip")?;
    assert_eq!(
        string_field(child, "sha256")?,
        l2_workbench::sha256(&expected)
    );
    assert_eq!(fs::read(deep.join(string_field(child, "file")?))?, expected);
    Ok(())
}

#[test]
fn verified_zip_entries_survive_incomplete_region_search() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source.zip");
    let output = root.path().join("out");
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    // The two central-directory entries share their payload, with one published file
    for name in ["one", "two"] {
        archive.start_file(name, stored)?;
        archive.write_all(&b"x|".repeat(100))?;
    }
    fs::write(&source, archive.finish()?.into_inner())?;
    assert!(!run(
        &no_cache_options(source, output.clone()),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&output)?;
    let record = manifest.pointer("/sources/0").ok_or("source")?;
    assert_eq!(record.get("status"), Some(&json!("partial")));
    assert_eq!(
        record.pointer("/zip_coverage/validated_archives"),
        Some(&json!(1))
    );
    assert_eq!(
        record.pointer("/zip_coverage/declared_entries"),
        Some(&json!(2))
    );
    assert_eq!(
        record.pointer("/zip_coverage/verified_entries_retained"),
        Some(&json!(2))
    );
    assert!(
        record
            .pointer("/region_search_omissions/incomplete_reports")
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0)
    );
    assert!(
        fs::read_to_string(output.join("summary.txt"))?
            .contains("2 of 2 declared ZIP entries verified and retained")
    );
    Ok(())
}

#[test]
fn unexpanded_zip_entry_does_not_count_as_verified_content() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source.zip");
    let output = root.path().join("out");
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    archive.add_directory("data/", SimpleFileOptions::default())?;
    archive.start_file("data/visible", SimpleFileOptions::default())?;
    archive.write_all(b"visible")?;
    fs::write(&source, archive.finish()?.into_inner())?;
    run(&no_cache_options(source, output.clone()), &mut Vec::new())?;
    let manifest = read_manifest(&output)?;
    let coverage = manifest
        .pointer("/sources/0/zip_coverage")
        .ok_or("coverage")?;
    assert_eq!(coverage.get("declared_entries"), Some(&json!(2)));
    assert_eq!(coverage.get("verified_entries_retained"), Some(&json!(1)));
    Ok(())
}
