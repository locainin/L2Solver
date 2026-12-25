use super::super::{run, run_with_job, structural_png, structural_zip};
use crate::arguments::{RecoveryOptions, RecoveryProfile, RefineOptions};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

#[test]
fn large_sparse_input_carves_validated_cross_window_ranges_without_a_source_blob()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("large.bin");
    let destination = directory.path().join("result");
    let png = structural_png()?;
    let zip = structural_zip()?;
    let png_offsets = [4 * 1024 * 1024 - 4, 12 * 1024 * 1024 + 5];
    let zip_offset = 8 * 1024 * 1024 - 3;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&input)?;
    file.set_len(70 * 1024 * 1024)?;
    for offset in png_offsets {
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&png)?;
    }
    file.seek(SeekFrom::Start(zip_offset))?;
    file.write_all(&zip)?;
    file.sync_all()?;
    let options = RefineOptions {
        input: input.clone(),
        output: Some(destination.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            profile: RecoveryProfile::Fast,
            memory_limit: 48 * 1024 * 1024,
            ..RecoveryOptions::default()
        },
    };

    assert!(
        !run(&options, &mut Vec::new())?,
        "range analysis must report incomplete full-source coverage"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(destination.join("manifest.json"))?)?;
    let source = manifest.pointer("/sources/0").ok_or("missing source")?;
    assert_eq!(
        source
            .get("byte_length")
            .and_then(serde_json::Value::as_u64),
        Some(70 * 1024 * 1024)
    );
    assert_eq!(
        source.get("status").and_then(serde_json::Value::as_str),
        Some("partial")
    );
    assert!(
        source
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|reason| reason.contains("ZIP end observation is subject to work"))
    );
    let original_identity = l2_workbench::job::cache::SourceIdentity::sha256_file(&input)?;
    let identity = serde_json::to_value(original_identity)?;
    assert_eq!(source.get("sha256"), identity.get("value"));
    assert_eq!(fs::metadata(&input)?.len(), 70 * 1024 * 1024);

    let expected = [
        (png.as_slice(), png_offsets.as_slice()),
        (zip.as_slice(), std::slice::from_ref(&zip_offset)),
    ];
    assert_carved_artifacts(&manifest, &destination, &expected)?;
    let mut original_png = vec![0; png.len()];
    file.seek(SeekFrom::Start(
        *png_offsets.first().ok_or("missing PNG offset")?,
    ))?;
    file.read_exact(&mut original_png)?;
    assert_eq!(original_png, png);
    assert_warm_reuse(&options)
}

fn assert_warm_reuse(options: &RefineOptions) -> Result<(), Box<dyn Error>> {
    let job = l2_workbench::job::Job::new("large warm reuse");
    let mut reused_output = Vec::new();
    assert!(!run_with_job(options, &mut reused_output, &job)?);
    assert!(String::from_utf8(reused_output)?.contains("Reused existing refined result"));
    assert_eq!(
        job.snapshot()?
            .counters
            .get(&l2_workbench::job::Counter::CacheHits),
        Some(&1)
    );
    Ok(())
}

fn assert_carved_artifacts(
    manifest: &serde_json::Value,
    destination: &Path,
    expected: &[(&[u8], &[u64])],
) -> Result<(), Box<dyn Error>> {
    let artifacts = manifest
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing artifacts")?;
    for &(bytes, offsets) in expected {
        let artifact = artifacts
            .iter()
            .find(|artifact| {
                artifact.get("sha256").and_then(serde_json::Value::as_str)
                    == Some(l2_workbench::sha256(bytes).as_str())
            })
            .ok_or("missing carved artifact")?;
        let name = artifact
            .get("file")
            .and_then(serde_json::Value::as_str)
            .ok_or("missing artifact name")?;
        assert_eq!(fs::read(destination.join(name))?, bytes);
        let length = u64::try_from(bytes.len())?;
        for offset in offsets {
            assert!(
                artifact
                    .get("origins")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing origins")?
                    .iter()
                    .any(|origin| origin
                        .pointer("/origin/kind")
                        .and_then(serde_json::Value::as_str)
                        == Some("source_range")
                        && origin
                            .pointer("/origin/range/offset")
                            .and_then(serde_json::Value::as_u64)
                            == Some(*offset)
                        && origin
                            .pointer("/origin/range/length")
                            .and_then(serde_json::Value::as_u64)
                            == Some(length))
            );
        }
    }
    assert!(artifacts.iter().all(|artifact| {
        artifact
            .get("byte_length")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|length| length < 16 * 1024 * 1024)
    }));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn many_range_sources_fit_a_small_process_descriptor_limit() -> Result<(), Box<dyn Error>> {
    use crate::refine::input::{prepare_input_set, read_sources_with_test_budget as read_sources};
    use l2_workbench::job::Job;
    use std::process::Command;

    const CHILD_MARKER: &str = "L2_TEST_RANGE_FD_LIMIT_CHILD";
    if std::env::var_os(CHILD_MARKER).is_none() {
        let output = Command::new("prlimit")
            .args(["--nofile=64:64", "--"])
            .arg(std::env::current_exe()?)
            .args([
                "refine::tests::range_analysis::carving::many_range_sources_fit_a_small_process_descriptor_limit",
                "--exact",
            ])
            .env(CHILD_MARKER, "1")
            .output()?;
        assert!(
            output.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut artifacts = Vec::new();
    for index in 0..128 {
        let name = format!("source-{index}.bin");
        fs::write(directory.path().join(&name), b"large source")?;
        artifacts.push(serde_json::json!({"file": name, "byte_length": 12}));
    }
    fs::write(
        directory.path().join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "artifacts": artifacts
        }))?,
    )?;
    let set = prepare_input_set(directory.path())?;
    let sources = read_sources(&set, 1024, 4, &Job::new("descriptor limit"))?;
    assert_eq!(sources.len(), 128);
    let job = Job::new("reopen sources");
    for (index, source) in sources.iter().enumerate() {
        source.analyze_ranges(
            &set,
            index,
            l2_workbench::artifact::ArtifactAnalysisOptions::default(),
            &job,
            &l2_workbench::job::MemoryBudget::new(u64::MAX),
            true,
        )?;
    }
    Ok(())
}
