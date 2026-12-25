use std::{
    fs,
    path::{Path, PathBuf},
};

use l2_cli::arguments::{RecoveryOptions, RecoveryProfile, RefineOptions};
use l2_workbench::job::{Job, Phase, PhaseState};
use serde_json::{Value, json};

use super::super::super::{default_output_path, result_identity};
use super::super::{
    RefinePolicy, TestResult, loaded_source, manifest_artifacts, manifest_entry, no_cache_options,
    prepare_input_set, read_manifest, read_sources, run, run_with_job, string_field,
    structural_png, structural_zip,
};

#[test]
fn manifest_input_filtering_and_traversal_rejection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let artifact = b"listed bytes";
    fs::write(dir.path().join("object.bin"), artifact)?;
    fs::write(dir.path().join("summary.txt"), b"not an artifact")?;
    fs::write(dir.path().join("stray.bin"), b"also not an artifact")?;
    fs::write(
        dir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "object.bin", "byte_length": artifact.len(), "nodes": []}]}),
        )?,
    )?;
    let sources = read_sources(
        &prepare_input_set(dir.path())?,
        1024,
        1024,
        &Job::new("test"),
    )?;
    let source = sources.first().ok_or("listed source missing")?;
    assert_eq!(
        (sources.len(), source.label.as_str(), source.bytes()),
        (1, "object.bin", Some(artifact.as_slice()))
    );

    let bad_dir = tempfile::tempdir()?;
    fs::write(
        bad_dir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "../outside.bin", "byte_length": 1}]}),
        )?,
    )?;
    assert!(
        prepare_input_set(bad_dir.path())
            .err()
            .ok_or("traversal accepted")?
            .to_string()
            .contains("unsafe file name")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn standalone_and_manifest_symlink_inputs_are_rejected() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let target = dir.path().join("target.bin");
    let link = dir.path().join("input.bin");
    fs::write(&target, b"source")?;
    symlink(&target, &link)?;
    assert!(prepare_input_set(&link).is_err());

    let mdir = tempfile::tempdir()?;
    symlink(&target, mdir.path().join("listed.bin"))?;
    fs::write(
        mdir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "listed.bin", "byte_length": 6}]}),
        )?,
    )?;
    assert!(prepare_input_set(mdir.path()).is_err());
    Ok(())
}

#[test]
fn dry_run_and_fresh_result_directory_behavior() -> TestResult {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("source.bin");
    let png = structural_png()?;
    fs::write(&input, &png)?;

    // Dry run writes nothing
    let dry_out = dir.path().join("dry.refined");
    let mut dry_opts = no_cache_options(input.clone(), dry_out.clone());
    dry_opts.dry_run = true;
    dry_opts.recovery.no_cache = false;
    let mut stdout = Vec::new();
    assert!(run(&dry_opts, &mut stdout)?);
    assert!(!dry_out.exists());
    assert!(String::from_utf8(stdout)?.contains("Dry run: no files were written"));

    // Real run writes artifact, summary, and manifest
    let out = dir.path().join("result.refined");
    assert!(run(&no_cache_options(input, out.clone()), &mut Vec::new())?);
    let manifest = read_manifest(&out)?;
    let artifact = manifest_entry(&manifest, "artifacts", 0)?;
    assert_eq!(fs::read(out.join(string_field(artifact, "file")?))?, png);
    assert!(out.join("summary.txt").is_file());
    assert_eq!(
        string_field(artifact, "sha256")?,
        l2_workbench::sha256(&png)
    );
    assert_eq!(
        artifact
            .pointer("/origins/0/origin/kind")
            .and_then(Value::as_str),
        Some("source")
    );
    Ok(())
}

#[test]
fn refined_png_and_zip_reuse_analyzer_validation_for_names_and_export_provenance() -> TestResult {
    let dir = tempfile::tempdir()?;
    for (label, bytes, ext, format) in [
        ("image", structural_png()?, "png", "png_structure"),
        ("archive", structural_zip()?, "zip", "zip_structure"),
    ] {
        let input = dir.path().join(format!("{label}.bin"));
        let out = dir.path().join(format!("{label}.refined"));
        fs::write(&input, &bytes)?;
        assert!(run(&no_cache_options(input, out.clone()), &mut Vec::new())?);
        let manifest = read_manifest(&out)?;
        assert_eq!(
            manifest.get("schema_version").and_then(Value::as_u64),
            Some(1)
        );
        let digest = l2_workbench::sha256(&bytes);
        let published = manifest_artifacts(&manifest)?
            .iter()
            .find(|r| r.get("sha256").and_then(Value::as_str) == Some(digest.as_str()))
            .ok_or("validated input not published")?;
        let file = string_field(published, "file")?;
        assert!(
            file.ends_with(&format!(".{ext}")),
            "unexpected file name {file}"
        );
        let node = published
            .pointer("/nodes/0")
            .ok_or("node provenance missing")?;
        assert_eq!(
            node.get("structural_validation_status")
                .and_then(Value::as_str),
            Some("validated")
        );
        assert_eq!(
            node.get("structural_validation_format")
                .and_then(Value::as_str),
            Some(format)
        );
        assert_eq!(
            node.get("validated_as").and_then(Value::as_str),
            Some(format)
        );

        let reloaded = read_sources(&prepare_input_set(&out)?, 1024, 1024, &Job::new("reinput"))?;
        assert!(reloaded.iter().any(|s| s.bytes() == Some(bytes.as_slice())));
    }
    Ok(())
}

#[test]
fn partial_region_and_unsupported_inputs_report_reasons() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Partial region search
    let partial_in = dir.path().join("partial.bin");
    let partial_out = dir.path().join("partial.refined");
    fs::write(&partial_in, b"x|".repeat(100))?;
    assert!(!run(
        &no_cache_options(partial_in, partial_out.clone()),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&partial_out)?;
    let source = manifest_entry(&manifest, "sources", 0)?;
    assert_eq!(string_field(source, "status")?, "partial");
    assert_eq!(
        source
            .get("omissions")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    let reason = string_field(source, "reason")?;
    assert!(
        reason.contains("region"),
        "unexpected partial reason: {reason}"
    );
    assert!(fs::read_to_string(partial_out.join("summary.txt"))?.contains(reason));

    // Unsupported input preserved and marked incomplete
    let unk_in = dir.path().join("unknown.bin");
    let unk_out = dir.path().join("unknown.refined");
    let bytes = b"arbitrary bytes without supported structure";
    fs::write(&unk_in, bytes)?;
    assert!(!run(
        &no_cache_options(unk_in, unk_out.clone()),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&unk_out)?;
    let artifact = manifest_entry(&manifest, "artifacts", 0)?;
    assert_eq!(
        fs::read(unk_out.join(string_field(artifact, "file")?))?,
        bytes
    );
    assert_eq!(
        manifest.get("complete").and_then(Value::as_bool),
        Some(false)
    );
    let source = manifest_entry(&manifest, "sources", 0)?;
    assert_eq!(string_field(source, "status")?, "unsupported");
    assert!(string_field(source, "reason")?.contains("no supported"));
    Ok(())
}

#[test]
fn default_destination_and_result_identity_rules() -> TestResult {
    assert_eq!(
        default_output_path(Path::new("capture.pcapng")),
        PathBuf::from("capture.pcapng.refined")
    );

    let (first, second) = (b"first source", b"second source");
    let sources = [
        loaded_source("private-first-label", first),
        loaded_source("private-second-label", second),
    ];
    let recovery = RecoveryOptions::default();
    let policy = RefinePolicy::new(&recovery, false)?;
    let identity = result_identity(&sources, &recovery, &policy)?;
    assert_eq!(identity.algorithm_version, 17);
    assert_eq!(
        identity.settings.get("analyzer_algorithm_version"),
        Some(&json!(15))
    );
    assert_eq!(
        identity.settings.get("analysis_receipt_schema_version"),
        Some(&json!(1))
    );
    assert_eq!(
        identity.settings.get("transform_proposal_format_version"),
        Some(&json!(
            l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION
        ))
    );
    assert_eq!(
        identity,
        result_identity(
            &[
                loaded_source("renamed-first", first),
                loaded_source("renamed-second", second)
            ],
            &recovery,
            &policy
        )?
    );
    assert_ne!(
        identity.source,
        result_identity(
            &[
                loaded_source("private-second-label", second),
                loaded_source("private-first-label", first)
            ],
            &recovery,
            &policy
        )?
        .source
    );
    assert_ne!(
        identity.settings,
        result_identity(&sources, &recovery, &RefinePolicy::new(&recovery, true)?)?.settings
    );

    let mut fast = recovery;
    fast.profile = RecoveryProfile::Fast;
    assert_ne!(
        identity.settings,
        result_identity(&sources, &fast, &RefinePolicy::new(&fast, false)?)?.settings
    );
    Ok(())
}

#[test]
fn unrelated_result_path_is_rejected_before_input_admission() -> TestResult {
    let dir = tempfile::tempdir()?;
    let output_file = dir.path().join("occupied.refined");
    fs::write(&output_file, b"user file")?;
    let options = RefineOptions {
        input: dir.path().join("missing-input.bin"),
        output: Some(output_file.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions::default(),
    };
    let job = Job::new("preflight");
    let err = run_with_job(&options, &mut Vec::new(), &job)
        .err()
        .ok_or("accepted file")?;
    assert!(err.to_string().contains("not a real directory"));
    assert_eq!(
        job.snapshot()?.phase(Phase::Ingestion).map(|p| p.state),
        Some(PhaseState::Pending)
    );
    assert_eq!(fs::read(output_file)?, b"user file");
    Ok(())
}
