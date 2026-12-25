use super::super::run;
use crate::arguments::{RecoveryOptions, RecoveryProfile, RefineOptions};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{Seek, SeekFrom, Write},
};

#[cfg(target_os = "linux")]
pub(in crate::refine::tests) fn process_read_bytes() -> Result<u64, Box<dyn Error>> {
    let io = fs::read_to_string("/proc/self/io")?;
    Ok(io
        .lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .ok_or("rchar missing")?
        .parse()?)
}

#[cfg(target_os = "linux")]
#[test]
fn range_source_admission_and_analysis_read_content_once() -> Result<(), Box<dyn Error>> {
    use crate::refine::input::{prepare_input_set, read_sources_with_test_budget as read_sources};
    use l2_workbench::{artifact::ArtifactAnalysisOptions, job::Job};

    const LENGTH: u64 = 70 * 1024 * 1024;
    if super::super::reexec_if_parent(
        "L2_TEST_SINGLE_RANGE_PASS_CHILD",
        "refine::tests::range_analysis::integrity::range_source_admission_and_analysis_read_content_once",
    )? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("large.bin");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&input)?;
    file.set_len(LENGTH)?;
    let set = prepare_input_set(&input)?;
    let job = Job::new("single range pass");
    let before = process_read_bytes()?;
    let sources = read_sources(&set, 1024, 1024, &job)?;
    let mut options = ArtifactAnalysisOptions::default();
    options.limits.max_input_bytes = 1024;
    options.limits.max_total_work_bytes = 1024;
    let report = sources.first().ok_or("source missing")?.analyze_ranges(
        &set,
        0,
        options,
        &job,
        &l2_workbench::job::MemoryBudget::new(u64::MAX),
        true,
    )?;
    let bytes_read = process_read_bytes()? - before;
    assert!(
        bytes_read < LENGTH + 1024 * 1024,
        "read {bytes_read} bytes for a {LENGTH}-byte source"
    );
    let identity = l2_workbench::job::cache::SourceIdentity::sha256_file(&input)?;
    assert_eq!(
        serde_json::to_value(identity)?
            .get("value")
            .and_then(serde_json::Value::as_str),
        Some(report.report.source_sha256.as_str())
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn changing_a_large_source_during_analysis_prevents_publication() -> Result<(), Box<dyn Error>> {
    use std::{
        thread,
        time::{Duration, Instant},
    };

    if super::super::reexec_if_parent(
        "L2_TEST_CHANGING_RANGE_CHILD",
        "refine::tests::range_analysis::integrity::changing_a_large_source_during_analysis_prevents_publication",
    )? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("large.bin");
    let destination = directory.path().join("result");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&input)?;
    file.set_len(70 * 1024 * 1024)?;
    let before = process_read_bytes()?;
    let changed_path = input.clone();
    let writer = thread::spawn(move || -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let read = process_read_bytes().map_err(|error| error.to_string())?;
            if read.saturating_sub(before) > 1024 * 1024 {
                let mut file = OpenOptions::new()
                    .write(true)
                    .open(changed_path)
                    .map_err(|error| error.to_string())?;
                file.seek(SeekFrom::Start(69 * 1024 * 1024))
                    .map_err(|error| error.to_string())?;
                file.write_all(b"changed")
                    .map_err(|error| error.to_string())?;
                file.sync_all().map_err(|error| error.to_string())?;
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(String::from("analysis did not start reading"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    });
    let options = RefineOptions {
        input,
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
    let result = run(&options, &mut Vec::new());
    writer
        .join()
        .map_err(|_| "writer thread panicked")?
        .map_err(std::io::Error::other)?;
    assert!(result.is_err(), "changed source was accepted");
    assert!(!destination.exists(), "changed source was published");
    Ok(())
}

#[test]
fn large_manifest_member_with_wrong_digest_is_never_published() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("input");
    let destination = directory.path().join("result");
    fs::create_dir(&input)?;
    fs::write(input.join("member.bin"), vec![7_u8; 512 * 1024])?;
    fs::write(
        input.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "artifacts": [{"file": "member.bin", "byte_length": 512 * 1024, "sha256": "0".repeat(64)}]
        }))?,
    )?;
    let options = RefineOptions {
        input,
        output: Some(destination.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            memory_limit: 1024 * 1024,
            ..RecoveryOptions::default()
        },
    };
    let error = run(&options, &mut Vec::new())
        .err()
        .ok_or("wrong digest was accepted")?;
    assert!(error.to_string().contains("hash does not match"), "{error}");
    assert!(!destination.exists(), "failed analysis published a result");
    Ok(())
}

#[test]
fn changing_a_range_source_before_reopening_rejects_analysis() -> Result<(), Box<dyn Error>> {
    use crate::refine::input::{prepare_input_set, read_sources_with_test_budget as read_sources};
    use l2_workbench::{artifact::ArtifactAnalysisOptions, job::Job};

    let directory = tempfile::tempdir()?;
    let input = directory.path().join("source.bin");
    fs::write(&input, vec![0_u8; 2048])?;
    let set = prepare_input_set(&input)?;
    let sources = read_sources(&set, 1024, 1024, &Job::new("source"))?;
    let source = sources.first().ok_or("source missing")?;
    let mut file = OpenOptions::new().write(true).open(&input)?;
    file.seek(SeekFrom::Start(20))?;
    file.write_all(b"changed")?;
    file.sync_all()?;
    assert!(
        source
            .analyze_ranges(
                &set,
                0,
                ArtifactAnalysisOptions::default(),
                &Job::new("analyze"),
                &l2_workbench::job::MemoryBudget::new(u64::MAX),
                true,
            )
            .is_err(),
        "changed source was analyzed"
    );
    Ok(())
}

#[test]
fn changing_manifest_membership_after_admission_is_rejected() -> Result<(), Box<dyn Error>> {
    use crate::refine::{
        ensure_input_unchanged,
        input::{fingerprint_sources, prepare_input_set},
        policy::RefinePolicy,
    };
    use l2_workbench::job::Job;

    let directory = tempfile::tempdir()?;
    fs::write(directory.path().join("first.bin"), b"same")?;
    fs::write(directory.path().join("second.bin"), b"same")?;
    let manifest = directory.path().join("manifest.json");
    let make_manifest = |name: &str| {
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "artifacts": [{"file": name, "byte_length": 4}]
        }))
    };
    fs::write(&manifest, make_manifest("first.bin")?)?;
    let set = prepare_input_set(directory.path())?;
    let recovery = RecoveryOptions::default();
    let policy = RefinePolicy::new(&recovery, false)?;
    let job = Job::new("membership change");
    let sampled = fingerprint_sources(&set, policy.total_input_limit, policy.per_file_limit, &job)?;
    fs::write(&manifest, make_manifest("second.bin")?)?;
    assert!(
        ensure_input_unchanged(&set, &sampled, &policy, &job).is_err(),
        "changed manifest was accepted"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn replacing_the_input_directory_after_admission_is_rejected() -> Result<(), Box<dyn Error>> {
    use crate::refine::{
        ensure_input_unchanged,
        input::{fingerprint_sources, prepare_input_set},
        policy::RefinePolicy,
    };
    use l2_workbench::job::Job;

    let root = tempfile::tempdir()?;
    let input = root.path().join("input");
    fs::create_dir(&input)?;
    fs::write(input.join("one.bin"), b"same")?;
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schema_version": 1, "artifacts": [{"file": "one.bin", "byte_length": 4}]
    }))?;
    fs::write(input.join("manifest.json"), &manifest)?;
    let set = prepare_input_set(&input)?;
    let policy = RefinePolicy::new(&RecoveryOptions::default(), false)?;
    let job = Job::new("directory replacement");
    let sampled = fingerprint_sources(&set, policy.total_input_limit, policy.per_file_limit, &job)?;
    fs::rename(&input, root.path().join("moved"))?;
    fs::create_dir(&input)?;
    fs::write(input.join("one.bin"), b"same")?;
    fs::write(input.join("manifest.json"), &manifest)?;
    assert!(
        ensure_input_unchanged(&set, &sampled, &policy, &job).is_err(),
        "replaced directory was accepted"
    );
    Ok(())
}
