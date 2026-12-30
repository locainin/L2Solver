use super::super::support::artifact_paths;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const MIB: u64 = 1024 * 1024;
const TSHARK_MEMORY_MIB: u64 = 128;
const TSHARK_OBJECT_MIB: u64 = 16;
const TSHARK_OBJECT_FILES: u64 = 16_384;
const TSHARK_TASKS: u64 = 16;

pub fn extraction_command(root: &Path, capture: &Path, destination: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .arg("extract")
        // Compare identical recovery policies even if host memory changes between runs
        .args(["--memory-limit", "2GiB"])
        .arg(capture)
        .arg("-o")
        .arg(destination)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        // Fixed requests keep the published policy stable across cached invocations
        .env("L2SOLVER_TSHARK_MEMORY_MIB", TSHARK_MEMORY_MIB.to_string())
        .env("L2SOLVER_TSHARK_SWAP_MIB", "0")
        .env("L2SOLVER_TSHARK_TASKS", TSHARK_TASKS.to_string())
        .env("L2SOLVER_TSHARK_TEMPORARY_MIB", "64")
        .env("L2SOLVER_TSHARK_TMP_MIB", "8")
        .env("L2SOLVER_TSHARK_SHM_MIB", "8")
        .env("L2SOLVER_TSHARK_OBJECT_MIB", TSHARK_OBJECT_MIB.to_string())
        .env(
            "L2SOLVER_TSHARK_OBJECT_FILES",
            TSHARK_OBJECT_FILES.to_string(),
        );
    command
}

pub(super) fn assert_current_source_label(
    directory: &Path,
    expected_label: &str,
) -> Result<(), Box<dyn Error>> {
    for record in evidence_records(directory)? {
        let sources = case_sources(&record)?;
        let current_sources = sources
            .iter()
            .filter(|source| {
                source.get("label").and_then(serde_json::Value::as_str) == Some(expected_label)
            })
            .collect::<Vec<_>>();
        let labels = sources
            .iter()
            .filter_map(|source| source.get("label").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>();
        assert_eq!(
            current_sources.len(),
            1,
            "expected source label {expected_label:?}, observed labels {labels:?}"
        );
        let current_source = current_sources
            .first()
            .ok_or("current evidence source disappeared")?;
        let aliases = current_source
            .get("aliases")
            .and_then(serde_json::Value::as_array)
            .ok_or("evidence source is missing its aliases")?;
        assert!(aliases.is_empty(), "source retained a prior request label");
    }
    Ok(())
}

fn case_sources(record: &serde_json::Value) -> Result<&[serde_json::Value], Box<dyn Error>> {
    record
        .get("sources")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "evidence Case is missing its sources".into())
}

pub(super) fn assert_invocation_diagnostics(
    cold: &Path,
    warm: &Path,
    uncached: &Path,
) -> Result<(), Box<dyn Error>> {
    for (directory, cache_hit) in [(cold, false), (warm, true), (uncached, false)] {
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("manifest.json"))?)?;
        let receipt = manifest
            .pointer("/l2solver_result/job/recovery_transitions")
            .ok_or("recovery transition summary is missing")?;
        let reduced = receipt.get("checkpoint_projection_version").is_some()
            || receipt
                .pointer("/funnel_omission_reasons/receipt_size")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|count| count > 0);
        if reduced {
            let diagnostics = manifest
                .get("recovery_diagnostics")
                .ok_or("full invocation diagnostics missing for reduced receipt")?;
            assert_eq!(diagnostics.get("records"), receipt.get("records"));
            assert!(
                diagnostics
                    .get("cohorts")
                    .is_some_and(serde_json::Value::is_array)
            );
        }
        let transitions = receipt
            .get("records")
            .and_then(serde_json::Value::as_array)
            .ok_or("recovery transition records are missing")?;
        let has_stage = |expected| {
            transitions.iter().any(|item| {
                item.get("stage").and_then(serde_json::Value::as_str) == Some(expected)
                    && item
                        .get("count")
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|count| count > 0)
            })
        };
        if cache_hit {
            for stage in [
                "cohort",
                "framing",
                "transform",
                "schema",
                "assembly",
                "validation",
                "expansion",
            ] {
                assert!(
                    !has_stage(stage),
                    "terminal Case reuse must not report {stage} as newly executed"
                );
            }
        } else {
            assert!(
                has_stage("framing"),
                "fresh recovery must report observed framing work"
            );
            assert!(
                has_stage("transform"),
                "fresh recovery must report observed transform work"
            );
        }
    }
    Ok(())
}

pub(in crate::export) fn assert_export_outputs_match(
    expected: &Path,
    actual: &Path,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(artifact_contents(expected)?, artifact_contents(actual)?);
    // Decompressed JSONL bytes keep the complete evidence records byte-identical
    assert_eq!(evidence_jsonl(expected)?, evidence_jsonl(actual)?);
    assert_eq!(semantic_manifest(expected)?, semantic_manifest(actual)?);
    assert_eq!(
        fs::read(expected.join("summary.txt"))?,
        fs::read(actual.join("summary.txt"))?
    );
    assert_eq!(
        optional_file(expected.join("limitations.txt"))?,
        optional_file(actual.join("limitations.txt"))?
    );
    Ok(())
}

pub type ArtifactContents = Vec<(std::ffi::OsString, Vec<u8>)>;

pub fn artifact_contents(directory: &Path) -> Result<ArtifactContents, Box<dyn Error>> {
    let mut paths = artifact_paths(directory)?;
    paths.sort_by(|left, right| left.file_name().cmp(&right.file_name()));
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .ok_or("artifact path has no filename")?
                .to_os_string();
            Ok((name, fs::read(path)?))
        })
        .collect()
}

fn evidence_jsonl(directory: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = fs::File::open(directory.join("evidence.jsonl.gz"))?;
    let decoder = flate2::read::MultiGzDecoder::new(file);
    let mut bytes = Vec::new();
    l2_workbench::evidence::decode_published_evidence(
        l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
        std::io::BufReader::new(decoder),
        &mut bytes,
        l2_workbench::evidence::PublishedEvidenceLimits::new(u64::MAX, 32 * 1024 * 1024),
    )?;
    Ok(bytes)
}

fn evidence_records(directory: &Path) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    String::from_utf8(evidence_jsonl(directory)?)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn optional_file(path: PathBuf) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn semantic_manifest(directory: &Path) -> Result<serde_json::Value, Box<dyn Error>> {
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.join("manifest.json"))?)?;
    normalize_containment(&mut manifest)?;
    // Large transition reports move outside the job receipt. Compare all evidence,
    // omissions and coverage while normalizing both locations of invocation telemetry
    let fields = manifest
        .as_object_mut()
        .ok_or("invalid extraction manifest")?;
    fields.remove("recovery_diagnostics");
    let receipt = fields
        .get_mut("l2solver_result")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("result receipt is missing")?;
    normalize_job_snapshot(
        receipt
            .get_mut("job")
            .ok_or("result receipt job snapshot is missing")?,
    )?;
    normalize_output_stamps(
        receipt
            .get_mut("output_files")
            .ok_or("result receipt output stamps are missing")?,
    )?;
    Ok(manifest)
}

fn normalize_containment(manifest: &mut serde_json::Value) -> Result<(), Box<dyn Error>> {
    let tshark = manifest
        .get_mut("tshark")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("TShark result is missing")?;
    let complete = tshark.get("status").and_then(serde_json::Value::as_str) == Some("complete");
    if complete {
        let budget = tshark
            .get("object_export_budget")
            .and_then(serde_json::Value::as_object)
            .ok_or("TShark object budget is missing")?;
        if budget
            .get("temporary_bytes")
            .and_then(serde_json::Value::as_u64)
            != Some(TSHARK_OBJECT_MIB * MIB)
            || budget
                .get("temporary_files")
                .and_then(serde_json::Value::as_u64)
                != Some(TSHARK_OBJECT_FILES)
        {
            return Err("TShark object budget differs from the test request".into());
        }
    }
    let value = tshark
        .get_mut("containment")
        .ok_or("TShark containment field is missing")?;
    if value.is_null() {
        return if complete {
            Err("completed TShark export is missing containment".into())
        } else {
            Ok(())
        };
    }
    let scope: l2_workbench::tshark::ScopeReceipt = serde_json::from_value(value.clone())?;
    validate_scope(scope)?;

    // Keep the controls and failure counters comparable after checking the live peaks
    let usage = value
        .get_mut("usage")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("TShark resource usage is invalid")?;
    usage.remove("memory_peak_bytes");
    usage.remove("tasks_peak");
    let events = usage
        .get_mut("memory_events")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("TShark memory events are invalid")?;
    events.remove("high");
    events.remove("max");
    Ok(())
}

fn validate_scope(scope: l2_workbench::tshark::ScopeReceipt) -> Result<(), Box<dyn Error>> {
    let memory = TSHARK_MEMORY_MIB * MIB;
    let high = memory - memory / 4;
    if scope.memory_max_bytes != memory
        || scope.memory_high_bytes != high
        || scope.swap_max_bytes != 0
        || scope.tasks_max != TSHARK_TASKS
        || scope.effective_memory_max_bytes == 0
        || scope.effective_memory_max_bytes > memory
        || scope.effective_memory_high_bytes == 0
        || scope.effective_memory_high_bytes > high
        || scope.effective_memory_high_bytes > scope.effective_memory_max_bytes
        || scope.effective_swap_max_bytes != 0
        || scope.effective_tasks_max == 0
        || scope.effective_tasks_max > TSHARK_TASKS
    {
        return Err("TShark containment limits differ from the test request".into());
    }
    let usage = scope.usage.ok_or("TShark resource usage is missing")?;
    let memory_peak = usage
        .memory_peak_bytes
        .ok_or("TShark memory peak is missing")?;
    let tasks_peak = usage.tasks_peak.ok_or("TShark task peak is missing")?;
    let events = usage
        .memory_events
        .ok_or("TShark memory events are missing")?;
    if !usage.observed_while_frozen
        || memory_peak == 0
        || memory_peak > scope.effective_memory_max_bytes
        || tasks_peak == 0
        || tasks_peak > scope.effective_tasks_max
        || events.oom != 0
        || events.oom_kill != 0
        || usage.tasks_max_events != Some(0)
    {
        return Err("TShark frozen resource usage is invalid".into());
    }
    Ok(())
}

fn normalize_job_snapshot(snapshot: &mut serde_json::Value) -> Result<(), Box<dyn Error>> {
    let fields = snapshot
        .as_object_mut()
        .ok_or("result job snapshot is invalid")?;
    // Work counters and timings change when a cached stage skips computation
    fields.remove("created_at_unix_ms");
    fields.remove("elapsed_ms");
    fields.remove("counters");
    // Cache reuse changes live allocations just as it changes work counters and timings
    // Check the observation before excluding it from artifact and evidence equality
    assert_memory_observation(
        &fields
            .remove("memory_admission")
            .ok_or("memory admission observation is missing")?,
    )?;
    // Cache fallback errors remain visible even though invocation diagnostics are not semantic output
    let fallbacks = fields
        .remove("cache_fallbacks")
        .ok_or("cache fallback summary is missing")?;
    let records = fallbacks
        .get("records")
        .and_then(serde_json::Value::as_array)
        .ok_or("cache fallback records are missing")?;
    assert!(records.is_empty(), "unexpected cache fallback: {records:?}");
    fields
        .remove("recovery_transitions")
        .ok_or("recovery transition summary is missing")?;
    let phases = fields
        .get_mut("phases")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("result job phases are missing")?;
    for phase in phases {
        let fields = phase.as_object_mut().ok_or("result job phase is invalid")?;
        if fields.get("phase").and_then(serde_json::Value::as_str) == Some("ingestion") {
            fields.insert(
                "state".to_owned(),
                serde_json::Value::String("cache_dependent".to_owned()),
            );
        }
        fields.remove("completed");
        fields.remove("total");
        fields.remove("elapsed_ms");
        fields.remove("progress_percent");
        fields.remove("rate_per_second");
        fields.remove("eta_seconds");
        fields.remove("message");
    }
    Ok(())
}

fn assert_memory_observation(memory: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    let number = |name| {
        memory
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or("memory observation value is missing")
    };
    let used = number("used_bytes")?;
    let peak = number("peak_bytes")?;
    let limit = number("limit_bytes")?;
    assert!(peak > 0 && used <= peak && peak <= limit);
    assert_eq!(number("rejected")?, 0);
    assert_eq!(number("waiting")?, 0);
    assert_eq!(number("timed_out")?, 0);
    let classes = memory
        .get("by_class")
        .and_then(serde_json::Value::as_object)
        .ok_or("memory classes are missing")?;
    assert_eq!(classes.len(), 5);
    let total = classes.values().try_fold(0_u64, |total, value| {
        total
            .checked_add(value.as_u64().ok_or("invalid memory class value")?)
            .ok_or("memory class total overflow")
    })?;
    assert_eq!(total, used);
    Ok(())
}

fn normalize_output_stamps(stamps: &mut serde_json::Value) -> Result<(), Box<dyn Error>> {
    let stamps = stamps
        .as_array_mut()
        .ok_or("result output stamps are invalid")?;
    for stamp in stamps {
        let fields = stamp
            .as_object_mut()
            .ok_or("result output stamp is invalid")?;
        // Destination inode and timestamps vary while file bytes and digests remain stable
        fields.remove("device_id");
        fields.remove("file_id");
        fields.remove("modified_seconds");
        fields.remove("modified_nanoseconds");
        fields.remove("changed_seconds");
        fields.remove("changed_nanoseconds");
    }
    Ok(())
}

pub struct ResultCounters {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub candidates_examined: u64,
    pub ingestion_state: String,
}

pub fn result_counters(directory: &Path) -> Result<ResultCounters, Box<dyn Error>> {
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.join("manifest.json"))?)?;
    let counters = manifest
        .pointer("/l2solver_result/job/counters")
        .ok_or("result job counters are missing")?;
    let ingestion_state = manifest
        .pointer("/l2solver_result/job/phases")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .find(|phase| phase.get("phase").and_then(serde_json::Value::as_str) == Some("ingestion"))
        .and_then(|phase| phase.get("state"))
        .and_then(serde_json::Value::as_str)
        .ok_or("result ingestion phase is missing")?
        .to_owned();
    let counter = |name| {
        counters
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    Ok(ResultCounters {
        cache_hits: counter("cache_hits"),
        cache_misses: counter("cache_misses"),
        candidates_examined: counter("candidates_examined"),
        ingestion_state,
    })
}
