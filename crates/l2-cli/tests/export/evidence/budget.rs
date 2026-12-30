use super::super::evidence::{ENCODING_VERSION, SIDECAR_FILE_NAME};
use super::super::{
    ArtifactCollection, ArtifactLimits, EvidenceSidecar, artifact_collection::AddOutcome,
};
use super::support::{
    artifact_provenance, assert_receipt_case, case_with_receipt, first_artifact_origin,
    read_normalized_sidecar_bytes, read_sidecar, read_sidecar_bytes, repetitive_case,
    sidecar_with_budget,
};
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::{self, BufReader, Cursor},
};

#[test]
fn publication_memory_pressure_keeps_the_prior_member_and_reports_typed_error()
-> Result<(), Box<dyn Error>> {
    use l2_workbench::job::{MemoryBudget, MemoryClass, MemoryError};
    let directory = tempfile::tempdir()?;
    let budget = MemoryBudget::new(4 * 1024 * 1024);
    let mut sidecar = EvidenceSidecar::new(directory.path(), u64::MAX, Some(&budget))?;
    let case = case_with_receipt(b"retained bytes")?;
    let scope = json!({"kind":"flow", "flow_id":1});
    sidecar.record_case(&case, &scope)?;
    sidecar.finish()?;
    let before = fs::read(directory.path().join(SIDECAR_FILE_NAME))?;
    let coverage = sidecar.coverage();
    let held = budget.try_reserve(MemoryClass::Case, 3 * 1024 * 1024)?;
    let error = sidecar
        .record_case(&case, &scope)
        .err()
        .ok_or("pressure unexpectedly admitted publication")?;
    assert!(
        error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .is_some_and(|cause| cause.downcast_ref::<MemoryError>().is_some())
    );
    assert_eq!(sidecar.coverage().selected_cases, coverage.selected_cases);
    assert_eq!(sidecar.coverage().retained_cases, coverage.retained_cases);
    assert_eq!(sidecar.coverage().omitted_cases, coverage.omitted_cases);
    assert_eq!(fs::read(directory.path().join(SIDECAR_FILE_NAME))?, before);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Publication), 0);
    assert!(
        fs::read_dir(directory.path())?.all(|entry| entry.is_ok_and(|entry| !entry
            .file_name()
            .to_string_lossy()
            .starts_with(".l2solver-evidence-case-")))
    );
    drop(held);
    sidecar.record_case(&case, &scope)?;
    Ok(())
}

#[test]
fn admitted_shared_budget_keeps_the_same_retained_cases_and_wire_bytes()
-> Result<(), Box<dyn Error>> {
    use l2_workbench::job::MemoryBudget;
    let first = case_with_receipt(b"first retained artifact")?;
    let second = repetitive_case()?;
    let scope = json!({"kind":"flow", "flow_id":38});
    let sizing_dir = tempfile::tempdir()?;
    let mut sizing = sidecar_with_budget(sizing_dir.path(), u64::MAX)?;
    sizing.record_case(&first, &scope)?;
    let limit = sizing.coverage().retained_bytes;
    let baseline_dir = tempfile::tempdir()?;
    let mut baseline = sidecar_with_budget(baseline_dir.path(), limit)?;
    let baseline_first = baseline.record_case(&first, &scope)?;
    let baseline_second = baseline.record_case(&second, &scope)?;
    baseline.finish()?;
    let budget_dir = tempfile::tempdir()?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let mut budgeted = EvidenceSidecar::new(budget_dir.path(), limit, Some(&memory))?;
    let budgeted_first = budgeted.record_case(&first, &scope)?;
    let budgeted_second = budgeted.record_case(&second, &scope)?;
    budgeted.finish()?;
    assert!(baseline_first.retained && budgeted_first.retained);
    assert!(!baseline_second.retained && !budgeted_second.retained);
    assert_eq!(baseline_first.case_id, budgeted_first.case_id);
    assert_eq!(baseline_second.case_id, budgeted_second.case_id);
    assert_eq!(
        baseline_second.compressed_bytes,
        budgeted_second.compressed_bytes
    );
    assert_eq!(
        baseline.coverage().omitted_bytes,
        budgeted.coverage().omitted_bytes
    );
    assert_eq!(
        fs::read(baseline_dir.path().join(SIDECAR_FILE_NAME))?,
        fs::read(budget_dir.path().join(SIDECAR_FILE_NAME))?
    );
    Ok(())
}

#[test]
fn evidence_budget_uses_physical_gzip_bytes_and_tracks_raw_bytes() -> Result<(), Box<dyn Error>> {
    let case = case_with_receipt(b"budgeted compressed record")?;
    let scope = json!({"kind": "flow", "flow_id": 31});
    let sizing_directory = tempfile::tempdir()?;
    let mut sizing_sidecar = sidecar_with_budget(sizing_directory.path(), u64::MAX)?;
    let sized_record = sizing_sidecar.record_case(&case, &scope)?;
    assert!(sized_record.retained);
    let compressed_bytes = sized_record.compressed_bytes;
    let empty_member_bytes = sizing_sidecar
        .coverage()
        .retained_bytes
        .checked_sub(compressed_bytes)
        .ok_or("empty gzip member bytes exceed the retained total")?;
    let physical_bytes = sizing_sidecar.coverage().retained_bytes;
    let raw_bytes = sized_record.encoded_bytes;
    let sizing_coverage = sizing_sidecar.coverage();
    assert_eq!(sizing_coverage.encoding_version, ENCODING_VERSION);
    assert_eq!(sizing_coverage.retained_bytes, physical_bytes);
    assert_eq!(sizing_coverage.raw_retained_bytes, raw_bytes);

    let exact_directory = tempfile::tempdir()?;
    let mut exact_sidecar = sidecar_with_budget(exact_directory.path(), physical_bytes)?;
    let exact_record = exact_sidecar.record_case(&case, &scope)?;
    assert!(exact_record.retained);
    assert_eq!(exact_sidecar.coverage().retained_bytes, physical_bytes);

    let below_budget = physical_bytes
        .checked_sub(1)
        .ok_or("a gzip member must have a non-zero encoded length")?;
    let omitted_directory = tempfile::tempdir()?;
    let mut omitted_sidecar = sidecar_with_budget(omitted_directory.path(), below_budget)?;
    let omitted_record = omitted_sidecar.record_case(&case, &scope)?;
    let omitted_coverage = omitted_sidecar.coverage();
    assert!(!omitted_record.retained);
    assert_eq!(omitted_coverage.retained_bytes, empty_member_bytes);
    assert_eq!(omitted_coverage.omitted_bytes, compressed_bytes);
    assert_eq!(omitted_coverage.raw_omitted_bytes, raw_bytes);
    let omitted_path = omitted_directory.path().join(SIDECAR_FILE_NAME);
    assert_eq!(fs::metadata(&omitted_path)?.len(), empty_member_bytes);
    assert_eq!(read_sidecar(&omitted_path)?.len(), 0);
    Ok(())
}

#[test]
fn omitting_a_later_case_keeps_the_first_complete_and_verifiable() -> Result<(), Box<dyn Error>> {
    let first = case_with_receipt(b"first retained artifact")?;
    let second = repetitive_case()?;
    let scope = json!({"kind":"flow","flow_id":38});
    let sizing_dir = tempfile::tempdir()?;
    let mut sizing = sidecar_with_budget(sizing_dir.path(), u64::MAX)?;
    let first_record = sizing.record_case(&first, &scope)?;
    sizing.finish()?;
    let exact_budget = sizing.coverage().retained_bytes;
    let expected = read_sidecar_bytes(&sizing_dir.path().join(SIDECAR_FILE_NAME))?;

    let output_dir = tempfile::tempdir()?;
    let mut output = sidecar_with_budget(output_dir.path(), exact_budget)?;
    let retained = output.record_case(&first, &scope)?;
    let omitted = output.record_case(&second, &scope)?;
    output.finish()?;
    assert!(retained.retained);
    assert!(!omitted.retained);
    assert_eq!(retained.case_id, first_record.case_id);
    assert_eq!(output.coverage().retained_cases, 1);
    assert_eq!(output.coverage().omitted_cases, 1);
    assert_eq!(output.coverage().retained_bytes, exact_budget);
    assert_eq!(
        read_sidecar_bytes(&output_dir.path().join(SIDECAR_FILE_NAME))?,
        expected
    );
    Ok(())
}

#[test]
fn repetitive_evidence_fits_a_tighter_budget_without_changing_the_v2_record()
-> Result<(), Box<dyn Error>> {
    let case = repetitive_case()?;
    let scope = json!({"kind": "flow", "flow_id": 32});
    let sizing_directory = tempfile::tempdir()?;
    let mut sizing = sidecar_with_budget(sizing_directory.path(), u64::MAX)?;
    let first = sizing.record_case(&case, &scope)?;
    sizing.finish()?;
    let raw = read_sidecar_bytes(&sizing_directory.path().join(SIDECAR_FILE_NAME))?;
    let normalized =
        read_normalized_sidecar_bytes(&sizing_directory.path().join(SIDECAR_FILE_NAME))?;
    let mut fast = GzEncoder::new(Vec::new(), Compression::fast());
    io::copy(
        &mut BufReader::with_capacity(64 * 1024, Cursor::new(&raw)),
        &mut fast,
    )?;
    let fast_bytes = u64::try_from(fast.finish()?.len())?;
    assert!(
        first.compressed_bytes < fast_bytes,
        "repeated provenance should use fewer bytes than fast gzip"
    );

    let empty_member_bytes = sizing.coverage().retained_bytes - first.compressed_bytes;
    let budget = empty_member_bytes + fast_bytes - 1;
    let budget_directory = tempfile::tempdir()?;
    let mut budgeted = sidecar_with_budget(budget_directory.path(), budget)?;
    let second = budgeted.record_case(&case, &scope)?;
    budgeted.finish()?;
    assert!(
        second.retained,
        "the complete Case should fit the tighter budget"
    );
    assert_eq!(second.case_id, first.case_id);
    assert_eq!(second.encoded_bytes, u64::try_from(normalized.len())?);
    assert_eq!(budgeted.coverage().retained_cases, 1);
    assert_eq!(budgeted.coverage().omitted_cases, 0);
    assert_eq!(
        budgeted.coverage().raw_retained_bytes,
        u64::try_from(normalized.len())?
    );
    assert_eq!(
        budgeted.coverage().retained_bytes,
        fs::metadata(budget_directory.path().join(SIDECAR_FILE_NAME))?.len()
    );
    assert_eq!(
        read_sidecar_bytes(&budget_directory.path().join(SIDECAR_FILE_NAME))?,
        raw
    );

    let records = read_sidecar(&budget_directory.path().join(SIDECAR_FILE_NAME))?;
    let record = records.first().ok_or("retained Case is missing")?;
    assert_eq!(record.get("scope"), Some(&scope));
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::to_value(case.sources())?)
    );
    assert_eq!(
        record.get("nodes"),
        Some(&serde_json::to_value(case.nodes())?)
    );
    assert_eq!(
        record.get("edges"),
        Some(&serde_json::to_value(case.edges()?)?)
    );
    assert_eq!(
        record.get("limitations"),
        Some(&serde_json::to_value(case.limitations())?)
    );
    assert_receipt_case(record)?;
    Ok(())
}

#[test]
fn evidence_budget_omits_a_whole_case_and_leaves_no_artifact_node_reference()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let case = case_with_receipt(b"retained artifact")?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1)?;
    let result = sidecar.record_case(&case, &json!({"kind": "flow", "flow_id": 7}))?;
    let coverage = sidecar.coverage();
    let record = artifact_provenance(
        result.retained.then_some(result.case_id.as_str()),
        result.retained.then_some(1),
        result.retained.then_some(2),
        None,
    );
    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    assert_eq!(
        artifacts.add_bytes(b"retained artifact", "retained.bin", &record, None)?,
        AddOutcome::Stored
    );

    assert!(!result.retained);
    assert_eq!(coverage.selected_cases, 1);
    assert_eq!(coverage.retained_cases, 0);
    assert_eq!(coverage.omitted_cases, 1);
    assert_eq!(coverage.retained_bytes, 0);
    assert!(coverage.omitted_bytes > 0);
    assert_eq!(fs::read(temporary.path().join(SIDECAR_FILE_NAME))?.len(), 0);
    assert_eq!(artifacts.coverage().unique_artifacts_retained, 1);

    let mut encoded = Vec::new();
    artifacts.write_manifest_artifacts(&mut encoded)?;
    let manifest: Value =
        serde_json::from_slice(&format!("[{}]", String::from_utf8(encoded)?).into_bytes())?;
    let origin = first_artifact_origin(&manifest)?;
    assert!(origin.get("case_id").is_none_or(Value::is_null));
    assert!(origin.get("selected_node_id").is_none_or(Value::is_null));
    assert!(origin.get("validation_node_id").is_none_or(Value::is_null));
    Ok(())
}
