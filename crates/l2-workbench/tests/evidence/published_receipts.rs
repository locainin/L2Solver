use l2_workbench::evidence::{Case, CaseSnapshotLimits, DiskGraph, write_published_case};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn receipt() -> Vec<u8> {
    let rows = r#"{"ordinal":42,"status":"checked"},"#.repeat(4096);
    format!(r#"{{"frames":[{rows}null]}}"#).into_bytes()
}

#[test]
fn compressed_automatic_reports_publish_exact_original_bytes() -> TestResult {
    let mut plain = Case::new();
    let mut packed = Case::new();
    let body = receipt();
    for (kind, mut details) in [
        (
            "recovery_framing_discovery_report",
            json!({"case_scope":"current_case","input_run_count":4096}),
        ),
        (
            "recovery_record_discovery_report",
            json!({"representation":"json_blob","input_frame_count":4096}),
        ),
        (
            "record_parse_receipt",
            json!({"representation":"json_blob"}),
        ),
        (
            "recovery_transform_proposal_report",
            json!({"input_node_id":1}),
        ),
    ] {
        let mut bytes = body.clone();
        bytes.extend(std::iter::repeat_n(b' ', kind.len()));
        details
            .as_object_mut()
            .ok_or("expected object")?
            .insert("digest".to_owned(), json!(l2_workbench::sha256(&bytes)));
        plain.add_bytes_node(kind, &bytes, vec![], details.clone())?;
        let report = packed.add_export_receipt_node(kind, &bytes, details)?;
        assert_eq!(
            packed.read_export_receipt::<serde_json::Value>(report)?,
            serde_json::from_slice::<serde_json::Value>(&bytes)?
        );
    }
    assert!(packed.resource_usage().blob_bytes < body.len() / 5);
    let scope = json!({"kind":"flow","flow_id":1});
    let mut expected = Vec::new();
    let expected_usage = write_published_case(&plain, &scope, 1, &mut expected, None)?;
    let mut actual = Vec::new();
    assert_eq!(
        write_published_case(&packed, &scope, 1, &mut actual, None)?,
        expected_usage
    );
    assert_eq!(actual, expected);
    let limits = CaseSnapshotLimits::new(1 << 20, 1 << 20);
    let (mut metadata, mut payloads) = (Vec::new(), Vec::new());
    packed.write_snapshot(&mut metadata, &mut payloads, limits)?;
    let (restored, _) = Case::from_snapshot(metadata.as_slice(), payloads.as_slice(), limits)?;
    assert_eq!(restored, packed);
    actual.clear();
    assert_eq!(
        write_published_case(&restored, &scope, 1, &mut actual, None)?,
        expected_usage
    );
    assert_eq!(actual, expected);
    let directory = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&directory.path().join("packed.sqlite"))?;
    graph.transaction(|batch| batch.append_case(&packed))?;
    assert_eq!(
        graph.restore_case()?.analysis_blob_bytes(),
        plain.analysis_blob_bytes()
    );
    actual.clear();
    assert_eq!(
        graph.write_published_case(&scope, 1, &mut actual, None)?,
        expected_usage
    );
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn corrupt_receipts_are_never_published() -> TestResult {
    const KIND: &str = "record_parse_receipt";
    let details = json!({"representation":"json_blob"});
    let mut packed = Case::new();
    packed.add_export_receipt_node(KIND, &receipt(), details.clone())?;
    let raw = &packed.blobs().first().ok_or("missing receipt")?.bytes;
    let mut future = raw.clone();
    *future.get_mut(4).ok_or("missing version")? += 1;
    let mut unsupported = Case::new();
    unsupported.add_bytes_node(
        "recovery_transform_proposal_report",
        &future,
        vec![],
        json!({}),
    )?;
    assert!(write_published_case(&unsupported, &json!({}), 1, std::io::sink(), None).is_err());
    for kind in 0..5 {
        let mut bytes = raw.clone();
        match kind {
            0 => {
                bytes.pop();
            }
            1 => bytes.push(0),
            2 => *bytes.get_mut(20).ok_or("missing digest")? ^= 1,
            3 => bytes.get_mut(5..9).ok_or("missing length")?.fill(0xff),
            _ => *bytes.last_mut().ok_or("missing checksum")? ^= 1,
        }
        // Give the damaged package a valid physical digest independent of its
        // inner checksum, declared length and original JSON digest
        let mut case = Case::new();
        let id = case.add_bytes_node(KIND, &bytes, vec![], details.clone())?;
        assert!(
            case.read_export_receipt::<serde::de::IgnoredAny>(id)
                .is_err()
        );
        assert!(write_published_case(&case, &json!({}), 1, std::io::sink(), None).is_err());
    }
    Ok(())
}

#[test]
fn packed_reports_leave_unrelated_blobs_and_limits_intact() -> TestResult {
    let body = receipt();
    let mut limited = Case::with_blob_limit(body.len() - 1)?;
    let kind = "record_parse_receipt";
    let details = json!({"representation":"json_blob"});
    assert!(
        limited
            .add_export_receipt_node(kind, &body, details.clone())
            .is_err()
    );
    assert_eq!(limited.blobs().len(), 0);

    let mut existing = Case::new();
    existing.add_bytes_node("input", &body, vec![], json!({}))?;
    existing.add_export_receipt_node(kind, &body, details.clone())?;
    assert_eq!(existing.blobs().len(), 1);

    let mut packed = Case::new();
    packed.add_export_receipt_node(kind, &body, details)?;
    let package = packed
        .blobs()
        .first()
        .ok_or("missing report")?
        .bytes
        .clone();
    let mut unrelated = Case::new();
    unrelated.add_bytes_node("input", &package, vec![], json!({}))?;
    let mut reference = unrelated.try_clone()?;
    let details = json!({"representation":"json_blob"});
    reference.add_bytes_node(kind, &body, vec![], details.clone())?;
    unrelated.add_export_receipt_node(kind, &body, details)?;
    assert_eq!(unrelated, reference);
    write_published_case(&unrelated, &json!({}), 1, std::io::sink(), None)?;
    let mut shared = packed.try_clone()?;
    let hash = l2_workbench::sha256(&package);
    shared.add_source(
        "literal.bin",
        "file",
        u64::try_from(package.len())?,
        &hash,
        Some(&format!("sha256:{hash}")),
    )?;
    assert!(write_published_case(&shared, &json!({}), 1, std::io::sink(), None).is_err());
    packed.add_bytes_node("later_input", &body, vec![], json!({}))?;
    // Distinct physical blobs may not silently alias in the published index
    assert!(write_published_case(&packed, &json!({}), 1, std::io::sink(), None).is_err());
    Ok(())
}

#[test]
fn report_work_survives_deduplication_rollback_and_restore() -> TestResult {
    let kind = "recovery_transform_proposal_report";
    let body = receipt();
    let mut case = Case::new();
    case.add_bytes_node("input", b"original", vec![], json!({}))?;
    case.add_export_receipt_node(kind, &body, json!({}))?;
    case.add_export_receipt_node(kind, &body, json!({}))?;
    let expected = b"original".len() + body.len();
    assert_eq!(case.analysis_blob_bytes(), expected);
    let reverted: Result<(), l2_workbench::evidence::EvidenceError> = case.transaction(|case| {
        let mut more = body.clone();
        more.push(b' ');
        case.add_export_receipt_node(kind, &more, json!({}))?;
        assert_eq!(case.analysis_blob_bytes(), expected + more.len());
        Err(l2_workbench::evidence::EvidenceError::WriteFailed)
    });
    assert!(reverted.is_err());
    assert_eq!(case.analysis_blob_bytes(), expected);
    let restored = Case::from_json(&case.to_json()?)?;
    assert_eq!(restored.analysis_blob_bytes(), expected);
    let limits = CaseSnapshotLimits::new(1 << 20, 1 << 20);
    let (mut metadata, mut payloads) = (Vec::new(), Vec::new());
    case.write_snapshot(&mut metadata, &mut payloads, limits)?;
    let (restored, _) = Case::from_snapshot(metadata.as_slice(), payloads.as_slice(), limits)?;
    assert_eq!(restored.analysis_blob_bytes(), expected);
    Ok(())
}

#[test]
fn both_large_discovery_reports_restore_their_logical_length() -> TestResult {
    let mut packed = Case::new();
    let mut first = receipt();
    first.resize(5 * 1024 * 1024, b' ');
    for kind in [
        "recovery_framing_discovery_report",
        "recovery_record_discovery_report",
    ] {
        first.push(b' ');
        let id = packed.add_export_receipt_node(kind, &first, json!({}))?;
        let stored = packed
            .node(id)
            .and_then(|node| node.blob.as_deref())
            .and_then(|id| packed.blob(id))
            .ok_or("missing compressed report")?;
        assert!(stored.bytes.len() < first.len() / 10);
        packed.read_export_receipt::<serde::de::IgnoredAny>(id)?;
    }
    let expected = first.len() * 2 - 1;
    assert_eq!(packed.analysis_blob_bytes(), expected);
    let restored = Case::from_json(&packed.to_json()?)?;
    assert_eq!(restored.analysis_blob_bytes(), expected);
    Ok(())
}

#[test]
fn shared_package_must_fit_each_report_kind() -> TestResult {
    let mut case = Case::new();
    let mut body = receipt();
    body.resize(5 * 1024 * 1024, b' ');
    let id = case.add_export_receipt_node("recovery_framing_discovery_report", &body, json!({}))?;
    let blob = case
        .node(id)
        .and_then(|node| node.blob.clone())
        .ok_or("missing package")?;
    let alias = case.add_node("record_parse_receipt", Some(&blob), Vec::new(), json!({}))?;
    assert!(
        case.export_receipt_scratch_bytes(case.node(alias).ok_or("alias")?)
            .is_err()
    );
    assert!(
        case.read_export_receipt::<serde::de::IgnoredAny>(alias)
            .is_err()
    );
    assert!(write_published_case(&case, &json!({}), 1, std::io::sink(), None).is_err());
    assert!(Case::from_json(&case.to_json()?).is_err());
    Ok(())
}

#[test]
fn live_report_read_admits_decoded_bytes_before_use() -> TestResult {
    use l2_workbench::{evidence::EvidenceError, job::MemoryBudget};
    let mut case = Case::new();
    let id =
        case.add_export_receipt_node("recovery_framing_discovery_report", &receipt(), json!({}))?;
    let report = case.node(id).ok_or("missing report")?;
    assert!(case.export_receipt_scratch_bytes(report)? > u64::try_from(receipt().len())?);
    let plain = case.add_bytes_node(
        "recovery_framing_discovery_report",
        b"{}",
        vec![],
        json!({}),
    )?;
    assert_eq!(
        case.export_receipt_scratch_bytes(case.node(plain).ok_or("plain")?)?,
        0
    );
    let budget = MemoryBudget::new(128 << 10);
    case.admit_memory_budget(&budget)?;
    assert!(matches!(
        case.read_export_receipt::<serde::de::IgnoredAny>(id),
        Err(EvidenceError::Memory(_))
    ));
    Ok(())
}

#[test]
fn live_metadata_streams_past_the_read_budget() -> TestResult {
    use l2_workbench::job::MemoryBudget;
    let mut case = Case::new();
    let mut bytes = receipt();
    bytes.resize(5 * 1024 * 1024, b' ');
    let id =
        case.add_export_receipt_node("recovery_framing_discovery_report", &bytes, json!({}))?;
    let budget = MemoryBudget::new(1 << 20);
    case.admit_memory_budget(&budget)?;
    // Metadata selection can stream. Publication still budgets its full output
    case.read_export_receipt::<serde::de::IgnoredAny>(id)?;
    assert!(
        case.export_receipt_scratch_bytes(case.node(id).ok_or("report")?)?
            > u64::try_from(bytes.len())?
    );
    Ok(())
}

#[test]
fn metadata_only_packages_still_require_valid_json() -> TestResult {
    let mut case = Case::new();
    let mut body = receipt();
    body.push(b'}');
    case.add_export_receipt_node("recovery_record_discovery_report", &body, json!({}))?;
    assert!(case.resource_usage().blob_bytes < body.len());
    let mut output = Vec::new();
    assert!(write_published_case(&case, &json!({}), 1, &mut output, None).is_err());
    assert_eq!(output, b"");
    Ok(())
}

#[test]
fn prepacked_and_high_budget_plain_receipts_publish_identically() -> TestResult {
    use l2_workbench::{evidence::ReceiptPacker, job::MemoryBudget};

    const KIND: &str = "record_parse_receipt";
    let body = receipt();
    let details = json!({"representation":"json_blob"});
    let scope = json!({"kind":"flow","flow_id":7});

    let mut reference = Case::new();
    reference.add_export_receipt_node(KIND, &body, details.clone())?;
    let mut expected = Vec::new();
    let expected_usage = write_published_case(&reference, &scope, 1, &mut expected, None)?;

    // A worker can compress the report before committing it to the Case
    let mut packer = ReceiptPacker::new();
    let prepacked = packer.prepack(KIND, &body)?;
    let mut packed_case = Case::new();
    packed_case.add_prepacked_export_receipt_node(KIND, &body, prepacked, details.clone())?;
    let mut packed_out = Vec::new();
    assert_eq!(
        write_published_case(&packed_case, &scope, 1, &mut packed_out, None)?,
        expected_usage
    );
    assert_eq!(packed_out, expected);

    // The same worker result can arrive after a change in storage policy
    let budget = MemoryBudget::new(512 << 20);
    let mut plain_case = Case::with_memory_budget(&budget)?;
    assert!(plain_case.prefers_plain_receipt(body.len()));
    let id = plain_case.add_prepacked_export_receipt_node(
        KIND,
        &body,
        packer.prepack(KIND, &body)?,
        details,
    )?;
    assert_eq!(
        plain_case.read_export_receipt::<serde_json::Value>(id)?,
        serde_json::from_slice::<serde_json::Value>(&body)?
    );
    assert_eq!(plain_case.analysis_blob_bytes(), body.len());
    let mut plain_out = Vec::new();
    assert_eq!(
        write_published_case(&plain_case, &scope, 1, &mut plain_out, Some(&budget))?,
        expected_usage
    );
    assert_eq!(plain_out, expected);
    Ok(())
}

#[test]
fn mismatched_prepacked_receipt_leaves_case_unchanged() -> TestResult {
    use l2_workbench::{
        evidence::{EvidenceError, ReceiptPacker},
        job::MemoryBudget,
    };

    let kind = "record_parse_receipt";
    let body = receipt();
    // Independent workers can finish out of order with identically sized reports
    let other = String::from_utf8(body.clone())?.replacen("42", "43", 1);
    let budget = MemoryBudget::new(512 << 20);
    for mut case in [Case::new(), Case::with_memory_budget(&budget)?] {
        let prepared = ReceiptPacker::new().prepack(kind, &body)?;
        let before = case.resource_usage();
        assert!(matches!(
            case.add_prepacked_export_receipt_node(kind, other.as_bytes(), prepared, json!({})),
            Err(EvidenceError::HashMismatch)
        ));
        assert_eq!(case.resource_usage(), before);
    }
    Ok(())
}

#[test]
fn rollback_restores_plain_receipt_policy() -> TestResult {
    use l2_workbench::{evidence::EvidenceError, job::MemoryBudget};

    let budget = MemoryBudget::new(512 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    let body = receipt();
    assert!(case.prefers_plain_receipt(body.len()));
    let result = case.transaction(|case| {
        // Cross the plain storage ceiling only inside the discarded transaction
        case.add_bytes_node("input", &vec![0; 16 << 20], vec![], json!({}))?;
        case.add_export_receipt_node("record_parse_receipt", &body, json!({}))?;
        assert!(case.analysis_blob_bytes() > case.resource_usage().blob_bytes);
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert!(matches!(result, Err(EvidenceError::WriteFailed)));
    assert!(case.prefers_plain_receipt(body.len()));
    Ok(())
}
