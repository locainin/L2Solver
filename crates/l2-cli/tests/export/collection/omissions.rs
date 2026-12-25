#[cfg(unix)]
use super::super::write_tshark_contents;
use super::super::{
    EvidenceCoverage, RecoveryCoverage,
    artifact_collection::{
        AddOutcome::{Omitted, Stored},
        ArtifactCoverage, ArtifactLimits,
        OmissionReason::{ProvenanceBytes, ProvenanceCount},
    },
    discovery_coverage, tshark_objects, write_artifact_limitations, write_manifest,
};
#[cfg(unix)]
use super::support::run_tshark;
use super::support::{
    TestResult, add, arr_len, assert_subset, empty_full_source, lim, manifest_omissions, new_col,
    provenance, with_summary,
};
use serde_json::{Value, json};
use std::fs;

#[test]
fn omitted_archive_member_identity_is_bounded_and_published() -> TestResult {
    let bounds = lim(1, 1024, 1, 16 * 1024);
    let (dir, mut col) = new_col(bounds)?;
    assert_eq!(add(&mut col, b"retained", "retained.bin")?, Stored);
    let mut m = provenance();
    m.category = String::from("recovered_artifact");
    m.case_id = Some(String::from("case-17"));
    (
        m.selected_node_id,
        m.validation_node_id,
        m.extension_node_id,
    ) = (Some(41), Some(42), Some(43));
    m.selection = Some(
        json!({"archive_path": "outer.zip/folder/member.bin", "selected_file_name": "member.bin", "archive_parent": {"node_id": 39}}),
    );
    assert_eq!(
        col.add_bytes(b"omitted", "member.bin", &m, None)?,
        Omitted(ProvenanceCount)
    );
    m.selected_node_id = Some(44);
    m.selection = Some(
        json!({"archive_path": "outer.zip/folder/second.bin", "selected_file_name": "second.bin"}),
    );
    assert_eq!(
        col.add_bytes(b"also omitted", "second.bin", &m, None)?,
        Omitted(ProvenanceCount)
    );

    let man = manifest_omissions(&mut col)?;
    assert_subset(
        &man,
        &json!({"details_retained": 1, "details_not_retained": 1, "unidentified": 0}),
    )?;
    let detail = man
        .get("details")
        .and_then(Value::as_array)
        .and_then(|d| d.first())
        .ok_or("missing")?;
    assert_subset(
        detail,
        &json!({
            "reason": "provenance_count_limit", "bytes": 7, "category": "recovered_artifact",
            "case_id": "case-17", "selected_node_id": 41, "validation_node_id": 42,
            "extension_node_id": 43, "archive_parent_node_id": 39,
            "archive_path": "outer.zip/folder/member.bin", "selected_file_name": "member.bin"
        }),
    )?;

    let ts = tshark_objects::Collection::default();
    with_summary(dir.path(), &mut col, bounds, &ts, false, |summary| {
        write_manifest(dir.path(), summary)?;
        let full: Value = serde_json::from_slice(&fs::read(dir.path().join("manifest.json"))?)?;
        let om = full
            .get("omitted_artifact_references")
            .ok_or("missing section")?;
        assert_subset(
            om,
            &json!({"details_retained": 1, "details_not_retained": 1}),
        )?;
        let path = dir.path().join("artifact-limitations.txt");
        let mut out = fs::File::create(&path)?;
        write_artifact_limitations(&mut out, summary)?;
        drop(out);
        let text = fs::read_to_string(path)?;
        let want = "Omission details: 1 retained in manifest; 1 exceeded the detail bound; 0 unidentified TShark omissions";
        assert!(text.contains(want), "{text}");
        Ok(())
    })
}

#[test]
fn omission_byte_limit_bulk_and_evidence_partial_coverage() -> TestResult {
    let bounds = ArtifactLimits {
        artifacts: 1,
        artifact_bytes: 16,
        provenance_entries: 4,
        provenance_bytes: 1,
        evidence_bytes: 1024,
    };
    let (_d1, mut c1) = new_col(bounds)?;
    assert_eq!(
        add(&mut c1, b"payload", "payload.bin")?,
        Omitted(ProvenanceBytes)
    );
    assert_subset(
        &c1.coverage(),
        &json!({
            "omission_details_retained": 0, "omission_details_not_retained": 1,
            "omission_detail_bytes_retained": 0, "unidentified_omissions": 0
        }),
    )?;
    let m1 = manifest_omissions(&mut c1)?;
    assert_eq!(
        (arr_len(&m1, "details"), m1.get("details_not_retained")),
        (Some(0), Some(&json!(1)))
    );

    let (_d2, mut c2) = new_col(ArtifactLimits::default())?;
    c2.record_omissions(ProvenanceCount, 3, 24)?;
    assert_subset(
        &c2.coverage(),
        &json!({
            "references_selected": 3, "references_omitted": 3, "unidentified_omissions": 3,
            "omission_details_retained": 0, "omission_details_not_retained": 0
        }),
    )?;
    let m2 = manifest_omissions(&mut c2)?;
    assert_eq!(
        (arr_len(&m2, "details"), m2.get("unidentified")),
        (Some(0), Some(&json!(3)))
    );

    let ev = EvidenceCoverage {
        selected_cases: 1,
        omitted_cases: 1,
        omitted_bytes: 12,
        budget_bytes: 1,
        ..EvidenceCoverage::default()
    };
    let disc = discovery_coverage(
        &empty_full_source(),
        ArtifactCoverage::default(),
        ArtifactLimits::default(),
        &RecoveryCoverage::default(),
        true,
        ev,
    );
    assert_eq!(disc.status, "partial");
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_limits_and_scan_budgets() -> TestResult {
    let bounds = lim(2, 3, 8, 16 * 1024);
    let prov = provenance();
    let (_d, _s, col, ts) = run_tshark(
        bounds,
        &[("object", b"larger than budget")],
        10,
        Some((b"one", "native.bin", &prov)),
    )?;
    assert_eq!(
        (ts.objects_exported, ts.skipped, ts.unsafe_entries_skipped),
        (0, 1, 0)
    );
    let cov = col.coverage();
    assert_subset(
        &cov,
        &json!({
            "references_selected": 2, "references_retained": 1, "references_omitted": 1,
            "omission_details_retained": 1, "unidentified_omissions": 0, "artifact_byte_limit_omissions": 1
        }),
    )?;
    let disc = discovery_coverage(
        &empty_full_source(),
        cov,
        bounds,
        &RecoveryCoverage::default(),
        false,
        EvidenceCoverage::default(),
    );
    assert_eq!(disc.status, "partial");

    let (_, _, _, exact) = run_tshark(
        ArtifactLimits::default(),
        &[("object", b"payload")],
        1,
        None,
    )?;
    assert_eq!(
        (
            exact.scan_entries,
            exact.scan_limit_reached,
            exact.objects_exported
        ),
        (1, false, 1)
    );

    let (_, _, _, over) = run_tshark(
        ArtifactLimits::default(),
        &[("one", b"first"), ("two", b"second")],
        1,
        None,
    )?;
    assert_eq!(
        (
            over.scan_entries,
            over.scan_limit_reached,
            over.objects_exported,
            over.issues.len()
        ),
        (2, true, 1, 1)
    );
    assert!(
        over.issues
            .first()
            .is_some_and(|i| i.contains("remaining entries"))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_duplicate_summary_shows_protocol_and_shared_artifact() -> TestResult {
    let mut rec = provenance();
    rec.category = String::from("recovered_artifact");
    rec.description = Some(String::from("recovered object"));
    rec.canonical_origin = json!({"category": "recovered_artifact", "node": 1});
    let (_d, stg, mut col, ts) = run_tshark(
        ArtifactLimits::default(),
        &[("object", b"same artifact")],
        10,
        Some((b"same artifact", "recovered.bin", &rec)),
    )?;
    assert_eq!(
        (ts.objects_exported, ts.duplicates, col.file_names()?.len()),
        (0, 1, 1)
    );
    assert_eq!(col.coverage().tshark_object_references_retained, 1);
    with_summary(
        &stg,
        &mut col,
        ArtifactLimits::default(),
        &ts,
        true,
        |summary| {
            let path = stg.join("summary.txt");
            let mut out = fs::File::create(&path)?;
            write_tshark_contents(&mut out, summary)?;
            drop(out);
            let text = fs::read_to_string(path)?;
            for s in [
                "TShark object observations (including exact-byte duplicates linked to existing artifacts):",
                "recovered.bin",
                "Protocol: http",
            ] {
                assert!(text.contains(s), "{text}");
            }
            assert!(!text.contains("sha256") && !text.contains("{\""), "{text}");
            Ok(())
        },
    )?;
    assert_eq!(col.file_names()?.len(), 1);
    Ok(())
}
