use super::collection::{
    collect_case_artifacts_with_context, collect_cohort_artifacts, collect_export,
};
use super::processing::{PendingCase, RecoveredCase, process_case_batch};
use super::{
    EvidenceCoverage, ExportCompletion, LimitationSpool, RecoveryCoverage, Summary,
    artifact_collection::{
        AddOutcome::{self, Duplicate, Omitted, SameOrigin, Stored},
        ArtifactCollection, ArtifactCoverage, ArtifactLimits, ArtifactProvenance,
        OmissionReason::{ArtifactCount, ProvenanceBytes, ProvenanceCount},
    },
    discovery_coverage, tshark_objects, write_artifact_limitations, write_manifest,
    write_tshark_contents,
};
use crate::workbench::full_source::{
    AcquisitionOptions, FlowAnalysisCoverage, FullSourceCoverage, FullSourceItem,
    IndexedAnalysisContext, IndexedAnalysisOptions, ReconstructionOmissionCoverage, SourceCoverage,
    acquire_full_source_in, acquire_indexed_source, analyze_indexed_source_with_context,
};
use crate::{
    arguments::{ExportOptions, RecoveryOptions, RecoveryProfile},
    export::recovery_cache::RecoveryContext,
};
use l2_workbench::{
    job::{Counter, Job, MemoryBudget, MemoryClass, MemoryError, Phase, PhaseState},
    reconstruction::Limits,
};
use serde_json::{Value, json};
use std::{error::Error, fs, io, path::Path};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type ArtifactFiles = Vec<(String, Vec<u8>)>;
type CoreOutputs = (Vec<Value>, Vec<Vec<u8>>, Value, ArtifactFiles);

const PCAP_HDR: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
];

#[path = "case_snapshot.rs"]
mod case_snapshot_tests;
#[path = "native_validation_memory.rs"]
mod native_validation_memory;
#[path = "processing.rs"]
mod processing_tests;
#[path = "collection/scoped_cache.rs"]
mod scoped_cache_tests;

#[test]
fn worker_count_phases_and_parallel_collection_preserve_output() -> TestResult {
    for (req, avail, want) in [(Some(3), 8, 3), (None, 8, 8), (Some(8), 2, 2), (None, 0, 1)] {
        assert_eq!(super::processing::recovery_worker_count(req, avail), want);
    }
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    fs::write(&cap, two_udp_flows()?)?;
    let job = Job::new("collection phase test");
    let single = collect_jobs(&cap, dir.path(), 1, Some(&job))?;
    assert_eq!(collect_jobs(&cap, dir.path(), 2, None)?, single);
    let snap = job.snapshot()?;
    for phase in [
        Phase::Ingestion,
        Phase::Reconstruction,
        Phase::NativeExtraction,
        Phase::FramingRecordDiscovery,
        Phase::TransformDiscovery,
        Phase::AssemblyValidation,
        Phase::Expansion,
    ] {
        assert_eq!(
            snap.phase(phase).map(|p| p.state),
            Some(PhaseState::Completed),
            "{phase:?}"
        );
    }
    assert_eq!(snap.counters.get(&Counter::Flows), Some(&2));
    Ok(())
}

#[test]
fn collection_memory_failure_preserves_and_escapes_capture_context() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    let (err, budget) = collect_oom(dir.path(), &cap, "s1")?;
    assert!(matches!(
        crate::memory_error::find(err.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert!(err.to_string().contains(&cap.display().to_string()));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    #[cfg(unix)]
    {
        let ctrl = dir.path().join("flow\n\u{1b}[31m.pcap");
        let (err, _) = collect_oom(dir.path(), &ctrl, "s2")?;
        let msg = err.to_string();
        assert!(msg.contains(&ctrl.display().to_string().escape_debug().to_string()));
        assert!(!msg.contains('\n') && !msg.contains('\u{1b}'));
    }
    Ok(())
}

#[test]
fn recovered_artifact_collection_uses_the_shared_selector_budget() -> TestResult {
    let (_dir, mut col) = new_col(ArtifactLimits::default())?;
    let mut case = l2_workbench::evidence::Case::new();
    case.add_bytes_node("record_object", b"recoverable", Vec::new(), json!({}))?;
    let budget = MemoryBudget::new(64 * 1024);
    let blocker = budget.try_reserve(MemoryClass::Cache, budget.snapshot()?.limit_bytes)?;
    let err = collect_case_artifacts_with_context(&mut col, &case, Some(&budget), |_, _| {
        Ok(recovered_test_context())
    })
    .err()
    .ok_or("recovered collection ignored the shared memory limit")?;
    assert!(matches!(
        crate::memory_error::find(err.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(col.coverage().references_selected, 0);
    drop(blocker);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    collect_case_artifacts_with_context(&mut col, &case, Some(&budget), |_, _| {
        Ok(recovered_test_context())
    })?;
    assert_eq!(col.coverage().references_selected, 1);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn real_recovery_worker_preserves_shared_memory_limit_failure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("http.pcap");
    fs::write(&cap, four_http_flows()?)?;
    let mut idx = acquire_indexed_source(&cap, dir.path(), &AcquisitionOptions::default())?;
    let budget = MemoryBudget::new(4 * 1024 * 1024);
    idx.store.set_memory_budget(budget.clone())?;
    let opts = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        ..RecoveryOptions::default()
    };
    let ctx = rec_ctx(Some(&budget), None, &opts);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let mut observed = None;
    let aopts = IndexedAnalysisOptions {
        limits: Limits::default(),
        include_cohorts: false,
    };
    let res = analyze_indexed_source_with_context(
        &idx.store,
        &idx.receipt,
        aopts,
        IndexedAnalysisContext::default(),
        |item| {
            let mut batch = vec![PendingCase::new(item)?];
            let s = budget.snapshot()?;
            let held = budget.try_reserve(MemoryClass::Base, s.limit_bytes - s.used_bytes)?;
            let err = process_case_batch(&mut batch, &pool, dir.path(), &ctx, |_| Ok(()))
                .err()
                .ok_or("recovery should fail when the shared budget is full")?;
            observed = crate::memory_error::find(err.as_ref());
            drop(held);
            Err(io::Error::other("stop after the first Case").into())
        },
    );
    assert!(res.is_err() && matches!(observed, Some(MemoryError::Limit { .. })));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn workers_memory_admission_and_oversized_batches_preserve_outputs() -> TestResult {
    const BIG: u64 = 256 * 1024 * 1024;
    const TIGHT: u64 = 48 * 1024 * 1024;
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    fs::write(&cap, four_http_flows()?)?;

    let one = recover_cases(&cap, dir.path(), 1, 1, BIG)?;
    assert!(one.core.3.len() == 4 && one.peak_case > 0 && one.live_bytes == 0);
    for jobs in [2, 4] {
        let par = recover_cases(&cap, dir.path(), jobs, jobs, BIG)?;
        assert_eq!(par.core, one.core);
        assert_eq!((&par.source, &par.manifest), (&one.source, &one.manifest));
        assert!(par.peak_case > 0 && par.live_bytes == 0);
    }

    let queued = recover_cases(&cap, dir.path(), 2, 4, BIG)?;
    assert_eq!(queued.core, one.core);
    assert!(queued.ws.peak_active_cases <= 2 && queued.live_bytes == 0);

    let tight_ref = recover_cases(&cap, dir.path(), 1, 1, TIGHT)?;
    let con = recover_cases(&cap, dir.path(), 4, 4, TIGHT)?;
    assert_eq!(con.core, tight_ref.core);
    let ws = con.ws;
    assert_eq!(ws.peak_active_cases, 1);
    assert_eq!(ws.admitted_cases, u64::try_from(con.core.1.len())?);
    assert!(ws.admission_denials > 0);
    assert_eq!(
        (ws.active_cases, ws.reserved_bytes, con.live_bytes),
        (0, 0, 0)
    );
    Ok(())
}

#[test]
fn flat_names_digest_collisions_and_manifest_order() -> TestResult {
    let (_d1, mut c1) = new_col(ArtifactLimits::default())?;
    for name in ["", ".", "..", "nested/name", r"nested\name", "bad\nname"] {
        let err = add(&mut c1, b"object", name).err().ok_or("rejected")?;
        let io_err = err.downcast_ref::<io::Error>().ok_or("not io::Error")?;
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
        let msg = io_err.to_string();
        assert_eq!(msg, "artifact file name must be a safe flat name");
    }

    let (d2, mut c2) = new_col(ArtifactLimits::default())?;
    let (digest, prov) = ("a".repeat(64), provenance());
    assert_eq!(
        c2.add_bytes_with_digest(b"one", &digest, "first.bin", &prov, None)?,
        Stored
    );
    assert_eq!(
        c2.add_bytes_with_digest(b"two", &digest, "second.bin", &prov, None)?,
        Stored
    );
    assert_eq!(c2.coverage().unique_artifacts_retained, 2);
    let names = c2.file_names()?;
    assert_eq!(names.len(), 2);
    let bodies: Vec<_> = names
        .iter()
        .map(|n| fs::read(d2.path().join(n)))
        .collect::<Result<_, _>>()?;
    assert!(bodies.contains(&b"one".to_vec()) && bodies.contains(&b"two".to_vec()));

    let (_d3, mut c3) = new_col(ArtifactLimits::default())?;
    add(&mut c3, b"first", "one.bin")?;
    add(&mut c3, b"second", "two.bin")?;
    let entries = manifest_artifacts(&mut c3)?;
    for (i, (n, b)) in [("one.bin", b"first".as_slice()), ("two.bin", b"second")]
        .into_iter()
        .enumerate()
    {
        let e = entries.get(i).ok_or("missing entry")?;
        assert_eq!(e.get("file"), Some(&Value::from(n)));
        assert_eq!(
            e.get("sha256").and_then(Value::as_str),
            Some(l2_workbench::sha256(b).as_str())
        );
    }
    assert_eq!(
        entries.first().and_then(|e| arr_len(e, "provenance")),
        Some(1)
    );
    Ok(())
}

#[test]
fn same_origin_suppression_and_discarded_provenance_budget() -> TestResult {
    let (_d1, mut c1) = new_col(ArtifactLimits::default())?;
    assert_eq!(add(&mut c1, b"same bytes", "first.bin")?, Stored);
    assert_eq!(add(&mut c1, b"same bytes", "second.bin")?, SameOrigin);
    assert_subset(
        &c1.coverage(),
        &json!({
            "references_selected": 2, "references_retained": 1, "references_omitted": 0,
            "same_origin_references_suppressed": 1, "duplicate_byte_references_grouped": 0
        }),
    )?;
    assert_eq!(c1.file_names()?.len(), 1);

    let (_d2, mut c2) = new_col(ArtifactLimits::default())?;
    let desc = "x".repeat(32 * 1024);
    let mut origin = provenance();
    origin.canonical_origin = json!({"category": "test", "description": &desc});
    origin.description = Some(desc);
    let full = MemoryBudget::new(2 * 1024 * 1024);
    assert_eq!(
        c2.add_bytes(b"same bytes", "first.bin", &origin, Some(&full))?,
        Stored
    );
    assert_eq!(full.snapshot()?.used_bytes, 0);
    let mut before = Vec::new();
    c2.write_manifest_artifacts(&mut before)?;

    // The identity fits, while its byte-array representation plus the full record does not
    let tight = MemoryBudget::new(128 * 1024);
    assert_eq!(
        c2.add_bytes(b"same bytes", "second.bin", &origin, Some(&tight))?,
        SameOrigin
    );
    assert_eq!(tight.snapshot()?.used_bytes, 0);
    assert_eq!(c2.coverage().same_origin_references_suppressed, 1);
    let mut after = Vec::new();
    c2.write_manifest_artifacts(&mut after)?;
    assert_eq!(after, before);
    Ok(())
}

#[test]
fn colliding_origin_index_still_compares_exact_identity() -> TestResult {
    use sha2::{Digest, Sha256};

    let (dir, mut col) = new_col(ArtifactLimits::default())?;
    let digest = "a".repeat(64);
    let mk = |d: &str| {
        let mut p = provenance();
        p.description = Some(d.into());
        p.canonical_origin = json!({"description": d});
        p
    };
    let (first, second) = (mk("first"), mk("second"));
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "first.bin", &first, None)?,
        Stored
    );

    // Point the second digest at the first row to exercise the collision comparison
    let odir = dir
        .path()
        .join(".l2solver-artifact-index")
        .join(format!("{:020}-{digest}", b"same bytes".len()))
        .join("entry-00000000000000000000.origins");
    let hash = |p: &ArtifactProvenance| -> TestResult<String> {
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&p.canonical_origin)?)
        ))
    };
    fs::copy(odir.join(hash(&first)?), odir.join(hash(&second)?))?;
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "second.bin", &second, None)?,
        Duplicate
    );
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "third.bin", &second, None)?,
        SameOrigin
    );
    let arts = manifest_artifacts(&mut col)?;
    let origins = arts
        .first()
        .and_then(|a| a.get("provenance"))
        .and_then(Value::as_array)
        .ok_or("missing")?;
    assert_eq!(origins.len(), 2);
    assert_eq!(
        origins.first().and_then(|o| o.get("description")),
        Some(&json!("first"))
    );
    assert_eq!(
        origins.get(1).and_then(|o| o.get("description")),
        Some(&json!("second"))
    );
    Ok(())
}

#[test]
fn exact_limit_keeps_source_complete() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (cap, stg) = (dir.path().join("flows.pcap"), dir.path().join("staging"));
    fs::create_dir(&stg)?;
    let bytes = two_udp_flows()?;
    fs::write(&cap, &bytes)?;
    let mut col = ArtifactCollection::new(&stg, lim(1, 3, 8, 16 * 1024))?;
    let mut visited = 0_usize;
    let src = acquire_full_source_in(&cap, &stg, Limits::default(), |_| {
        let (name, body, want) = match visited {
            0 => ("first.bin", b"one".as_slice(), Stored),
            1 => ("second.bin", b"two".as_slice(), Omitted(ArtifactCount)),
            _ => return Err("unexpected flow".into()),
        };
        if add(&mut col, body, name)? != want {
            return Err("unexpected admission outcome".into());
        }
        visited += 1;
        Ok(())
    })?;
    assert_eq!(
        (src.source.bytes, src.source.packet_records, visited),
        (u64::try_from(bytes.len())?, 2, 2)
    );
    assert_eq!((src.analysis.flows, src.analysis.incomplete_flows), (2, 0));
    assert_subset(
        &col.coverage(),
        &json!({
            "references_selected": 2, "references_retained": 1, "references_omitted": 1,
            "unique_artifacts_retained": 1, "artifact_bytes_retained": 3, "count_limit_omissions": 1
        }),
    )
}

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

struct RecoveredCaseSnapshot {
    core: CoreOutputs,
    source: Value,
    manifest: Vec<u8>,
    peak_case: u64,
    live_bytes: u64,
    ws: l2_workbench::job::WorkingSetSnapshot,
}

fn recover_cases(
    cap: &Path,
    parent: &Path,
    workers: usize,
    batch_len: usize,
    mem: u64,
) -> TestResult<RecoveredCaseSnapshot> {
    let budget = MemoryBudget::new(mem);
    let opts = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        jobs: Some(workers),
        memory_limit: mem,
        ..RecoveryOptions::default()
    };
    let ctx = rec_ctx(Some(&budget), None, &opts);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()?;
    let (mut scopes, mut cases, mut cov) = (Vec::new(), Vec::new(), RecoveryCoverage::default());
    let art_dir = tempfile::tempdir_in(parent)?;
    let mut arts = ArtifactCollection::new(art_dir.path(), ArtifactLimits::default())?;
    let (mut batch, mut peak_case) = (Vec::with_capacity(batch_len), 0);
    let mut emit =
        |c: RecoveredCase| collect_test_case(c, &mut arts, &mut cov, &mut scopes, &mut cases);
    let mut idx = acquire_indexed_source(cap, parent, &AcquisitionOptions::default())?;
    idx.store.set_memory_budget(budget.clone())?;
    let aopts = IndexedAnalysisOptions {
        limits: Limits::default(),
        include_cohorts: true,
    };
    let src = analyze_indexed_source_with_context(
        &idx.store,
        &idx.receipt,
        aopts,
        IndexedAnalysisContext::default(),
        |item| {
            peak_case = peak_case.max(budget.snapshot()?.used(MemoryClass::Case));
            batch.push(PendingCase::new(item)?);
            if batch.len() == batch_len {
                process_case_batch(&mut batch, &pool, parent, &ctx, &mut emit)?;
            }
            Ok(())
        },
    )?;
    process_case_batch(&mut batch, &pool, parent, &ctx, &mut emit)?;
    let snap = budget.snapshot()?;
    let b = snap.buffered_cases;
    assert_eq!(
        (b.completed_waits, b.current_cases, b.current_charged_bytes),
        (u64::try_from(cases.len())?, 0, 0)
    );
    assert!(b.peak_charged_bytes > 0);
    let (manifest, artifacts) = artifact_snapshot(&mut arts, art_dir.path())?;
    Ok(RecoveredCaseSnapshot {
        core: (scopes, cases, serde_json::to_value(cov)?, artifacts),
        source: serde_json::to_value(&src.source)?,
        manifest,
        peak_case,
        live_bytes: snap.used_bytes,
        ws: snap.working_sets,
    })
}

fn collect_test_case(
    rec: RecoveredCase,
    arts: &mut ArtifactCollection,
    cov: &mut RecoveryCoverage,
    scopes: &mut Vec<Value>,
    cases: &mut Vec<Vec<u8>>,
) -> TestResult {
    let mut encoded = Vec::new();
    match &rec.item {
        FullSourceItem::Cohort(c) => {
            collect_cohort_artifacts(arts, c, None, &rec.scope, None)?;
            c.result.case.write_json(&mut encoded)?;
        }
        FullSourceItem::Flow(a) => {
            emit_flow(arts, &a.result.case, &a.flow, &rec.scope, &mut encoded)?;
        }
        FullSourceItem::FlowPage(p) => {
            emit_flow(arts, &p.result.case, &p.flow, &rec.scope, &mut encoded)?;
        }
    }
    cov.merge(&rec.recovery.coverage)?;
    scopes.push(rec.scope);
    cases.push(encoded);
    Ok(())
}

fn emit_flow(
    arts: &mut ArtifactCollection,
    case: &l2_workbench::evidence::Case,
    flow: &l2_workbench::store::Flow,
    scope: &Value,
    out: &mut Vec<u8>,
) -> TestResult {
    let fv = serde_json::to_value(flow)?;
    let ctx = super::provenance::ArtifactSourceContext {
        flow: Some(fv.clone()),
        supporting_flows: vec![fv],
        cohort_scope: None,
        case_id: None,
        case_scope: scope.clone(),
    };
    collect_case_artifacts_with_context(arts, case, None, |_, _| Ok(ctx.clone()))?;
    case.write_json(out)?;
    Ok(())
}

fn collect_jobs(
    cap: &Path,
    parent: &Path,
    jobs: usize,
    job: Option<&Job>,
) -> TestResult<(Value, Value, Vec<u8>, ArtifactFiles)> {
    let stg = tempfile::tempdir_in(parent)?;
    let recovery = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        jobs: Some(jobs),
        ..RecoveryOptions::default()
    };
    let opts = ExportOptions {
        capture: cap.to_owned(),
        output: None,
        require_tshark: false,
        recovery,
    };
    let mut c = collect_export(
        stg.path(),
        &opts,
        ArtifactLimits::default(),
        &rec_ctx(None, job, &opts.recovery),
    )?;
    let (manifest, files) = artifact_snapshot(&mut c.artifacts, stg.path())?;
    Ok((
        serde_json::to_value(&c.coverage.source)?,
        serde_json::to_value(c.recovery)?,
        manifest,
        files,
    ))
}

fn collect_oom(dir: &Path, cap: &Path, sub: &str) -> TestResult<(Box<dyn Error>, MemoryBudget)> {
    let stg = dir.join(sub);
    fs::write(cap, two_udp_flows()?)?;
    fs::create_dir(&stg)?;
    let opts = ExportOptions {
        capture: cap.to_owned(),
        output: None,
        require_tshark: false,
        recovery: RecoveryOptions::default(),
    };
    let budget = MemoryBudget::new(1);
    let err = collect_export(
        &stg,
        &opts,
        ArtifactLimits::default(),
        &rec_ctx(Some(&budget), None, &opts.recovery),
    )
    .err()
    .ok_or("expected OOM")?;
    Ok((err, budget))
}

#[cfg(unix)]
fn run_tshark(
    bounds: ArtifactLimits,
    files: &[(&str, &[u8])],
    scan_budget: u64,
    seed: Option<(&[u8], &str, &ArtifactProvenance)>,
) -> TestResult<(
    tempfile::TempDir,
    std::path::PathBuf,
    ArtifactCollection,
    tshark_objects::Collection,
)> {
    let dir = tempfile::tempdir()?;
    let (stg, obj) = (dir.path().join("staging"), dir.path().join("tshark-http"));
    fs::create_dir(&stg)?;
    fs::create_dir(&obj)?;
    for (name, body) in files {
        fs::write(obj.join(name), body)?;
    }
    let mut col = ArtifactCollection::new(&stg, bounds)?;
    if let Some((body, name, prov)) = seed {
        assert_eq!(col.add_bytes(body, name, prov, None)?, Stored);
    }
    let ts = tshark_objects::collect(&[(String::from("http"), obj)], &mut col, scan_budget, None)?;
    Ok((dir, stg, col, ts))
}

fn new_col(bounds: ArtifactLimits) -> TestResult<(tempfile::TempDir, ArtifactCollection)> {
    let dir = tempfile::tempdir()?;
    let col = ArtifactCollection::new(dir.path(), bounds)?;
    Ok((dir, col))
}

fn add(c: &mut ArtifactCollection, b: &[u8], n: &str) -> TestResult<AddOutcome> {
    c.add_bytes(b, n, &provenance(), None)
}

fn arr_len(v: &Value, key: &str) -> Option<usize> {
    v.get(key)?.as_array().map(Vec::len)
}

fn artifact_snapshot(
    col: &mut ArtifactCollection,
    dir: &Path,
) -> TestResult<(Vec<u8>, ArtifactFiles)> {
    let mut man = Vec::new();
    col.write_manifest_artifacts(&mut man)?;
    let mut names: Vec<_> = col.file_names()?.into_iter().collect();
    names.sort();
    let files = names
        .into_iter()
        .map(|n| Ok((n.to_string_lossy().into_owned(), fs::read(dir.join(n))?)))
        .collect::<TestResult<_>>()?;
    Ok((man, files))
}

fn manifest_artifacts(col: &mut ArtifactCollection) -> TestResult<Vec<Value>> {
    let mut buf = Vec::new();
    col.write_manifest_artifacts(&mut buf)?;
    Ok(serde_json::from_slice(
        &[b"[".as_slice(), &buf, b"]"].concat(),
    )?)
}

fn manifest_omissions(col: &mut ArtifactCollection) -> TestResult<Value> {
    let mut buf = Vec::new();
    col.write_manifest_omissions(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

fn assert_subset<T: serde::Serialize>(actual: &T, want: &Value) -> TestResult {
    let val = serde_json::to_value(actual)?;
    for (k, v) in want.as_object().ok_or("expected JSON object")? {
        assert_eq!(val.get(k), Some(v), "mismatch at {k}");
    }
    Ok(())
}

fn with_summary(
    stg: &Path,
    artifacts: &mut ArtifactCollection,
    bounds: ArtifactLimits,
    tshark: &tshark_objects::Collection,
    complete: bool,
    run: impl FnOnce(&mut Summary<'_>) -> TestResult,
) -> TestResult {
    let full = empty_full_source();
    let discovery = discovery_coverage(
        &full,
        artifacts.coverage(),
        bounds,
        &RecoveryCoverage::default(),
        true,
        EvidenceCoverage::default(),
    );
    let cap = stg.join("capture.pcap");
    let completion = ExportCompletion {
        tshark_required: false,
        complete,
        incomplete_components: Vec::new(),
    };
    let mut limitations = LimitationSpool::new(stg)?;
    let mut summary = Summary {
        capture: &cap,
        completion: &completion,
        coverage: &full,
        discovery,
        artifacts,
        evidence: EvidenceCoverage::default(),
        tshark,
        tshark_error: None,
        limitations: &mut limitations,
    };
    run(&mut summary)
}

const fn rec_ctx<'a>(
    m: Option<&'a MemoryBudget>,
    j: Option<&'a Job>,
    o: &'a RecoveryOptions,
) -> RecoveryContext<'a> {
    RecoveryContext {
        memory: m,
        cache: None,
        job: j,
        options: o,
    }
}

const fn lim(a: u64, b: u64, p: u64, pb: u64) -> ArtifactLimits {
    ArtifactLimits {
        artifacts: a,
        artifact_bytes: b,
        provenance_entries: p,
        provenance_bytes: pb,
        evidence_bytes: 1024 * 1024,
    }
}

fn recovered_test_context() -> super::provenance::ArtifactSourceContext {
    super::provenance::ArtifactSourceContext {
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: None,
        case_scope: json!({}),
    }
}

fn provenance() -> ArtifactProvenance {
    ArtifactProvenance {
        category: String::from("test"),
        case_id: None,
        selected_node_id: None,
        validation_node_id: None,
        extension_node_id: None,
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        node: None,
        description: None,
        selection: None,
        signature_candidates: Vec::new(),
        source_ranges: Vec::new(),
        canonical_origin: json!({"category": "test"}),
    }
}

fn empty_full_source() -> FullSourceCoverage {
    FullSourceCoverage {
        source: SourceCoverage {
            source_id: String::from("sha256:synthetic"),
            bytes: 0,
            packet_records: 0,
            supported_transport_records: 0,
            packets_without_supported_transport: 0,
            collection_summary: l2_pcap::CollectionSummary::default(),
        },
        analysis: FlowAnalysisCoverage::default(),
        cohort_reconstruction: ReconstructionOmissionCoverage::default(),
        cohort_analysis: None,
    }
}

fn two_udp_flows() -> TestResult<Vec<u8>> {
    let mut cap = PCAP_HDR.to_vec();
    for (port, body) in [(40_000_u16, b"a".as_slice()), (40_001, b"b")] {
        let ([p0, p1], [u0, u1]) = (
            port.to_be_bytes(),
            u16::try_from(8 + body.len())?.to_be_bytes(),
        );
        push_pkt(&mut cap, port, 17, &[p0, p1, 0, 53, u0, u1, 0, 0], body)?;
    }
    Ok(cap)
}

fn four_http_flows() -> TestResult<Vec<u8>> {
    let mut cap = PCAP_HDR.to_vec();
    for i in 0_u16..4 {
        let body = format!("synthetic-body-{i}");
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let [p0, p1] = (40_000 + i).to_be_bytes();
        for (seq, flags, data) in [(100_u32, 2_u8, b"".as_slice()), (101, 0x18, req.as_bytes())] {
            let [q0, q1, q2, q3] = seq.to_be_bytes();
            let hdr = [
                p0, p1, 0, 80, q0, q1, q2, q3, 0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0,
            ];
            push_pkt(&mut cap, 0, 6, &hdr, data)?;
        }
    }
    Ok(cap)
}

fn push_pkt(cap: &mut Vec<u8>, ip_id: u16, proto: u8, l4: &[u8], body: &[u8]) -> TestResult {
    let ip_len = u16::try_from(20 + l4.len() + body.len())?;
    let mut f = vec![0; 12];
    f.extend_from_slice(&[8, 0, 0x45, 0]);
    f.extend_from_slice(&ip_len.to_be_bytes());
    f.extend_from_slice(&ip_id.to_be_bytes());
    f.extend_from_slice(&[0, 0, 64, proto, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2]);
    f.extend_from_slice(l4);
    f.extend_from_slice(body);
    let n = u32::try_from(f.len())?.to_le_bytes();
    cap.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    cap.extend_from_slice(&n);
    cap.extend_from_slice(&n);
    cap.extend_from_slice(&f);
    Ok(())
}
