use super::super::collection::{
    collect_case_artifacts_with_context, collect_cohort_artifacts, collect_export,
};
use super::super::processing::{PendingCase, RecoveredCase, process_case_batch};
use super::super::{
    EvidenceCoverage, ExportCompletion, LimitationSpool, RecoveryCoverage, Summary,
    artifact_collection::{
        AddOutcome::{self, Stored},
        ArtifactCollection, ArtifactLimits, ArtifactProvenance,
    },
    discovery_coverage, tshark_objects,
};
use crate::workbench::full_source::{
    AcquisitionOptions, FlowAnalysisCoverage, FullSourceCoverage, FullSourceItem,
    IndexedAnalysisContext, IndexedAnalysisOptions, ReconstructionOmissionCoverage, SourceCoverage,
    acquire_indexed_source, analyze_indexed_source_with_context,
};
use crate::{
    arguments::{ExportOptions, RecoveryOptions, RecoveryProfile},
    export::recovery_cache::RecoveryContext,
};
use l2_workbench::{
    job::{Job, MemoryBudget, MemoryClass},
    reconstruction::Limits,
};
use serde_json::{Value, json};
use std::{error::Error, fs, path::Path};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;
pub(super) type ArtifactFiles = Vec<(String, Vec<u8>)>;
pub(super) type CoreOutputs = (Vec<Value>, Vec<Vec<u8>>, Value, ArtifactFiles);

const PCAP_HDR: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
];

pub(super) struct RecoveredCaseSnapshot {
    pub(super) core: CoreOutputs,
    pub(super) source: Value,
    pub(super) manifest: Vec<u8>,
    pub(super) peak_case: u64,
    pub(super) live_bytes: u64,
    pub(super) ws: l2_workbench::job::WorkingSetSnapshot,
}

pub(super) fn recover_cases(
    cap: &Path,
    parent: &Path,
    workers: usize,
    batch_len: usize,
    mem: u64,
    occupied: u64,
) -> TestResult<RecoveredCaseSnapshot> {
    let budget = MemoryBudget::new(mem);
    let held = budget.try_reserve(MemoryClass::Base, occupied)?;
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
    drop(held);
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
            collect_cohort_artifacts(
                arts,
                crate::export::evidence::EvidenceInput::Resident(&c.result.case),
                None,
                c,
                None,
                &rec.scope,
                None,
            )?;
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
    let ctx = super::super::provenance::ArtifactSourceContext {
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

pub(super) fn collect_jobs(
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
        workspace: None,
        resume: false,
        execution_memory_limit: None,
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

pub(super) fn collect_oom(
    dir: &Path,
    cap: &Path,
    sub: &str,
) -> TestResult<(Box<dyn Error>, MemoryBudget)> {
    let stg = dir.join(sub);
    fs::write(cap, two_udp_flows()?)?;
    fs::create_dir(&stg)?;
    let opts = ExportOptions {
        workspace: None,
        resume: false,
        execution_memory_limit: None,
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
pub(super) fn run_tshark(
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

pub(super) fn new_col(
    bounds: ArtifactLimits,
) -> TestResult<(tempfile::TempDir, ArtifactCollection)> {
    let dir = tempfile::tempdir()?;
    let col = ArtifactCollection::new(dir.path(), bounds)?;
    Ok((dir, col))
}

pub(super) fn add(c: &mut ArtifactCollection, b: &[u8], n: &str) -> TestResult<AddOutcome> {
    c.add_bytes(b, n, &provenance(), None)
}

pub(super) fn arr_len(v: &Value, key: &str) -> Option<usize> {
    v.get(key)?.as_array().map(Vec::len)
}

pub(super) fn artifact_snapshot(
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

pub(super) fn manifest_artifacts(col: &mut ArtifactCollection) -> TestResult<Vec<Value>> {
    let mut buf = Vec::new();
    col.write_manifest_artifacts(&mut buf)?;
    Ok(serde_json::from_slice(
        &[b"[".as_slice(), &buf, b"]"].concat(),
    )?)
}

pub(super) fn manifest_omissions(col: &mut ArtifactCollection) -> TestResult<Value> {
    let mut buf = Vec::new();
    col.write_manifest_omissions(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

pub(super) fn assert_subset<T: serde::Serialize>(actual: &T, want: &Value) -> TestResult {
    let val = serde_json::to_value(actual)?;
    for (k, v) in want.as_object().ok_or("expected JSON object")? {
        assert_eq!(val.get(k), Some(v), "mismatch at {k}");
    }
    Ok(())
}

pub(super) fn with_summary(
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
        memory_limit: RecoveryOptions::default().memory_limit,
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

pub(super) const fn rec_ctx<'a>(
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

pub(super) const fn lim(a: u64, b: u64, p: u64, pb: u64) -> ArtifactLimits {
    ArtifactLimits {
        artifacts: a,
        artifact_bytes: b,
        provenance_entries: p,
        provenance_bytes: pb,
        evidence_bytes: 1024 * 1024,
    }
}

pub(super) fn recovered_test_context() -> super::super::provenance::ArtifactSourceContext {
    super::super::provenance::ArtifactSourceContext {
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: None,
        case_scope: json!({}),
    }
}

pub(super) fn provenance() -> ArtifactProvenance {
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

pub(super) fn empty_full_source() -> FullSourceCoverage {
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

pub(super) fn two_udp_flows() -> TestResult<Vec<u8>> {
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

pub(super) fn four_http_flows() -> TestResult<Vec<u8>> {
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
