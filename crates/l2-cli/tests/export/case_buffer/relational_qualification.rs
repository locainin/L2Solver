//! Run the full relational fixture through production batch admission on demand

use crate::{
    arguments::{RecoveryOptions, RecoveryProfile},
    export::{
        processing::{CollectionPhases, PendingCase, RecoveredCase, process_case_batch},
        recovery_cache::RecoveryContext,
    },
    workbench::{
        build_session_relative_fixture_named,
        full_source::{FlowAnalysis, FullSourceItem, PerFlowCoverage, ReconstructionCaseOmissions},
    },
};
use l2_workbench::{
    evidence::{GraphRead, write_published_case},
    investigation::BuildResult,
    job::{Counter, Job, MemoryBudget, MemoryError, PhaseOutcome, cache::Cache},
    store::Flow,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    error::Error,
    fs::{self, File},
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const LOW_MEMORY: u64 = 64 * 1024 * 1024;
const MEDIUM_MEMORY: u64 = 128 * 1024 * 1024;

struct Qualification<'a> {
    cache_root: &'a Path,
    output: &'a Path,
    expected: &'a [u8],
    oracle: Option<&'a Path>,
    cases: usize,
}

#[test]
#[ignore = "long resource qualification, run with the L2_QUAL_* driver"]
fn full_relational_batch_matches_the_independent_fixture_and_fresh_recovery() -> TestResult {
    let action = std::env::var("L2_QUAL_ACTION")?;
    let output = PathBuf::from(std::env::var_os("L2_QUAL_OUTPUT").ok_or("missing output")?);
    if action == "fixture" {
        let fixture = build_session_relative_fixture_named("qualification-fixture")?;
        fs::write(output.join("expected.png"), &fixture.plaintext)?;
        println!(
            "fixture bytes={} sha256={}",
            fixture.plaintext.len(),
            l2_workbench::sha256(&fixture.plaintext)
        );
        return Ok(());
    }
    run_qualification(&action, &output)
}

fn qualification_dimensions(action: &str) -> TestResult<(u64, usize, usize)> {
    let limit: u64 = std::env::var("L2_QUAL_LIMIT")?.parse()?;
    let workers: usize = std::env::var("L2_QUAL_WORKERS")?.parse()?;
    let cases: usize = std::env::var("L2_QUAL_CASES")?.parse()?;
    if !matches!(limit, LOW_MEMORY | MEDIUM_MEMORY | 536_870_912)
        || !matches!(workers, 1 | 2 | 4)
        || !matches!(cases, 1 | 4)
        || (cases == 1 && workers != 1)
        || !matches!(action, "no-cache" | "strict" | "optional")
    {
        return Err("unsupported qualification configuration".into());
    }
    Ok((limit, workers, cases))
}

fn run_qualification(action: &str, output: &Path) -> TestResult {
    let (limit, workers, cases) = qualification_dimensions(action)?;
    let (expected, oracle) = qualification_oracle(action)?;
    let cache_root = PathBuf::from(std::env::var_os("L2_QUAL_CACHE").ok_or("missing cache root")?);
    let expect_hits = std::env::var_os("L2_QUAL_EXPECT_HITS").is_some();
    let qualification = Qualification {
        cache_root: &cache_root,
        output,
        expected: &expected,
        oracle: oracle.as_deref(),
        cases,
    };
    let options = qualification_options(action, limit, workers)?;

    // Use the real job monitor so kernel pressure participates in admission
    let result = crate::recovery_job::run(&options, "relational qualification", |job| {
        let memory = job
            .memory_budget()
            .ok_or("job has no shared memory ledger")?;
        let result = exercise_batch(&options, memory, job, &qualification);
        let denial = result
            .as_ref()
            .err()
            .and_then(|error| crate::memory_error::find(error.as_ref()));
        let snapshot = job.snapshot()?;
        let observed = memory.snapshot()?;
        assert!(observed.peak_bytes <= limit);
        let limited = result.as_ref().copied().unwrap_or_default();
        let disposition = if limited != 0 {
            "bounded_partial"
        } else if result.is_ok() {
            "complete"
        } else if denial.is_some_and(|error| bounded_refusal(limit, error)) {
            "bounded_refusal"
        } else {
            "failed"
        };
        let hits = snapshot
            .counters
            .get(&Counter::CacheHits)
            .copied()
            .unwrap_or(0);
        println!(
            "action={action} limit={limit} workers={workers} cases={cases} result={disposition} hits={hits}"
        );
        let receipt = json!({
            "action": action,
            "profile": format!("{:?}", options.profile),
            "compared_to_reference": qualification.oracle.is_some(),
            "workers": workers,
            "replica_cases": cases,
            "result": disposition,
            "memory_limited_cases": limited,
            "error": result.as_ref().err().map(ToString::to_string),
            "memory_error": denial.map(|error| format!("{error:?}")),
            "job": snapshot,
        });
        serde_json::to_writer_pretty(File::create(output.join("result.json"))?, &receipt)?;

        // Only the two low-memory controls may report a bounded shortfall
        if limited != 0 {
            assert!(limit <= MEDIUM_MEMORY && limited == 1 && observed.rejected > 0);
        }
        if result.is_ok() && expect_hits {
            assert_eq!(
                hits,
                u64::try_from(cases)?,
                "warm run did not reuse each distinct Case"
            );
        }
        // Preserve a real bounded refusal instead of treating it as a cache miss
        if limit <= MEDIUM_MEMORY && denial.is_some_and(|error| bounded_refusal(limit, error)) {
            return Ok(true);
        }
        result.map(|_| true)
    })?;
    assert_eq!(result, crate::outcome::RunOutcome::Completed);
    Ok(())
}

fn qualification_oracle(action: &str) -> TestResult<(Vec<u8>, Option<PathBuf>)> {
    let expected_path =
        PathBuf::from(std::env::var_os("L2_QUAL_EXPECTED").ok_or("missing expected artifact")?);
    let expected = fs::read(expected_path)?;
    let oracle = std::env::var_os("L2_QUAL_ORACLE").map(PathBuf::from);
    // A refused reference run can leave only an explicitly requested measurement
    // Artifact checks remain active and the receipt marks the absent comparison
    if action != "no-cache"
        && oracle.is_none()
        && !matches!(std::env::var("L2_QUAL_ALLOW_NO_ORACLE").as_deref(), Ok("1"))
    {
        return Err("cached runs require a fresh no-cache reference".into());
    }
    Ok((expected, oracle))
}

fn qualification_options(action: &str, limit: u64, workers: usize) -> TestResult<RecoveryOptions> {
    let profile = match std::env::var("L2_QUAL_PROFILE").as_deref() {
        Ok("deep") => RecoveryProfile::Deep,
        Ok("normal") | Err(std::env::VarError::NotPresent) => RecoveryProfile::Normal,
        _ => return Err("unsupported qualification profile".into()),
    };
    Ok(RecoveryOptions {
        profile,
        memory_limit: limit,
        jobs: Some(workers),
        no_cache: action == "no-cache",
        strict_cache: action == "strict",
        quiet: true,
        // The warm run needs all four snapshots plus staging space. Use the
        // CLI default cache capacity independently of the worker memory limit
        ..RecoveryOptions::default()
    })
}

fn pending_case(
    memory: &MemoryBudget,
    index: usize,
    expected: &[u8],
    single: bool,
) -> TestResult<(PendingCase, String)> {
    // The single-case control keeps the original source; replicas get distinct sources
    let label = if single {
        "independent-relational-recovery".to_owned()
    } else {
        format!("independent-relational-recovery-{index}")
    };
    let mut fixture = build_session_relative_fixture_named(&label)?;
    assert_eq!(
        fixture.plaintext, expected,
        "fixture bytes changed before recovery"
    );
    fixture.case.add_bytes_node(
        "previous_recovery_output",
        b"preserved output",
        Vec::new(),
        json!({}),
    )?;
    fixture.case.admit_memory_budget(memory)?;
    let source_id = fixture
        .case
        .sources()
        .first()
        .ok_or("missing source")?
        .id
        .clone();
    let flow = Flow {
        id: i64::try_from(index + 1)?,
        source_id: source_id.clone(),
        scope: json!({"replica": index}),
        protocol: 6,
        endpoint_a: "192.0.2.1".parse::<IpAddr>()?,
        port_a: 1234,
        endpoint_b: "198.51.100.2".parse::<IpAddr>()?,
        port_b: 80,
        first_packet: 1,
        last_packet: 1,
        packets: 1,
        frame_bytes: 1,
        payload_bytes: 1,
    };
    let coverage = PerFlowCoverage {
        selected_records: 1,
        retained_records: 1,
        omitted_records: 0,
        retention_limits: Vec::new(),
        reconstruction_omissions: ReconstructionCaseOmissions::default(),
        complete: true,
    };
    let pending = PendingCase::new(FullSourceItem::Flow(Box::new(FlowAnalysis {
        flow,
        result: BuildResult {
            case: fixture.case,
            complete: true,
        },
        coverage,
    })))?;
    Ok((pending, source_id))
}

fn exercise_batch(
    options: &RecoveryOptions,
    memory: &MemoryBudget,
    job: &Job,
    qualification: &Qualification<'_>,
) -> TestResult<u64> {
    let phases = CollectionPhases::start(Some(job))?;
    let cache = if options.no_cache {
        None
    } else {
        Some(Cache::open_at_with_memory_budget(
            qualification.cache_root.join("cache"),
            qualification.cache_root.join("state"),
            options.cache_max_bytes,
            memory.clone(),
        )?)
    };
    let context = RecoveryContext {
        cache: cache.as_ref(),
        job: Some(job),
        memory: Some(memory),
        options,
    };
    let workers = options.jobs.ok_or("missing worker count")?;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()?;
    let mut emitted = 0;
    let mut limited = 0;
    let mut sources = HashSet::new();
    for first in (0..qualification.cases).step_by(workers) {
        let mut batch = Vec::new();
        for index in first..(first + workers).min(qualification.cases) {
            let (pending, source) = pending_case(
                memory,
                index,
                qualification.expected,
                qualification.cases == 1,
            )?;
            assert!(sources.insert(source), "replica source identity was reused");
            batch.push(pending);
        }
        process_case_batch(
            &mut batch,
            &pool,
            qualification.output,
            &context,
            |recovered| {
                limited += record_case_identity(recovered, emitted, qualification, memory)?;
                emitted += 1;
                Ok(())
            },
        )?;
    }
    assert_eq!(
        emitted, qualification.cases,
        "not every fixture replica completed"
    );
    assert_eq!(
        sources.len(),
        qualification.cases,
        "not every source identity was distinct"
    );
    phases.finish(PhaseOutcome::Completed)?;
    Ok(limited)
}

fn record_case_identity(
    recovered: RecoveredCase,
    emitted: usize,
    qualification: &Qualification<'_>,
    memory: &MemoryBudget,
) -> TestResult<u64> {
    let FullSourceItem::Flow(flow) = recovered.item else {
        return Err("unexpected recovery case kind".into());
    };
    // A committed disk generation replaces the resident Case. Both paths
    // must retain the known bytes and the exact stage sequence
    let graph: &dyn GraphRead = match &recovered.recovery.graph {
        Some(stored) => stored,
        None => &flow.result.case,
    };
    let expected_id = format!("sha256:{}", l2_workbench::sha256(qualification.expected));
    assert_eq!(
        graph.blob_length(&expected_id)?,
        u64::try_from(qualification.expected.len())?
    );
    assert_eq!(
        graph.blob_range(&expected_id, 0, qualification.expected.len())?,
        qualification.expected
    );
    let coverage = &recovered.recovery.coverage;
    assert!(coverage.matches_total(1));
    assert!(coverage.matches_dispositions(&recovered.recovery.task_dispositions));
    assert_eq!(
        coverage.omissions,
        u64::try_from(recovered.recovery.omissions.len())?
    );
    if coverage.memory_limited_cases != 0 {
        assert!(!coverage.is_complete() && coverage.omissions > 0);
    }
    let index = usize::try_from(flow.flow.id)?
        .checked_sub(1)
        .ok_or("invalid flow id")?;
    assert_eq!(index, emitted, "batch output was not in source order");
    // Hash the same streamed publication in both backends. A legacy JSON
    // snapshot cannot encode the edge count of the full reference graph
    let mut digest = EvidenceDigest::default();
    let ordinal = u64::try_from(index + 1)?;
    let scope = &recovered.scope;
    match &recovered.recovery.graph {
        Some(stored) => stored.write_published_case(scope, ordinal, &mut digest, Some(memory))?,
        None => write_published_case(&flow.result.case, scope, ordinal, &mut digest, Some(memory))?,
    };
    let identity = json!({
        "evidence_sha256": l2_core::hex::encode_hex(&digest.hasher.finalize()),
        "evidence_bytes": digest.bytes,
        "coverage": coverage,
        "task_dispositions": recovered.recovery.task_dispositions,
        "omissions": recovered.recovery.omissions,
    });
    if let Some(oracle) = qualification.oracle {
        let reference: serde_json::Value =
            serde_json::from_reader(File::open(oracle.join(format!("identity-{index}.json")))?)?;
        assert_eq!(
            identity, reference,
            "evidence or coverage differs from fresh recovery"
        );
    }
    serde_json::to_writer(
        File::create(qualification.output.join(format!("identity-{index}.json")))?,
        &identity,
    )?;
    Ok(coverage.memory_limited_cases)
}

fn bounded_refusal(limit: u64, error: MemoryError) -> bool {
    match error {
        MemoryError::Limit {
            limit: observed,
            used,
            requested,
        } => observed == limit && requested > limit.saturating_sub(used),
        MemoryError::Pressure {
            available,
            requested,
        } => requested > available,
        _ => false,
    }
}

#[derive(Default)]
struct EvidenceDigest {
    hasher: Sha256,
    bytes: u64,
}

impl Write for EvidenceDigest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .ok_or_else(|| io::Error::other("evidence length overflow"))?;
        self.hasher.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
