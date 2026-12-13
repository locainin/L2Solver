use super::test_support::{
    MIB, TestResult, assert_same_outcome_summary, execute_profile, open_cache,
    save_witness_checkpoint, stage_key,
};
use super::*;
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{RecoveryExecutionOutcome, resume::RecoveryResume},
};
use l2_workbench::{
    derivation::{Operation, Recipe},
    job::{
        Counter, Job, MemoryBudget, WorkSnapshot,
        cache::{Cache, StageKey},
    },
};
use serde_json::json;

const LIMIT: u64 = 256 * MIB;

struct Fixture {
    native: Case,
    plan: RecoveryPlan,
    options: RecoveryOptions,
    key: StageKey,
    cache: Cache,
}

#[test]
fn normal_and_deep_resume_preserve_committed_work_and_exact_witnesses() -> TestResult {
    for profile in [RecoveryProfile::Normal, RecoveryProfile::Deep] {
        let tmp = tempfile::tempdir()?;
        let f = Fixture::new(tmp.path(), profile)?;
        let (exp_case, exp, exp_work) = f.run("profile reference", false)?;
        let mem = MemoryBudget::new(LIMIT);
        let mut interrupted = f.native.try_clone()?;
        interrupted.admit_memory_budget(&mem)?;
        let committed = save_witness_checkpoint(
            interrupted,
            &f.plan,
            &f.options,
            &f.key,
            &f.cache,
            Some(&mem),
            |c| c.blobs().iter().any(|b| b.bytes == b"AB"),
        )?;
        let (act_case, act, act_work) = f.run("profile resumed", true)?;
        assert!(exp_case.blobs().iter().any(|b| b.bytes == b"AB"));
        assert!(exp_case.nodes().iter().any(|n| n.kind == "decoding_output"));
        assert_eq!(act_case.to_json()?, exp_case.to_json()?);
        assert_same_outcome_summary(&act, &exp);
        assert_eq!(
            without_cache_hits(serde_json::to_value(&act_work)?)?,
            without_cache_hits(serde_json::to_value(&exp_work)?)?
        );
        assert_eq!(act_work.counter(Counter::CacheHits), 1);
        assert!(act_work.counter(Counter::CandidatesExamined) >= committed);
    }
    Ok(())
}

impl Fixture {
    fn new(root: &std::path::Path, profile: RecoveryProfile) -> TestResult<Self> {
        let mut native = Case::new();
        native.add_bytes_node("http_body", b"4142", Vec::new(), json!({}))?;
        let plan = RecoveryPlan {
            recipes: vec![Recipe {
                steps: vec![Operation::HexDecode {}],
                constraints: Vec::new(),
            }],
            ..RecoveryPlan::default()
        };
        let options = RecoveryOptions {
            profile,
            memory_limit: LIMIT,
            cache_max_bytes: 64 * MIB,
            strict_cache: true,
            ..RecoveryOptions::default()
        };
        let cache = open_cache(root, options.cache_max_bytes)?;
        Ok(Self {
            native,
            plan,
            options,
            key: stage_key("profile_checkpoint", "b", &json!({}))?,
            cache,
        })
    }

    fn run(
        &self,
        label: &str,
        with_resume: bool,
    ) -> TestResult<(Case, RecoveryExecutionOutcome, WorkSnapshot)> {
        let mut case = self.native.try_clone()?;
        let mem = MemoryBudget::new(LIMIT);
        case.admit_memory_budget(&mem)?;
        let scope = Job::with_memory_budget(label, &mem).work_scope(self.key.as_str())?;
        let mut lease = self.cache.lease(&self.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &self.options, Some(&mem));
        let out = execute_profile(
            &mut case,
            &self.plan,
            self.options.profile,
            LIMIT,
            Some(&scope),
            Some(&mem),
            with_resume.then_some(&mut resume),
        )?;
        Ok((case, out, scope.work_snapshot()?))
    }
}
