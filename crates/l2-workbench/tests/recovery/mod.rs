mod frontier;
mod frontier_checkpoint;
mod frontier_priority;
mod proposal_associations;
mod proposals;
mod regions;
mod xor;

use l2_workbench::{
    derivation::{Base64Alphabet, Base64Padding, Operation, Recipe},
    evidence::{Case, Edge, EvidenceStatus as Ev},
    protocol::{
        ByteField, ByteOrder, IntegerField, RecordCount, RecordLengthMeaning, RecordSchema,
    },
    recovery::{
        ContextRegistration, EnqueueOutcome as Eo, RecoveryCandidate, RecoveryCandidateId as Cid,
        RecoveryCandidateState as St, RecoveryCoordinator, RecoveryError as Er,
        RecoveryResource as Res, RecoveryResourcePolicy as Pol, RecoveryResult as RRes,
        RecoveryTask as T,
    },
};

pub use crate::support::TestResult;
pub type EnqOut = Result<Eo, Er>;

pub const VAL: T = T::StructuralValidation;
pub const SAT: Ev = Ev::ConstraintSatisfied;

pub const fn policy() -> Pol {
    Pol {
        max_candidates: 16,
        max_frontier: 16,
        max_inputs_per_candidate: 8,
        max_origins_per_candidate: 16,
        max_input_bytes_per_item: 32,
        max_total_input_bytes_per_candidate: 128,
        max_depth: 4,
        max_output_bytes: 32,
        max_work_bytes: 128,
        max_candidate_task_identity_bytes: 16 * 1024 * 1024,
        max_transform_proposal_identity_bytes: 16 * 1024 * 1024,
        max_transform_proposal_associations: 64,
        max_parent_links: 256,
        max_lineage_work: 4096,
        max_context_aliases: 4096,
        max_pending_origin_links: 4096,
    }
}

pub fn policy_with(configure: impl FnOnce(&mut Pol)) -> Pol {
    let mut r = policy();
    configure(&mut r);
    r
}

pub const fn exhausted(resource: Res, limit: usize, used: usize, requested: usize) -> Eo {
    Eo::ResourceExhausted {
        resource,
        limit,
        used,
        requested,
    }
}

pub fn node(case: &mut Case, bytes: &[u8]) -> TestResult<u64> {
    Ok(case.add_bytes_node("recovery_input", bytes, Vec::new(), serde_json::json!({}))?)
}

pub fn edge(case: &mut Case, from: u64, to: u64, rel: &str, status: Ev) -> TestResult {
    let reason = "fixture provenance".to_owned();
    case.add_edge(Edge {
        from,
        to,
        relation: rel.to_owned(),
        status,
        reason,
    })?;
    Ok(())
}

pub fn link(case: &mut Case, from: u64, to: u64, status: Ev) -> TestResult {
    edge(case, from, to, "recovery_result", status)
}

pub fn derived_link(case: &mut Case, out: u64, parent: u64) -> TestResult {
    edge(case, out, parent, "derived_from", Ev::Observed)
}

pub fn queued_id(outcome: Eo) -> TestResult<Cid> {
    match outcome {
        Eo::Queued(id) => Ok(id),
        other => Err(std::io::Error::other(format!("unexpected enqueue: {other:?}")).into()),
    }
}

pub fn recipe(op: Operation) -> Recipe {
    Recipe {
        steps: vec![op],
        constraints: Vec::new(),
    }
}

pub fn transform(op: Operation) -> T {
    T::Transform(recipe(op))
}

pub fn rev() -> T {
    transform(Operation::Reverse {})
}

pub fn xor_task(key: Vec<u8>, offset: usize) -> T {
    transform(Operation::XorRepeat { key, offset })
}

pub const fn b64(alphabet: Base64Alphabet, padding: Base64Padding) -> Operation {
    Operation::Base64Decode { alphabet, padding }
}

pub use crate::support::protocol::sha256_counter_xor as sha256_xor;

pub const fn record_schema(offset: usize) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 3,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

pub const fn d_res(evidence_node_id: u64) -> RRes {
    RRes::Derived { evidence_node_id }
}

pub const fn v_res(node_id: u64) -> RRes {
    RRes::ObservedValidation { node_id }
}

pub struct Harness {
    pub case: Case,
    pub coord: RecoveryCoordinator,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_resources(policy())
    }

    pub fn with_resources(resources: Pol) -> Self {
        Self {
            case: Case::new(),
            coord: RecoveryCoordinator::new(resources),
        }
    }

    pub fn with_policy(f: impl FnOnce(&mut Pol)) -> Self {
        Self::with_resources(policy_with(f))
    }

    pub fn node(&mut self, bytes: &[u8]) -> TestResult<u64> {
        node(&mut self.case, bytes)
    }

    pub fn link(&mut self, from: u64, to: u64, status: Ev) -> TestResult {
        link(&mut self.case, from, to, status)
    }

    pub fn derived(&mut self, out: u64, parent: u64) -> TestResult {
        derived_link(&mut self.case, out, parent)
    }

    pub fn derived_all(&mut self, pairs: &[(u64, u64)]) -> TestResult {
        for &(out, parent) in pairs {
            self.derived(out, parent)?;
        }
        Ok(())
    }

    pub fn chain(&mut self, ids: &[u64]) -> TestResult {
        for pair in ids.windows(2) {
            if let [parent, child] = *pair {
                self.derived(child, parent)?;
            }
        }
        Ok(())
    }

    pub fn val_link(&mut self, val: u64, input: u64, validated: u64) -> TestResult {
        self.link(val, input, SAT)?;
        edge(
            &mut self.case,
            validated,
            val,
            "validated_range",
            Ev::Observed,
        )
    }

    pub fn enq(&mut self, n: u64, t: T) -> EnqOut {
        self.coord.enqueue(&self.case, n, t)
    }

    pub fn enq_nodes(&mut self, ns: &[u64], t: T) -> EnqOut {
        self.coord.enqueue_nodes(&self.case, ns, t)
    }

    pub fn enq_derived(&mut self, p: Cid, cs: &[u64], t: T) -> EnqOut {
        self.coord.enqueue_derived(p, &self.case, cs, t)
    }

    pub fn enq_many(&mut self, ps: &[(Cid, u64)], t: T) -> EnqOut {
        self.coord.enqueue_derived_many(&self.case, ps, t)
    }

    pub fn enq_val(&mut self, p: Cid, cs: &[u64], t: T) -> EnqOut {
        self.coord.enqueue_validated(p, &self.case, cs, t)
    }

    pub fn q(&mut self, n: u64, t: T) -> TestResult<Cid> {
        queued_id(self.enq(n, t)?)
    }

    pub fn q_nodes(&mut self, ns: &[u64], t: T) -> TestResult<Cid> {
        queued_id(self.enq_nodes(ns, t)?)
    }

    pub fn q_derived(&mut self, p: Cid, cs: &[u64], t: T) -> TestResult<Cid> {
        queued_id(self.enq_derived(p, cs, t)?)
    }

    pub fn q_many(&mut self, ps: &[(Cid, u64)], t: T) -> TestResult<Cid> {
        queued_id(self.enq_many(ps, t)?)
    }

    pub fn q_val(&mut self, p: Cid, cs: &[u64], t: T) -> TestResult<Cid> {
        queued_id(self.enq_val(p, cs, t)?)
    }

    pub fn pop(&mut self) -> Result<Option<Cid>, Er> {
        self.coord.pop_next()
    }

    pub fn finish(&mut self, id: Cid, res: RRes) -> Result<(), Er> {
        self.coord.finish(&self.case, id, res)
    }

    pub fn refresh(&mut self, id: Cid) -> Result<ContextRegistration, Er> {
        self.coord.refresh_context(&self.case, id)
    }

    pub fn pop_finish(&mut self, id: Cid, res: RRes) -> TestResult {
        assert_eq!(self.pop(), Ok(Some(id)));
        self.finish(id, res)?;
        Ok(())
    }

    pub fn finish_derived(&mut self, id: Cid, ev: u64) -> TestResult {
        self.pop_finish(id, d_res(ev))
    }

    pub fn finish_val(&mut self, id: Cid, n: u64) -> TestResult {
        self.pop_finish(id, v_res(n))
    }

    pub fn finished_parent(
        &mut self,
        input: &[u8],
        receipt: &[u8],
        child: &[u8],
    ) -> TestResult<(Cid, u64)> {
        self.finished_parent_task(input, receipt, child, T::RecursiveExpansion)
    }

    pub fn finished_parent_task(
        &mut self,
        input: &[u8],
        receipt: &[u8],
        child: &[u8],
        task: T,
    ) -> TestResult<(Cid, u64)> {
        let in_id = self.node(input)?;
        let rec_id = self.node(receipt)?;
        let ch_id = self.node(child)?;
        self.chain(&[in_id, rec_id, ch_id])?;
        let parent = self.q(in_id, task)?;
        self.finish_derived(parent, rec_id)?;
        Ok((parent, ch_id))
    }

    pub fn finished_val_root(&mut self, input: u64, val: u64) -> TestResult<Cid> {
        let id = self.q(input, VAL)?;
        self.finish_val(id, val)?;
        Ok(id)
    }

    pub fn cand(&self, id: Cid) -> TestResult<&RecoveryCandidate> {
        self.coord
            .candidate(id)
            .ok_or_else(|| "candidate missing".into())
    }

    pub fn origins(&self, id: Cid) -> TestResult<Vec<Vec<u64>>> {
        Ok(self
            .cand(id)?
            .inputs()
            .iter()
            .map(|i| i.origin_node_ids().to_vec())
            .collect())
    }

    pub fn depth(&self, id: Cid) -> Option<usize> {
        self.coord.candidate(id).map(RecoveryCandidate::depth)
    }

    pub fn state(&self, id: Cid) -> Option<&St> {
        self.coord.candidate(id).map(RecoveryCandidate::state)
    }

    pub const fn count(&self) -> usize {
        self.coord.candidate_count()
    }
}
