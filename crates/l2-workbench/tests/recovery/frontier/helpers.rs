use crate::recovery::{Harness, TestResult};
use l2_workbench::{
    evidence::{Case, SourceRange},
    recovery::{RecoveryCandidateId, RecoveryResourcePolicy, RecoveryTask as T},
};

pub(super) fn mapped_duplicate_nodes(case: &mut Case) -> TestResult<(u64, u64)> {
    let backing = b"same bytes|same bytes";
    let src = case.add_source(
        "mapped.bin",
        "file",
        u64::try_from(backing.len())?,
        &l2_workbench::sha256(backing),
        None,
    )?;
    let add = |c: &mut Case, offset| -> TestResult<u64> {
        let range = SourceRange {
            source: src.clone(),
            packet: None,
            offset,
            length: 10,
        };
        Ok(c.add_bytes_node(
            "mapped_input",
            b"same bytes",
            vec![range],
            serde_json::json!({}),
        )?)
    };
    Ok((add(case, 0)?, add(case, 11)?))
}

pub(super) fn two_parents(
    resources: RecoveryResourcePolicy,
    first_child: &[u8],
    second_child: &[u8],
) -> TestResult<(Harness, [(RecoveryCandidateId, u64); 2])> {
    let mut h = Harness::with_resources(resources);
    let first = h.finished_parent(b"1", b"r1", first_child)?;
    let second = h.finished_parent(b"2", b"r2", second_child)?;
    Ok((h, [first, second]))
}

pub(super) fn finish_derived_step(
    h: &mut Harness,
    parent: RecoveryCandidateId,
    input: u64,
    receipt: u64,
    task: T,
) -> TestResult<RecoveryCandidateId> {
    let id = h.q_derived(parent, &[input], task)?;
    h.finish_derived(id, receipt)?;
    Ok(id)
}
