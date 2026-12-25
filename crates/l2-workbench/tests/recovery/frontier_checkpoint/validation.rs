use super::helpers::{
    MAX_BYTES, assert_invalid, capture, cp_harness, cp_policy, restore, single_queued,
};
use crate::recovery::{TestResult, node, queued_id, recipe, sha256_xor, xor_task};
use l2_workbench::{
    derivation::{AesGcmTagLayout, Constraint, CounterWidth, OperandRef, Operation, Recipe},
    evidence::Case,
    recovery::{RecoveryCoordinator, RecoveryError as Er, RecoveryTask as T},
};
use serde_json::{Value, json};

#[test]
fn checkpoint_rejects_running_candidate_and_foreign_case() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    let id = h.q(input, T::EmbeddedDiscovery)?;
    assert!(capture(&h.coord, &h.case.try_clone()?).is_err());
    assert_eq!(h.pop()?, Some(id));
    assert!(capture(&h.coord, &h.case).is_err());
    Ok(())
}

#[test]
fn restore_rejects_policy_size_version_case_and_corrupt_queue() -> TestResult {
    let (h, _, encoded) = single_queued()?;
    let mut changed_case = h.case.try_clone()?;
    node(&mut changed_case, b"unrelated")?;
    assert!(restore(&changed_case, &encoded).is_err());
    assert!(
        RecoveryCoordinator::restore(&h.case, cp_policy(), &encoded, encoded.len() - 1).is_err()
    );
    let mut other_policy = cp_policy();
    other_policy.max_work_bytes -= 1;
    assert!(RecoveryCoordinator::restore(&h.case, other_policy, &encoded, MAX_BYTES).is_err());
    let original: Value = serde_json::from_slice(&encoded)?;
    for (ptr, val, reason) in [
        ("/version", json!(999), "version"),
        ("/frontier", json!([0, 0]), "frontier"),
        ("/work_bytes", json!(513), "work_bytes"),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    Ok(())
}

#[test]
fn checkpoint_rejects_literal_secret_tasks_and_proposal_associations() -> TestResult {
    let mut case = Case::new();
    let input = node(&mut case, b"input")?;
    let lit = || OperandRef::from(b"secret".to_vec());
    let sel = || OperandRef::SelectedInputRange {
        offset: 0,
        length: 1,
    };
    let recipes = [
        recipe(Operation::XorRepeat {
            key: b"secret".to_vec(),
            offset: 0,
        }),
        recipe(sha256_xor(lit(), CounterWidth::OneByte)),
        recipe(Operation::AesGcmDecrypt {
            key: lit(),
            nonce: sel(),
            associated_data: sel(),
            tag_layout: AesGcmTagLayout::Appended,
        }),
        recipe(Operation::ScryptDerive {
            salt: lit(),
            log_n: 1,
            r: 1,
            p: 1,
            output_length: 1,
        }),
        Recipe {
            steps: Vec::new(),
            constraints: vec![Constraint::AesGcm {
                key: lit(),
                nonce: sel(),
                associated_data: sel(),
            }],
        },
    ];
    for rec in recipes {
        let mut cand = RecoveryCoordinator::new(cp_policy());
        queued_id(cand.enqueue(&case, input, T::Transform(rec.clone()))?)?;
        assert!(capture(&cand, &case).is_err(), "literal candidate accepted");
        let mut assoc = RecoveryCoordinator::new(cp_policy());
        assoc.admit_transform_proposal_association(input, &rec)?;
        let mut dest = b"existing".to_vec();
        assert!(
            assoc.write_checkpoint(&case, &mut dest, MAX_BYTES).is_err(),
            "literal association accepted"
        );
        assert_eq!(dest, b"existing");
    }
    Ok(())
}

#[test]
fn restore_rejects_invalid_candidate_references_and_duplicate_identities() -> TestResult {
    let (h, input, encoded) = single_queued()?;
    let original: Value = serde_json::from_slice(&encoded)?;
    for (ptr, val, reason) in [
        ("/frontier", json!([]), "missing FIFO entry"),
        ("/frontier", json!([7]), "unknown FIFO entry"),
        (
            "/candidates/0/inputs/0/origin_node_ids",
            json!([input, input]),
            "repeated origin",
        ),
        (
            "/candidates/0/inputs/0/origin_node_ids",
            json!([999]),
            "unknown origin",
        ),
        (
            "/candidates/0/inputs/0/blob_id",
            json!("sha256:wrong"),
            "wrong blob",
        ),
        ("/candidates/0/parent_ids", json!([42]), "unknown parent"),
        (
            "/candidates/0/task",
            json!({"task":"embedded_discovery","unknown_rule":true}),
            "unknown task field",
        ),
        (
            "/candidates/0/pending_origin_node_ids",
            json!([input]),
            "pending queued candidate",
        ),
        (
            "/candidates/0/task",
            json!({"task":"transform","operation":{"steps":[{"kind":"xor_repeat","key":[115,101,99,114,101,116],"offset":0}],"constraints":[]}}),
            "injected XOR key",
        ),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    assert_invalid(
        &h.case,
        &original,
        &[
            (
                "/candidates/0/state",
                json!({"Running": "EmbeddedDiscovery"}),
            ),
            ("/frontier", json!([])),
        ],
        "running candidate",
    )?;
    let mut dup = original;
    let cand = dup
        .pointer("/candidates/0")
        .ok_or("missing candidate")?
        .clone();
    dup.get_mut("candidates")
        .and_then(Value::as_array_mut)
        .ok_or("missing candidates")?
        .push(cand);
    *dup.pointer_mut("/frontier").ok_or("missing frontier")? = json!([0, 1]);
    assert!(
        restore(&h.case, &serde_json::to_vec(&dup)?).is_err(),
        "duplicate candidate identity"
    );
    Ok(())
}

#[test]
fn restore_rejects_invalid_parent_links_and_result_evidence() -> TestResult {
    let mut h = cp_harness();
    let (parent, child_in) =
        h.finished_parent_task(b"input", b"receipt", b"child", T::EmbeddedDiscovery)?;
    h.q_derived(parent, &[child_in], T::StructuralValidation)?;
    let original: Value = serde_json::from_slice(&capture(&h.coord, &h.case)?)?;
    for (ptr, val, reason) in [
        (
            "/candidates/0/state/Finished/result",
            json!({"Derived":{"evidence_node_id":999}}),
            "unknown result node",
        ),
        (
            "/candidates/0/state/Finished/stage",
            json!("RecordDiscovery"),
            "wrong terminal stage",
        ),
        ("/candidates/1/depth", json!(5), "invalid parent depth"),
        (
            "/candidates/1/parent_ids",
            json!([0, 0]),
            "duplicate parent",
        ),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    Ok(())
}

#[test]
fn checkpoint_rejects_secret_recipe_in_completed_ancestor() -> TestResult {
    let mut h = cp_harness();
    let (parent, child) = h.finished_parent_task(
        b"input",
        b"receipt",
        b"child",
        xor_task(b"ancestor-secret".to_vec(), 0),
    )?;
    h.q_derived(parent, &[child], T::EmbeddedDiscovery)?;
    assert!(capture(&h.coord, &h.case).is_err());
    Ok(())
}

#[test]
fn restore_rejects_invalid_proposal_associations_and_collection_limits() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    h.q(input, T::EmbeddedDiscovery)?;
    let hex = recipe(Operation::HexDecode {});
    h.coord.admit_transform_proposal_association(input, &hex)?;
    let encoded = capture(&h.coord, &h.case)?;
    let saved = String::from_utf8(encoded.clone())?;

    let unknown_report = saved.replacen(
        &format!("\"report_node_id\":{input}"),
        "\"report_node_id\":999",
        1,
    );
    assert!(
        restore(&h.case, unknown_report.as_bytes()).is_err(),
        "unknown report node"
    );

    let assoc = saved
        .split_once("\"associations\":[")
        .ok_or("missing associations")?
        .1
        .strip_suffix("]}")
        .ok_or("missing association end")?;
    let duplicated = saved.replacen(
        &format!("\"associations\":[{assoc}]"),
        &format!("\"associations\":[{assoc},{assoc}]"),
        1,
    );
    assert!(
        restore(&h.case, duplicated.as_bytes()).is_err(),
        "duplicate association"
    );

    let original: Value = serde_json::from_slice(&encoded)?;
    assert_invalid(
        &h.case,
        &original,
        &[(
            "/candidates/0/inputs/0/origin_node_ids",
            json!(vec![input; cp_policy().max_origins_per_candidate + 1]),
        )],
        "too many origins",
    )?;
    let safe_id = serde_json::to_string(&T::Transform(hex))?;
    let secret_id = serde_json::to_string(&xor_task(vec![1, 2, 3], 0))?;
    let injected = saved.replacen(
        &format!("\"identity\":{safe_id}"),
        &format!("\"identity\":{secret_id}"),
        1,
    );
    assert_ne!(injected, saved);
    assert!(
        matches!(
            restore(&h.case, injected.as_bytes()),
            Err(Er::CheckpointSecret)
        ),
        "injected proposal key"
    );
    Ok(())
}
