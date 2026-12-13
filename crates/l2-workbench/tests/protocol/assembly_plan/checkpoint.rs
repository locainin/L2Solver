use super::{
    RecordAssemblyModelStatus, RecordAssemblyPlan, RecordLimits, TestResult,
    assert_compiled_layout_plan, assert_current_payloads_reuse_layout, frame, header_model, schema,
    to_inputs,
};
use l2_workbench::protocol::{RecordAssemblyPlanDescription, RecordError};
use serde_json::json;

const CHECKPOINT_LIMIT: usize = 1024 * 1024;

fn compiled_plan() -> TestResult<RecordAssemblyPlan> {
    let limits = RecordLimits::default();
    let frames = vec![frame(0, 0, b'x'), frame(1, 0, b'y')];
    Ok(RecordAssemblyPlan::compile_header_models(
        vec![
            header_model(&frames, schema(0, 1), limits)?,
            header_model(&frames, schema(4, 2), limits)?,
        ],
        CHECKPOINT_LIMIT,
    )?)
}

fn roundtrip_description(
    plan: &RecordAssemblyPlan,
    limits: RecordLimits,
) -> TestResult<RecordAssemblyPlanDescription> {
    let desc = plan.checkpoint_description(limits, CHECKPOINT_LIMIT)?;
    Ok(serde_json::from_slice(&serde_json::to_vec(&desc)?)?)
}

// Change one existing fixture field without silently creating a different description
fn set_field(
    value: &mut serde_json::Value,
    pointer: &str,
    replacement: serde_json::Value,
) -> TestResult {
    *value
        .pointer_mut(pointer)
        .ok_or_else(|| format!("checkpoint fixture field {pointer} is missing"))? = replacement;
    Ok(())
}

#[test]
fn checkpoint_header_validation_enforces_frozen_inputs_and_work_budget() -> TestResult {
    let saved = roundtrip_description(&compiled_plan()?, RecordLimits::default())?;
    let valid = [frame(0, 0, b'x'), frame(1, 0, b'y')];
    let valid_refs: Vec<_> = valid.iter().map(Vec::as_slice).collect();
    saved.validate_inputs(&valid_refs, &mut |_| Ok(()))?;

    // Exhausted work stops validation immediately
    let mut work = 0_usize;
    let mut fail_work = |bytes| {
        if bytes > 0 {
            return Err(RecordError::WorkLimitExceeded {
                limit: 0,
                consumed: work,
                requested: bytes,
            });
        }
        work += bytes;
        Ok(())
    };
    assert!(matches!(
        saved.validate_inputs(&valid_refs, &mut fail_work),
        Err(RecordError::WorkLimitExceeded { .. })
    ));

    // Changed header, missing input, and changed length are rejected
    let bad_hdr = [frame(7, 0, b'x'), frame(1, 0, b'y')];
    let bad_len = [frame(0, 0, b'x'), vec![b'A']];
    for bad in [
        bad_hdr.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        valid_refs.get(..1).ok_or("first")?.to_vec(),
        bad_len.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    ] {
        assert!(saved.validate_inputs(&bad, &mut |_| Ok(())).is_err());
    }
    Ok(())
}

#[test]
fn checkpoint_reconstruction_propagates_cancellation_and_rebuilds_layouts() -> TestResult {
    let plan = compiled_plan()?;
    let limits = RecordLimits::default();
    let desc = plan.checkpoint_description(limits, CHECKPOINT_LIMIT)?;
    let encoded = serde_json::to_value(&desc)?;
    assert_eq!(
        encoded
            .get("inputs")
            .and_then(serde_json::Value::as_array)
            .ok_or("missing inputs")?
            .len(),
        2
    );
    let saved: RecordAssemblyPlanDescription = serde_json::from_slice(&serde_json::to_vec(&desc)?)?;

    // Cancellation stops restoration after charging initial work
    let job = l2_workbench::job::Job::new("cancel header reconstruction");
    let (mut checks, mut charged) = (0_usize, 0_usize);
    let mut cancel_ctrl = |bytes: usize| {
        checks += 1;
        if checks == 4 {
            job.request_cancel();
        }
        if job.is_cancelled() {
            return Err(RecordError::Cancelled);
        }
        charged += bytes;
        Ok(())
    };
    assert!(matches!(
        saved.restore(limits, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut cancel_ctrl),
        Err(RecordError::Cancelled)
    ));
    assert!(job.is_cancelled() && checks >= 4 && charged > 0);

    // Full restore preserves stats, layout reuse, and header mismatch detection
    let mut verified_bytes = 0_usize;
    let restored = saved.restore(limits, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |b| {
        verified_bytes += b;
        Ok(())
    })?;
    assert!(verified_bytes > 0);
    assert_compiled_layout_plan(&restored);
    assert_eq!(restored.stats(), plan.stats());
    assert_current_payloads_reuse_layout(&restored)?;
    let altered_frames = [frame(3, 0, b'n'), frame(1, 0, b'w')];
    assert_ne!(
        restored.bind(&to_inputs(&altered_frames))?.model_status(0),
        Some(RecordAssemblyModelStatus::Ready)
    );
    Ok(())
}

#[test]
fn checkpoint_rejects_incompatible_versions_limits_headers_and_workspace_caps() -> TestResult {
    let plan = compiled_plan()?;
    let limits = RecordLimits::default();
    let original = serde_json::to_value(plan.checkpoint_description(limits, CHECKPOINT_LIMIT)?)?;

    // Mutated version and mutated header length byte rejected
    for (ptr, val) in [("/version", json!(99)), ("/inputs/0/header/3", json!(255))] {
        let mut mutated = original.clone();
        set_field(&mut mutated, ptr, val)?;
        let saved: RecordAssemblyPlanDescription = serde_json::from_value(mutated)?;
        assert!(
            saved
                .restore(limits, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |_| Ok(()))
                .is_err()
        );
    }

    // Tighter restore limits, zero description limit, and 1-byte workspace/plan caps rejected
    let saved: RecordAssemblyPlanDescription = serde_json::from_value(original)?;
    let mut tighter = limits;
    tighter.max_records -= 1;
    assert!(
        saved
            .restore(tighter, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |_| Ok(()))
            .is_err()
    );
    assert!(plan.checkpoint_description(limits, 0).is_err());
    for (desc_cap, plan_cap) in [(1, CHECKPOINT_LIMIT), (CHECKPOINT_LIMIT, 1)] {
        assert!(
            saved
                .restore(limits, desc_cap, plan_cap, &mut |_| Ok(()))
                .is_err()
        );
    }

    // Compilation and reconstruction share one workspace limit
    let frames = vec![frame(0, 0, b'x'), frame(1, 0, b'y')];
    let (mut lower, mut upper) = (0_usize, CHECKPOINT_LIMIT);
    while upper - lower > 1 {
        let mid = lower + (upper - lower) / 2;
        let models = vec![
            header_model(&frames, schema(0, 1), limits)?,
            header_model(&frames, schema(4, 2), limits)?,
        ];
        if RecordAssemblyPlan::compile_header_models(models, mid).is_ok() {
            upper = mid;
        } else {
            lower = mid;
        }
    }
    let Err(RecordError::PlanTooLarge { bytes, maximum }) =
        saved.restore(limits, CHECKPOINT_LIMIT, upper, &mut |_| Ok(()))
    else {
        return Err("expected combined workspace limit to reject restoration".into());
    };
    assert_eq!(maximum, upper);
    assert!(bytes > maximum);
    Ok(())
}

#[test]
fn checkpoint_reconstructs_large_logical_record_without_materializing_body() -> TestResult {
    let original_limits = RecordLimits::default();
    let mut encoded = serde_json::to_value(
        compiled_plan()?.checkpoint_description(original_limits, CHECKPOINT_LIMIT)?,
    )?;
    let logical_len = 1024_usize * 1024 * 1024;
    let limits = RecordLimits {
        max_input_bytes: logical_len,
        max_output_bytes: logical_len,
        ..original_limits
    };
    let lim_json = serde_json::to_value(limits)?;
    set_field(&mut encoded, "/limits", lim_json.clone())?;
    let models = encoded
        .get_mut("models")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing models")?;
    models.truncate(1);
    let model = models.first_mut().ok_or("missing model")?;
    for (ptr, val) in [
        ("/limits", lim_json),
        ("/schema/length/offset", json!(2)),
        ("/schema/length/width", json!(8)),
        ("/schema/data_offset", json!(10)),
    ] {
        set_field(model, ptr, val)?;
    }
    model
        .get_mut("inputs")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing model inputs")?
        .truncate(1);
    set_field(model, "/inputs/0/header_length", json!(10))?;

    let inputs = encoded
        .get_mut("inputs")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing inputs")?;
    inputs.truncate(1);
    let input = inputs.first_mut().ok_or("missing input")?;
    set_field(input, "/input_length", json!(logical_len))?;
    let mut header = vec![b'A', 0];
    header.extend_from_slice(&u64::try_from(logical_len - 10)?.to_be_bytes());
    set_field(input, "/header", json!(header))?;

    let saved: RecordAssemblyPlanDescription = serde_json::from_value(encoded)?;
    let restored = saved.restore(limits, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |_| Ok(()))?;
    assert_eq!((restored.model_count(), restored.layout_count()), (1, 1));
    assert!(restored.retained_bytes() < 64 * 1024);
    Ok(())
}

#[test]
fn checkpoint_restores_per_model_limits_and_exact_receipts() -> TestResult {
    let policy = RecordLimits::default();
    let limited = RecordLimits {
        max_issue_examples: 1,
        ..policy
    };
    let mut layout = schema(0, 1);
    layout.terminal_sequence = Some(5);
    let frames: Vec<_> = [0, 0, 2, 2, 4]
        .into_iter()
        .map(|s| frame(s, 0, b'x'))
        .collect();
    let plan = RecordAssemblyPlan::compile_header_models(
        vec![
            header_model(&frames, layout.clone(), limited)?,
            header_model(&frames, layout, policy)?,
        ],
        CHECKPOINT_LIMIT,
    )?;
    assert!(
        plan.checkpoint_description(limited, CHECKPOINT_LIMIT)
            .is_err()
    );

    let desc = plan.checkpoint_description(policy, CHECKPOINT_LIMIT)?;
    let mut beyond = serde_json::to_value(&desc)?;
    set_field(
        &mut beyond,
        "/models/0/limits/max_issue_examples",
        json!(policy.max_issue_examples + 1),
    )?;
    let invalid: RecordAssemblyPlanDescription = serde_json::from_value(beyond)?;
    assert!(
        invalid
            .restore(policy, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |_| Ok(()))
            .is_err()
    );

    let saved: RecordAssemblyPlanDescription = serde_json::from_slice(&serde_json::to_vec(&desc)?)?;
    let restored = saved.restore(policy, CHECKPOINT_LIMIT, CHECKPOINT_LIMIT, &mut |_| Ok(()))?;
    assert_eq!(plan.stats(), restored.stats());
    let inputs = to_inputs(&frames);
    let (mut orig, mut resumed) = (plan.bind(&inputs)?, restored.bind(&inputs)?);
    let (ol, rl) = (
        orig.layout_id(0, 0).ok_or("ol")?,
        resumed.layout_id(0, 0).ok_or("rl")?,
    );
    assert_eq!(
        orig.materialize(ol)?.bytes(),
        resumed.materialize(rl)?.bytes()
    );
    for m in [0, 1] {
        assert_eq!(orig.group_receipt(m, 0)?, resumed.group_receipt(m, 0)?);
    }
    let (r0, r1) = (resumed.group_receipt(0, 0)?, resumed.group_receipt(1, 0)?);
    assert_eq!(
        (r0.duplicate_sequences, r0.omitted_duplicate_sequences),
        (vec![0], 1)
    );
    assert_eq!(
        (r1.duplicate_sequences, r1.omitted_duplicate_sequences),
        (vec![0, 2], 0)
    );
    Ok(())
}
