use l2_workbench::protocol::{
    BoundRecordAssemblyPlan, ByteField, ByteOrder, HeaderParseTemplate, IntegerField,
    RecordAssemblyHeaderModel, RecordAssemblyModelStatus, RecordAssemblyPlan, RecordCount,
    RecordError, RecordGroupReceipt, RecordInput, RecordLengthMeaning, RecordLimits, RecordSchema,
};
use std::error::Error;

#[path = "assembly_plan_fuzz.rs"]
mod bounded_fuzz;

#[path = "assembly_plan/checkpoint.rs"]
mod checkpoint;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn schema(identifier_offset: usize, sequence_offset: usize) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::Exact { records: 1 },
        identifier: ByteField {
            offset: identifier_offset,
            width: 1,
        },
        sequence: IntegerField {
            offset: sequence_offset,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 3,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 5,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: Some(1),
    }
}

fn frame(sequence_a: u8, sequence_b: u8, payload: u8) -> Vec<u8> {
    vec![b'A', sequence_a, sequence_b, 1, b'B', payload]
}

fn to_inputs(frames: &[Vec<u8>]) -> Vec<RecordInput<'_>> {
    frames.iter().map(|b| RecordInput::new(b)).collect()
}

fn header_templates_for_indices(
    frames: &[Vec<u8>],
    indices: &[usize],
    schema: &RecordSchema,
    limits: RecordLimits,
    header_end: usize,
) -> TestResult<Vec<(usize, HeaderParseTemplate)>> {
    if frames.len() != indices.len() {
        return Err("test frame and cohort index counts differ".into());
    }
    let mut templates = Vec::new();
    templates.try_reserve_exact(frames.len())?;
    for (&idx, bytes) in indices.iter().zip(frames) {
        let input = RecordInput::new(bytes);
        let template = input
            .parse(schema, limits)?
            .header_only_template(&input, header_end, limits)?
            .ok_or("record report did not produce a header template")?;
        templates.push((idx, template));
    }
    Ok(templates)
}

fn header_templates(
    frames: &[Vec<u8>],
    schema: &RecordSchema,
    limits: RecordLimits,
) -> TestResult<Vec<(usize, HeaderParseTemplate)>> {
    let indices: Vec<_> = (0..frames.len()).collect();
    header_templates_for_indices(frames, &indices, schema, limits, 5)
}

fn header_model(
    frames: &[Vec<u8>],
    schema: RecordSchema,
    limits: RecordLimits,
) -> TestResult<RecordAssemblyHeaderModel> {
    let templates = header_templates(frames, &schema, limits)?;
    Ok(RecordAssemblyHeaderModel::new(schema, limits, templates))
}

fn header_model_for_indices(
    frames: &[Vec<u8>],
    indices: &[usize],
    schema: RecordSchema,
    limits: RecordLimits,
) -> TestResult<RecordAssemblyHeaderModel> {
    let templates = header_templates_for_indices(frames, indices, &schema, limits, 5)?;
    Ok(RecordAssemblyHeaderModel::new(schema, limits, templates))
}

fn two_identifier_frames() -> [Vec<u8>; 2] {
    [frame(0, 0, b'x'), vec![b'B', 1, 0, 1, b'B', b'y']]
}

fn repeated_models(
    frames: &[Vec<u8>],
    count: usize,
    max_retained: usize,
) -> TestResult<RecordAssemblyPlan> {
    let limits = RecordLimits::default();
    let mut models = Vec::new();
    models.try_reserve_exact(count)?;
    for _ in 0..count {
        models.push(header_model(frames, schema(0, 1), limits)?);
    }
    Ok(RecordAssemblyPlan::compile_header_models(
        models,
        max_retained,
    )?)
}

fn min_compile_budget(frames: &[Vec<u8>], base_retained: usize) -> usize {
    let (mut lower, mut upper) = (0_usize, base_retained.saturating_add(64 * 1024));
    while lower < upper {
        let mid = lower + (upper - lower) / 2;
        if repeated_models(frames, 1, mid).is_ok() {
            upper = mid;
        } else {
            lower = mid.saturating_add(1);
        }
    }
    lower
}

fn assert_plan_too_large(result: TestResult<RecordAssemblyPlan>, expected_max: usize) {
    assert!(matches!(
        result,
        Err(error) if matches!(
            error.downcast_ref::<RecordError>(),
            Some(RecordError::PlanTooLarge { maximum, .. }) if *maximum == expected_max
        )
    ));
}

fn record_sequences(receipt: &RecordGroupReceipt) -> Vec<u64> {
    receipt.parts.iter().map(|p| p.sequence).collect()
}

fn assert_compiled_layout_plan(plan: &RecordAssemblyPlan) {
    assert_eq!((plan.model_count(), plan.layout_count()), (2, 1));
    assert_eq!(plan.stats().layout_reuses, 1);
    assert_eq!(plan.model_schema(0), Some(&schema(0, 1)));
    assert_eq!(plan.model_schema(1), Some(&schema(4, 2)));
    assert!(plan.retained_bytes() > 0);
}

fn assert_current_payloads_reuse_layout(plan: &RecordAssemblyPlan) -> TestResult {
    let current = [frame(0, 0, b'n'), frame(1, 0, b'w')];
    let inputs = to_inputs(&current);
    let mut bound = plan.bind(&inputs)?;
    for m in [0, 1] {
        assert_eq!(
            bound.model_status(m),
            Some(RecordAssemblyModelStatus::Ready)
        );
        assert_eq!(bound.model_group_count(m), Some(1));
    }
    let l0 = bound.layout_id(0, 0).ok_or("first layout")?;
    let l1 = bound.layout_id(1, 0).ok_or("second layout")?;
    assert_eq!(l0, l1);
    assert_eq!(bound.layout_output_length(l0), Some(2));
    assert!(bound.group_receipt(0, 0).is_err());

    let mat = bound.materialize(l0)?;
    assert_eq!(mat.bytes(), b"nw");
    assert_eq!(mat.sha256(), l2_workbench::sha256(b"nw"));
    let st = bound.stats();
    assert_eq!(st.materialized_layouts, 1);
    assert_eq!((st.materialized_bytes, st.hashed_bytes), (2, 2));
    assert_eq!((st.shared_input_checks, st.model_input_checks), (2, 0));
    assert_eq!(
        (st.layout_membership_checks, st.prefix_bytes_checked),
        (0, 10)
    );
    drop(mat);
    assert_distinct_model_receipts(&bound)
}

fn assert_distinct_model_receipts(bound: &BoundRecordAssemblyPlan<'_, '_>) -> TestResult {
    let r0 = bound.group_receipt(0, 0)?;
    let r1 = bound.group_receipt(1, 0)?;
    assert_eq!(
        (r0.identifier.as_slice(), r1.identifier.as_slice()),
        (b"A".as_slice(), b"B".as_slice())
    );
    assert_eq!(
        (record_sequences(&r0), record_sequences(&r1)),
        (vec![0, 1], vec![0, 0])
    );
    assert!(r0.complete && !r1.complete);
    assert_eq!(
        (
            r1.duplicate_sequences,
            r1.missing_sequence_count,
            r1.missing_sequences
        ),
        (vec![0], 1, vec![1])
    );
    assert_eq!(
        (r0.output_sha256, r0.output_length),
        (r1.output_sha256, r1.output_length)
    );
    Ok(())
}

#[test]
fn compiled_layout_reuses_bytes_and_preserves_model_sequence_evidence() -> TestResult {
    let limits = RecordLimits::default();
    let frames = vec![frame(0, 0, b'x'), frame(1, 0, b'y')];
    let plan = RecordAssemblyPlan::compile_header_models(
        vec![
            header_model(&frames, schema(0, 1), limits)?,
            header_model(&frames, schema(4, 2), limits)?,
        ],
        usize::MAX,
    )?;
    assert_compiled_layout_plan(&plan);
    assert_current_payloads_reuse_layout(&plan)
}

#[test]
fn compiled_header_plan_rejects_mismatched_headers_lengths_limits_and_conflicts() -> TestResult {
    let limits = RecordLimits::default();
    let original = vec![frame(0, 0, b'x')];
    let plan = RecordAssemblyPlan::compile_header_models(
        vec![header_model(&original, schema(0, 1), limits)?],
        usize::MAX,
    )?;

    // Changed header byte & changed input length
    let mut bad_hdr = frame(0, 0, b'n');
    *bad_hdr.first_mut().ok_or("hdr byte")? = b'Z';
    assert!(matches!(
        plan.bind(&[RecordInput::new(&bad_hdr)])?.model_status(0),
        Some(RecordAssemblyModelStatus::PreservedHeaderMismatch { input_index: 0, .. })
    ));
    let mut bad_len = frame(0, 0, b'n');
    bad_len.push(b'!');
    assert!(matches!(
        plan.bind(&[RecordInput::new(&bad_len)])?.model_status(0),
        Some(RecordAssemblyModelStatus::InputLengthMismatch { input_index: 0, .. })
    ));

    // Limits differing from prepared template & aggregate output limit
    let templates = header_templates(&original, &schema(0, 1), limits)?;
    let changed = RecordLimits {
        max_issue_examples: limits.max_issue_examples.saturating_sub(1),
        ..limits
    };
    let bad_model = RecordAssemblyHeaderModel::new(schema(0, 1), changed, templates);
    assert!(RecordAssemblyPlan::compile_header_models(vec![bad_model], usize::MAX).is_err());

    let out_lim = RecordLimits {
        max_output_bytes: 1,
        ..limits
    };
    let two = vec![frame(0, 0, b'x'), frame(1, 0, b'y')];
    assert!(
        RecordAssemblyPlan::compile_header_models(
            vec![header_model(&two, schema(0, 1), out_lim)?],
            usize::MAX
        )
        .is_err()
    );

    // Conflicting template expectations (prefix and length) for same global input
    let mut diff_pref = frame(0, 0, b'y');
    *diff_pref.first_mut().ok_or("pref")? = b'Z';
    let mut diff_len = frame(0, 0, b'x');
    *diff_len.get_mut(3).ok_or("len")? = 2;
    diff_len.push(b'y');
    for conflicting in [diff_pref, diff_len] {
        let m0 = header_model_for_indices(&original, &[0], schema(0, 1), limits)?;
        let m1 = header_model_for_indices(&[conflicting], &[0], schema(0, 1), limits)?;
        assert!(RecordAssemblyPlan::compile_header_models(vec![m0, m1], usize::MAX).is_err());
    }
    Ok(())
}

#[test]
fn changed_byte_only_rejects_models_preserving_that_byte() -> TestResult {
    let limits = RecordLimits::default();
    let f0 = frame(0, 0, b'x');
    let f1 = frame(0, 0, b'y');
    let short_model = header_model(&[f0.clone(), f1.clone()], schema(0, 1), limits)?;
    let long_templates =
        header_templates_for_indices(&[f1, f0], &[1, 0], &schema(0, 1), limits, 6)?;
    let long_model = RecordAssemblyHeaderModel::new(schema(0, 1), limits, long_templates);
    let plan =
        RecordAssemblyPlan::compile_header_models(vec![short_model, long_model], usize::MAX)?;
    assert_eq!(plan.layout_count(), 2);

    let changed = [frame(0, 0, b'n'), frame(0, 0, b'w')];
    let inputs = to_inputs(&changed);
    let mut bound = plan.bind(&inputs)?;
    assert_eq!(
        bound.model_status(0),
        Some(RecordAssemblyModelStatus::Ready)
    );
    assert_eq!(
        bound.model_status(1),
        Some(RecordAssemblyModelStatus::PreservedHeaderMismatch { input_index: 1 })
    );
    assert_eq!(
        (bound.model_group_count(0), bound.model_group_count(1)),
        (Some(1), None)
    );
    assert_eq!(bound.layout_id(1, 0), None);
    let st = bound.stats();
    assert_eq!(
        (
            st.shared_input_checks,
            st.model_input_checks,
            st.layout_membership_checks
        ),
        (2, 3, 1)
    );
    let ready = bound.layout_id(0, 0).ok_or("ready layout")?;
    assert_eq!(bound.layout_output_length(ready), Some(2));
    assert_eq!(bound.materialize(ready)?.bytes(), b"nw");
    Ok(())
}

#[test]
fn global_cohort_controls_and_local_receipt_order_are_preserved() -> TestResult {
    // 1. Per-model input limit excludes unselected global control inputs
    let f0 = frame(0, 0, b'x');
    let f1 = frame(1, 0, b'y');
    let lim = RecordLimits {
        max_input_bytes: 12,
        ..RecordLimits::default()
    };
    let model = header_model_for_indices(&[f0.clone(), f1.clone()], &[1, 3], schema(0, 1), lim)?;
    let plan = RecordAssemblyPlan::compile_header_models(vec![model], usize::MAX)?;
    let (ca, cb, cc) = ([0; 20], [0; 21], [0; 22]);
    let inputs = [
        RecordInput::new(&ca),
        RecordInput::new(&f0),
        RecordInput::new(&cb),
        RecordInput::new(&f1),
        RecordInput::new(&cc),
    ];
    let mut bound = plan.bind(&inputs)?;
    assert_eq!(
        bound.model_status(0),
        Some(RecordAssemblyModelStatus::Ready)
    );
    let st = bound.stats();
    assert_eq!(
        (
            st.prefix_bytes_checked,
            st.shared_input_checks,
            st.model_input_checks
        ),
        (10, 2, 0)
    );
    let layout = bound.layout_id(0, 0).ok_or("layout")?;
    assert_eq!(bound.materialize(layout)?.bytes(), b"xy");
    let idxs: Vec<_> = bound
        .group_receipt(0, 0)?
        .parts
        .iter()
        .map(|p| p.input_index)
        .collect();
    assert_eq!(idxs, [0, 1]);

    // 2. Physical layout uses global inputs while receipts keep local order
    let s0 = frame(0, 0, b'x');
    let s1 = frame(0, 0, b'y');
    let sel = [s0.clone(), s1.clone()];
    let dlim = RecordLimits::default();
    let m0 = header_model_for_indices(&sel, &[1, 3], schema(0, 1), dlim)?;
    let m1 = header_model_for_indices(&sel, &[3, 1], schema(0, 1), dlim)?;
    let plan = RecordAssemblyPlan::compile_header_models(vec![m0, m1], usize::MAX)?;
    assert_eq!(
        (
            plan.model_input_global_index(0, 0),
            plan.model_input_global_index(0, 1),
            plan.model_input_global_index(1, 0),
            plan.model_input_global_index(1, 1)
        ),
        (Some(1), Some(3), Some(3), Some(1))
    );
    let (p0, p1) = ([0; 2], [0; 3]);
    let inputs = [
        RecordInput::new(&p0),
        RecordInput::new(&s0),
        RecordInput::new(&p1),
        RecordInput::new(&s1),
    ];
    let mut bound = plan.bind(&inputs)?;
    let (l0, l1) = (
        bound.layout_id(0, 0).ok_or("l0")?,
        bound.layout_id(1, 0).ok_or("l1")?,
    );
    assert_ne!(l0, l1);
    assert_eq!(bound.materialize(l0)?.bytes(), b"xy");
    assert_eq!(bound.materialize(l1)?.bytes(), b"yx");
    for m in [0, 1] {
        let local: Vec<_> = bound
            .group_receipt(m, 0)?
            .parts
            .iter()
            .map(|p| p.input_index)
            .collect();
        assert_eq!(local, [0, 1]);
    }
    Ok(())
}

#[test]
fn retention_bounds_lookup_workspace_and_diagnostic_allowances() -> TestResult {
    let frames = two_identifier_frames();
    let one_retained = repeated_models(&frames, 1, usize::MAX)?.retained_bytes();
    let two_retained = repeated_models(&frames, 2, usize::MAX)?.retained_bytes();
    let min_one = min_compile_budget(&frames, one_retained);

    // Exact bound succeeds; one byte less or adding a second model rejects
    assert_eq!(
        repeated_models(&frames, 1, min_one)?.retained_bytes(),
        one_retained
    );
    assert_plan_too_large(
        repeated_models(&frames, 1, min_one.saturating_sub(1)),
        min_one.saturating_sub(1),
    );
    assert_plan_too_large(repeated_models(&frames, 2, min_one), min_one);

    // Prior shared lookup workspace is counted for the next model
    let extra = two_retained.saturating_sub(one_retained);
    let max_two = min_one.saturating_add(extra);
    assert_plan_too_large(repeated_models(&frames, 2, max_two), max_two);

    // Large diagnostics stop before exceeding construction allowance
    let limits = RecordLimits {
        max_issue_examples: 4_096,
        max_report_bytes: 1_000_000,
        ..RecordLimits::default()
    };
    let diag_frames: Vec<_> = (0..120).map(|s| frame(s, 0, b'x')).collect();
    let diag_schema = RecordSchema {
        terminal_sequence: Some(5_000),
        ..schema(0, 1)
    };
    let final_bytes = RecordAssemblyPlan::compile_header_models(
        vec![header_model(&diag_frames, diag_schema.clone(), limits)?],
        usize::MAX,
    )?
    .retained_bytes();
    let model = header_model(&diag_frames, diag_schema, limits)?;
    let max_bytes = final_bytes.saturating_sub(10_000);
    let err = RecordAssemblyPlan::compile_header_models(vec![model], max_bytes)
        .err()
        .ok_or("large diagnostic plan unexpectedly fit")?;
    let RecordError::PlanTooLarge { bytes, maximum } = err else {
        return Err("expected PlanTooLarge".into());
    };
    assert_eq!(maximum, max_bytes);
    assert!(bytes > final_bytes);
    Ok(())
}

#[test]
fn bounded_generated_inputs_preserve_compiled_plan_semantics() {
    let empty: [u8; 0] = [];
    let zeros = [0; 64];
    let high = [u8::MAX; 64];
    let asc: Vec<_> = (0_u8..64).collect();
    for input in [empty.as_slice(), &zeros, &high, &asc] {
        assert_eq!(
            bounded_fuzz::exercise(input),
            Ok(()),
            "bounded property failed for input {input:?}"
        );
    }
}
