use super::*;

#[test]
fn a_scan_one_unit_below_its_safe_bound_is_rejected_before_enumeration() -> TestResult<()> {
    let mut visited = 0_usize;

    let admission = preflight_scan(17, 16, || {
        visited += 1;
        Ok(((), 17))
    })?;

    assert!(matches!(
        admission,
        ScanAdmission::Exhausted { requested: 17 }
    ));
    assert_eq!(visited, 0);
    Ok(())
}

#[test]
fn a_scan_at_its_safe_bound_is_admitted_and_reports_actual_work() -> TestResult<()> {
    let mut visited = 0_usize;

    let admission = preflight_scan(17, 17, || {
        visited += 1;
        Ok(("scan result", 17))
    })?;

    assert_eq!(visited, 1);
    assert!(matches!(
        admission,
        ScanAdmission::Scanned {
            value: "scan result",
            work: 17
        }
    ));
    Ok(())
}

#[test]
fn a_scan_charges_measured_work_when_it_uses_less_than_its_reservation() -> TestResult<()> {
    let admission = preflight_scan(17, 17, || Ok(((), 11)))?;

    assert!(matches!(admission, ScanAdmission::Scanned { work: 11, .. }));
    Ok(())
}

#[test]
fn a_scan_that_exceeds_its_preflight_bound_is_an_invalid_policy() {
    let result = preflight_scan(17, 17, || Ok(((), 18)));

    assert!(matches!(
        result,
        Err(RecoveryExecutionError::InvalidPolicy(_))
    ));
}

#[test]
fn scan_bound_arithmetic_overflow_is_an_invalid_policy() {
    let shape = CaseScanShape {
        nodes: usize::MAX,
        edges: 0,
        blobs: 0,
        sources: 0,
        details_bytes: 0,
        blob_bytes: 0,
        source_ranges: 0,
    };

    assert!(matches!(
        shape.framing_bound(),
        Err(RecoveryExecutionError::InvalidPolicy(_))
    ));
}

#[test]
fn case_scan_bounds_use_constant_time_case_usage_and_cover_their_formula() -> TestResult<()> {
    let mut case = Case::new();
    let blob_id = case.add_blob(b"record bytes")?;
    let first = case.add_node(
        "custom_protocol_frame",
        Some(&blob_id),
        Vec::new(),
        json!({"padding":"x"}),
    )?;
    case.add_edge(Edge {
        from: first,
        to: first,
        relation: "derived_from".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "retained provenance".to_owned(),
    })?;

    let shape = CaseScanShape::from_case(&case);
    let bounds = case_scan_work_bounds(&case)?;
    let usage = case.resource_usage();
    let framed_expected = 2 * usage.details_bytes
        + case.nodes().len() * (64 + std::mem::size_of::<u64>())
        + usage.source_ranges * (CONTENT_ID_BYTES + 4 * std::mem::size_of::<u64>())
        + case.edge_count()
            * (l2_workbench::evidence::MAX_RELATION_BYTES
                + l2_workbench::evidence::MAX_REASON_BYTES
                + 3 * std::mem::size_of::<u64>())
        + case.blobs().len() * (CONTENT_ID_BYTES + std::mem::size_of::<usize>());
    let record_expected = 2 * usage.details_bytes
        + case.nodes().len() * (64 + CONTENT_ID_BYTES + std::mem::size_of::<u64>())
        + usage.source_ranges * (64 + 2 * CONTENT_ID_BYTES)
        + case.blobs().len() * CONTENT_ID_BYTES
        + usage.blob_bytes
        + case.sources().len() * CONTENT_ID_BYTES
        + case.edge_count()
            * (l2_workbench::evidence::MAX_RELATION_BYTES
                + l2_workbench::evidence::MAX_REASON_BYTES
                + 17);

    assert_eq!(bounds.framing, shape.framing_bound()?);
    assert_eq!(bounds.record, shape.record_bound()?);
    assert_eq!(bounds.framing, framed_expected);
    assert_eq!(bounds.record, record_expected);
    Ok(())
}

#[test]
fn safe_bounds_cover_the_actual_framing_and_record_case_scan_work() -> TestResult<()> {
    let mut case = Case::new();
    let blob_id = case.add_blob(b"scan bound evidence")?;
    let node = case.add_node(
        "custom_protocol_frame",
        Some(&blob_id),
        Vec::new(),
        json!({"padding":"evidence details"}),
    )?;
    case.add_edge(Edge {
        from: node,
        to: node,
        relation: "derived_from".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "retained provenance".to_owned(),
    })?;

    let bounds = case_scan_work_bounds(&case)?;
    let framing =
        super::super::super::framing_discovery::collect_plan(&case, ProtocolLimits::default())?;
    let record = super::super::super::record_discovery::collect_plan(
        &case,
        RecordSchemaProposalLimits::default(),
    )?;

    assert!(bounds.framing >= super::super::super::framing_discovery::scan_work(&framing));
    assert!(bounds.record >= super::super::super::record_discovery::scan_work(&record));
    Ok(())
}

#[test]
fn retained_case_index_charges_initial_and_appended_entries_once() -> TestResult<()> {
    let mut case = Case::new();
    case.add_bytes_node("imported_source", b"root bytes", Vec::new(), json!({}))?;
    let initial_bound = case_index_scan_bound(&case)?;
    let mut index = super::super::super::CaseIndex::new(&case)?;
    let initial_charge = index.scan_ledger.charged();
    assert!(initial_charge > 0);
    assert!(initial_charge <= initial_bound);

    index.refresh(&case)?;
    assert_eq!(index.scan_ledger.charged(), initial_charge);

    let appended_kind = "unrelated_evidence";
    case.add_node(appended_kind, None, Vec::new(), json!({}))?;
    let suffix_bound = case_index_suffix_scan_bound(1, 0, &case)?;
    index.refresh(&case)?;
    let appended_charge = index
        .scan_ledger
        .charged()
        .checked_sub(initial_charge)
        .ok_or("index charge must be monotonic")?;
    assert_eq!(
        appended_charge,
        std::mem::size_of::<u64>() + std::mem::size_of::<usize>() + appended_kind.len()
    );
    assert!(appended_charge <= suffix_bound);

    let charged = index.scan_ledger.charged();
    index.refresh(&case)?;
    assert_eq!(index.scan_ledger.charged(), charged);
    Ok(())
}

#[test]
fn retained_case_index_charges_contextual_view_key_bytes_within_both_bounds() -> TestResult<()> {
    let mut case = Case::new();
    let input_node = case.add_bytes_node("source", b"input", Vec::new(), json!({}))?;
    let output_node = case.add_bytes_node("decoding_output", b"output", Vec::new(), json!({}))?;
    let receipt_node = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    let other_receipt_node = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    let output_blob_id = case
        .nodes()
        .iter()
        .find(|node| node.id == output_node)
        .and_then(|node| node.blob.clone())
        .ok_or("output node must retain its blob")?;
    let first_view = case.add_bytes_node(
        "decoding_output",
        b"output",
        Vec::new(),
        json!({
            "shared_transform_receipt":receipt_node,
            "source_input_node":input_node
        }),
    )?;
    let first_key =
        super::super::super::contextual_view_key(&output_blob_id, receipt_node, input_node)?;
    let initial_bound = case_index_scan_bound(&case)?;
    let mut index = super::super::super::CaseIndex::new(&case)?;
    assert_eq!(
        index.contextual_decoding_views.get(&first_key)?,
        Some(first_view)
    );
    assert!(index.scan_ledger.charged() <= initial_bound);

    let second_view = case.add_bytes_node(
        "decoding_output",
        b"output",
        Vec::new(),
        json!({
            "shared_transform_receipt":other_receipt_node,
            "source_input_node":input_node
        }),
    )?;
    let suffix_bound =
        case_index_suffix_scan_bound(case.nodes().len() - 1, case.edge_count(), &case)?;
    let previous_charge = index.scan_ledger.charged();
    index.refresh(&case)?;
    let appended_charge = index
        .scan_ledger
        .charged()
        .checked_sub(previous_charge)
        .ok_or("contextual-view index charge must be monotonic")?;
    let expected_charge = std::mem::size_of::<u64>()
        + std::mem::size_of::<usize>()
        + "decoding_output".len()
        + output_blob_id.len()
        + output_blob_id.len()
        + 2 * std::mem::size_of::<u64>();

    assert_eq!(appended_charge, expected_charge);
    assert!(appended_charge <= suffix_bound);
    assert_eq!(
        index
            .contextual_decoding_views
            .get(&super::super::super::contextual_view_key(
                &output_blob_id,
                other_receipt_node,
                input_node,
            )?)?,
        Some(second_view)
    );
    Ok(())
}

#[test]
fn retained_case_index_charges_validated_range_reverse_entries_within_all_bounds() -> TestResult<()>
{
    let mut case = Case::new();
    let first_input = case.add_bytes_node("source", b"first input", Vec::new(), json!({}))?;
    let second_input = case.add_bytes_node("source", b"second input", Vec::new(), json!({}))?;
    let validation = case.add_node("artifact_validation", None, Vec::new(), json!({}))?;
    let previous_nodes = case.nodes().len();
    let previous_edges = case.edge_count();
    let empty_edge_bound = case_index_scan_bound(&case)?;
    let mut index = super::super::super::CaseIndex::new(&case)?;
    let previous_charge = index.scan_ledger.charged();

    for exact_input in [second_input, first_input] {
        case.add_edge(Edge {
            from: exact_input,
            to: validation,
            relation: "validated_range".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "exact bytes passed structural validation".to_owned(),
        })?;
    }

    let per_edge_bound = MAX_RELATION_BYTES
        + MAX_REASON_BYTES
        + 17
        + MAX_NODE_KIND_BYTES
        + INDEX_VALIDATED_RANGE_KEY_VALUE_BYTES;
    let expected_suffix_bound = 2 * per_edge_bound;
    let initial_bound = case_index_scan_bound(&case)?;
    let suffix_bound = case_index_suffix_scan_bound(previous_nodes, previous_edges, &case)?;
    assert_eq!(initial_bound - empty_edge_bound, expected_suffix_bound);
    assert_eq!(suffix_bound, expected_suffix_bound);

    index.refresh(&case)?;
    let appended_charge = index
        .scan_ledger
        .charged()
        .checked_sub(previous_charge)
        .ok_or("validated-range index charge must be monotonic")?;
    let expected_appended_charge = 2
        * ("validated_range".len() + "exact bytes passed structural validation".len() + 17)
        + 3 * std::mem::size_of::<u64>();
    assert_eq!(appended_charge, expected_appended_charge);
    assert!(appended_charge <= suffix_bound);

    let indexed_inputs = index.validated_range_inputs(validation, 0, 0)?;
    assert_eq!(indexed_inputs, vec![first_input, second_input]);

    let fully_indexed = super::super::super::CaseIndex::new(&case)?;
    assert!(fully_indexed.scan_ledger.charged() <= case_index_scan_bound(&case)?);
    assert_eq!(
        fully_indexed.scan_ledger.maximum(),
        case_index_work_limit()?
    );

    let node_visit = MAX_NODE_KIND_BYTES
        + 2 * CONTENT_ID_BYTES
        + 3 * std::mem::size_of::<u64>()
        + std::mem::size_of::<usize>();
    let seed_visit = node_visit + MAX_NODE_KIND_BYTES + 2;
    let seed_sort = MAX_ANALYSIS_NODES * INDEX_RADIX_PASSES * 2 + INDEX_RADIX_PASSES * 256;
    let global_expected = MAX_ANALYSIS_NODES * (node_visit + seed_visit)
        + MAX_ANALYSIS_LINKS
            * (MAX_RELATION_BYTES
                + MAX_REASON_BYTES
                + 17
                + MAX_NODE_KIND_BYTES
                + INDEX_VALIDATED_RANGE_KEY_VALUE_BYTES)
        + seed_sort;
    assert_eq!(case_index_work_limit()?, global_expected);
    Ok(())
}

#[test]
fn packed_reports_charge_original_scan_work() -> TestResult<()> {
    let mut raw = Case::new();
    let mut packed = Case::new();
    let kind = "recovery_transform_proposal_report";
    let bytes = serde_json::to_vec(&json!({"data":"original".repeat(2048)}))?;
    raw.add_bytes_node(kind, &bytes, Vec::new(), json!({}))?;
    packed.add_export_receipt_node(kind, &bytes, json!({}))?;
    assert!(packed.resource_usage().blob_bytes < raw.resource_usage().blob_bytes);
    assert_eq!(
        case_scan_work_bounds(&packed)?,
        case_scan_work_bounds(&raw)?
    );
    let work = |case: &Case| -> TestResult<usize> {
        let plan = super::super::super::record_discovery::collect_plan(
            case,
            RecordSchemaProposalLimits::default(),
        )?;
        Ok(super::super::super::record_discovery::scan_work(&plan))
    };
    assert_eq!(work(&packed)?, work(&raw)?);
    Ok(())
}
