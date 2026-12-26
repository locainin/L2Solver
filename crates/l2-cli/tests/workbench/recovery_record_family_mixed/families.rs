use super::*;

#[test]
fn training_schema_assembles_sessions() -> TestResult<()> {
    assert_data_family_has_strict_schema(HeldoutChange::None)
}

#[test]
fn alternate_schema_assembles_sessions() -> TestResult<()> {
    assert_data_family_has_strict_schema(HeldoutChange::AlternateLayout)
}

#[test]
fn mixed_families_recover_sessions() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::None)?;
    assert_exact_archives(&run)?;
    let (all_frames, data_frames) = materialized_family_frames(&run)?;
    let reports = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| Ok((node.id, decode_report(&run.case, node.id)?)))
        .collect::<TestResult<Vec<_>>>()?;
    assert_family_search_reports(&run, &reports)?;
    let report_node = selected_family_report(&run, &reports, &all_frames, &data_frames)?;
    assert_selected_family_receipts(&run, report_node, &data_frames)
}

#[test]
fn unseen_control_preserves_data() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::UnknownControl)?;
    assert!(
        run.archives
            .iter()
            .all(|archive| { run.case.blobs().iter().any(|blob| blob.bytes == *archive) })
    );
    let reports = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| decode_report(&run.case, node.id))
        .collect::<TestResult<Vec<_>>>()?;
    assert!(
        reports.iter().any(|report| {
            report.pointer("/family_selection/unassigned_frame_count") == Some(&json!(1))
                && report.pointer("/family_selection/application_complete") == Some(&json!(false))
        }),
        "a value absent from training must stay unassigned in application coverage"
    );
    Ok(())
}

#[test]
fn data_family_survives_unshared_controls() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::VariableControls)?;
    assert!(
        run.archives.iter().all(|archive| run
            .case
            .blobs()
            .iter()
            .any(|blob| blob.bytes == *archive))
    );
    let controls = run
        .sessions
        .iter()
        .map(|session| session.messages.len() / 2)
        .sum::<usize>();
    assert!(
        run.case
            .nodes()
            .iter()
            .filter(|node| node.kind == REPORT_KIND)
            .any(|node| {
                decode_report(&run.case, node.id).is_ok_and(|report| {
                    report.pointer("/family_selection/unassigned_frame_count")
                        == Some(&json!(controls))
                        && report.pointer("/family_selection/application_complete")
                            == Some(&json!(false))
                })
            }),
        "variable control values must remain unassigned while data is recovered"
    );
    Ok(())
}

#[test]
fn alternate_layouts_recover_sessions() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::AlternateLayout)?;
    if !run
        .archives
        .iter()
        .all(|archive| run.case.blobs().iter().any(|blob| blob.bytes == *archive))
    {
        let summaries = run.case.nodes().iter().filter(|node| node.kind == REPORT_KIND).take(8)
            .map(|node| {
                let report = decode_report(&run.case, node.id)?;
                Ok(json!({"result":report.get("result"),"reason":report.get("no_candidate_reason"),"omission":report.get("strategy_omission"),"partition":report.get("partition"),"family":report.get("family_selection"),"search":report.get("family_search")}))
            }).collect::<TestResult<Vec<_>>>()?;
        let expected_frames = run
            .sessions
            .iter()
            .map(|session| {
                (
                    session.episode_node,
                    session
                        .messages
                        .iter()
                        .take(4)
                        .step_by(2)
                        .map(|frame| l2_workbench::sha256(frame))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        let expected_limits = mixed_fixture(HeldoutChange::AlternateLayout)?
            .policy
            .record_schema_proposal_limits;
        return Err(format!(
            "alternate layout was not recovered; validated={}, expected_learning={expected_frames:?}, direct_limits={}, reports={summaries:?}",
            run.outcome.validated_artifact_count,
            serde_json::to_string(&expected_limits)?,
        )
        .into());
    }
    assert!(run.outcome.validated_artifact_count >= run.archives.len());
    Ok(())
}

#[test]
fn uniform_schema_keeps_family_search() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::StructuredControls)?;
    assert!(
        run.archives.iter().all(|archive| run
            .case
            .blobs()
            .iter()
            .any(|blob| blob.bytes == *archive))
    );
    let reports = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| decode_report(&run.case, node.id))
        .collect::<TestResult<Vec<_>>>()?;
    assert!(
        reports.iter().any(
            |report| report.get("result") == Some(&json!("hypotheses_found"))
                && report
                    .pointer("/family_search/groups_with_schemas")
                    .and_then(Value::as_u64)
                    .is_some_and(|count| count > 0)
        ),
        "a uniform schema survivor must not prevent learning separate supported message families"
    );
    assert!(reports.iter().any(|report| {
        report
            .get("family_selection")
            .is_some_and(|value| !value.is_null())
    }));
    Ok(())
}

#[test]
fn two_byte_selector_separates_values() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::TwoByteSelector)?;
    assert!(
        run.archives.iter().all(|archive| run
            .case
            .blobs()
            .iter()
            .any(|blob| blob.bytes == *archive)),
        "every two-byte-selector archive must match exactly"
    );
    assert!(
        run.case
            .nodes()
            .iter()
            .filter(|node| node.kind == REPORT_KIND)
            .any(|node| {
                decode_report(&run.case, node.id).is_ok_and(|report| {
                    report.pointer("/family_selection/selector_range/start") == Some(&json!(0))
                        && report.pointer("/family_selection/selector_range/end") == Some(&json!(2))
                })
            }),
        "a two-byte selector must identify the data family"
    );
    let reports = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| decode_report(&run.case, node.id))
        .collect::<TestResult<Vec<_>>>()?;
    let exactly_bounded = reports.iter().any(|report| {
        report.pointer("/family_search/groups_proposed") == Some(&json!(8))
            && report.pointer("/family_search/group_limit_reached") == Some(&json!(false))
    });
    if !exactly_bounded {
        let counts = family_search_counts(&reports);
        return Err(format!(
            "exactly eight groups must not claim a group-limit omission: {counts:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn family_group_limit_reports_omission() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::ManyFamilies)?;
    let reports = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| decode_report(&run.case, node.id))
        .collect::<TestResult<Vec<_>>>()?;
    let limited = reports.iter().any(|report| {
        report.pointer("/family_search/groups_proposed") == Some(&json!(8))
            && report.pointer("/family_search/group_limit_reached") == Some(&json!(true))
            && report.pointer("/family_search/reason") == Some(&json!("message_family_group_limit"))
    });
    if !limited {
        let counts = family_search_counts(&reports);
        return Err(
            format!("a distinct cohort beyond the limit must be reported: {counts:?}").into(),
        );
    }
    Ok(())
}
