use super::*;

pub(super) fn assert_exact_archives(run: &MixedRun) -> TestResult<()> {
    let report_results = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .take(4)
        .map(|node| {
            let report = decode_report(&run.case, node.id)?;
            Ok(json!({
                "result":report.get("result"),
                "reason":report.get("no_candidate_reason"),
            }))
        })
        .collect::<TestResult<Vec<_>>>()?;
    let frame_count = run
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .count();
    for archive in &run.archives {
        assert!(
            run.case.blobs().iter().any(|blob| blob.bytes == *archive),
            "each session must recover its exact archive; frame count: {frame_count}; report results: {report_results:?}; first omissions: {:?}",
            run.outcome.omissions.iter().take(4).collect::<Vec<_>>()
        );
    }
    assert!(run.outcome.validated_artifact_count >= run.archives.len());
    Ok(())
}

pub(super) fn materialized_family_frames(run: &MixedRun) -> TestResult<(Vec<u64>, Vec<Vec<u64>>)> {
    let mut all_frames = Vec::new();
    let mut data_frames = Vec::new();
    for session in &run.sessions {
        let mut frames = run
            .case
            .nodes()
            .iter()
            .filter(|node| {
                node.kind == "custom_protocol_frame"
                    && node.details.get("input_node").and_then(Value::as_u64)
                        == Some(session.run_node)
            })
            .map(|node| {
                node.details
                    .get("frame_index")
                    .and_then(Value::as_u64)
                    .map(|index| (index, node.id))
                    .ok_or("materialized frame is missing its index")
            })
            .collect::<Result<Vec<_>, _>>()?;
        frames.sort_unstable();
        assert_eq!(
            frames.len(),
            session.messages.len(),
            "all original control and data observations must remain in the Case"
        );
        data_frames.push(
            frames
                .iter()
                .filter_map(|(index, id)| index.is_multiple_of(2).then_some(*id))
                .collect::<Vec<_>>(),
        );
        all_frames.extend(frames.into_iter().map(|(_, id)| id));
    }
    Ok((all_frames, data_frames))
}

pub(super) fn assert_family_search_reports(
    run: &MixedRun,
    reports: &[(u64, Value)],
) -> TestResult<()> {
    assert!(reports.iter().any(|(_, report)| {
        let examined = report.pointer("/family_search/groups_examined").and_then(Value::as_u64);
        let surviving = report.pointer("/family_search/groups_with_schemas").and_then(Value::as_u64);
        matches!((examined, surviving), (Some(examined), Some(surviving)) if examined >= surviving && surviving > 0)
    }), "the bounded family search must report actual examined groups and survivors");
    assert!(
        reports.iter().any(|(_, report)| {
            report.pointer("/family_search/discovery/omitted_candidate_ranges") == Some(&json!(0))
        }),
        "the selector range allowance must cover every configured range for this sample"
    );
    let first_frame = run
        .sessions
        .first()
        .and_then(|session| session.messages.first())
        .ok_or("first training frame is missing")?;
    let expected_first_training = format!("sha256:{}", l2_workbench::sha256(first_frame));
    assert!(
        reports.iter().any(|(_, report)| {
            report
                .pointer("/family_search/groups")
                .and_then(Value::as_array)
                .is_some_and(|groups| {
                    groups.iter().any(|group| {
                        group
                            .get("training_examples")
                            .and_then(Value::as_array)
                            .is_some_and(|frames| {
                                frames.iter().any(|frame| {
                                    frame.get("blob_id").and_then(Value::as_str)
                                        == Some(expected_first_training.as_str())
                                })
                            })
                    })
                })
        }),
        "the family search must identify the selected training frames"
    );
    Ok(())
}

pub(super) fn selected_family_report(
    run: &MixedRun,
    reports: &[(u64, Value)],
    all_frames: &[u64],
    data_frames: &[Vec<u64>],
) -> TestResult<u64> {
    let expected_data_count = data_frames.iter().map(Vec::len).sum::<usize>();
    let (report_node, report) = reports
        .iter()
        .find(|(_, report)| {
            report.pointer("/family_selection/selected_frame_count")
                == Some(&json!(expected_data_count))
                && report.pointer("/family_selection/excluded_frame_count")
                    == Some(&json!(all_frames.len() - expected_data_count))
        })
        .ok_or("the family selection must report all selected and excluded frames")?;
    let training = run
        .sessions
        .get(..2)
        .ok_or("training sessions are missing")?
        .iter()
        .map(|session| session.episode_node)
        .collect::<Vec<_>>();
    let heldout = run
        .sessions
        .get(2..)
        .ok_or("held-out sessions are missing")?
        .iter()
        .map(|session| session.episode_node)
        .collect::<Vec<_>>();
    assert_eq!(
        report.pointer("/partition/training_session_nodes"),
        Some(&json!(training))
    );
    assert_eq!(
        report.pointer("/partition/held_out_session_nodes"),
        Some(&json!(heldout))
    );
    assert_eq!(
        report.pointer("/family_selection/unassigned_frame_count"),
        Some(&json!(0))
    );
    Ok(*report_node)
}

pub(super) fn assert_selected_family_receipts(
    run: &MixedRun,
    report_node: u64,
    data_frames: &[Vec<u64>],
) -> TestResult<()> {
    let receipts = selected_record_receipt_ids(&run.case, report_node)?
        .into_iter()
        .map(|id| {
            let node = run.case.node(id).ok_or("record receipt is missing")?;
            let blob = node
                .blob
                .as_deref()
                .and_then(|id| run.case.blob(id))
                .ok_or("record receipt bytes are missing")?;
            Ok(serde_json::from_slice::<Value>(&blob.bytes)?)
        })
        .collect::<TestResult<Vec<_>>>()?;
    for (frames, archive) in data_frames.iter().zip(&run.archives) {
        let digest = l2_workbench::sha256(archive);
        assert!(
            receipts.iter().any(|receipt| {
                let applied = receipt
                    .get("inputs")
                    .and_then(Value::as_array)
                    .map(|inputs| {
                        inputs
                            .iter()
                            .filter_map(|input| input.get("input_node").and_then(Value::as_u64))
                            .collect::<Vec<_>>()
                    });
                applied.as_ref() == Some(frames)
                    && receipt_has_exact_artifact(receipt, &digest, archive.len())
            }),
            "each artifact must be tied to all of its selected data frames"
        );
    }
    Ok(())
}

pub(super) fn family_search_counts(reports: &[Value]) -> Vec<Value> {
    reports
        .iter()
        .filter_map(|report| report.get("family_search"))
        .map(|search| {
            json!({"groups":search.get("groups_proposed"),"limit":search.get("group_limit_reached"),"reason":search.get("reason"),"selectors":search.get("selectors_retained")})
        })
        .collect()
}

pub(super) fn advance_to_pending_family_assembly(
    executor: &mut super::super::super::Executor<'_>,
    cursor: &mut super::super::super::execution_state::SchedulerCursor,
) -> TestResult<()> {
    use super::super::super::execution_state::step;

    let mut inspected_reports = std::collections::BTreeSet::new();
    let mut has_family_report = false;
    let mut family_pending = false;
    for _ in 0..20_000 {
        assert!(step(executor, cursor)?, "no family assembly was queued");
        for node in executor
            .case
            .nodes()
            .iter()
            .filter(|node| node.kind == REPORT_KIND)
        {
            if inspected_reports.insert(node.id) {
                has_family_report |= decode_report(executor.case, node.id)?
                    .get("family_selection")
                    .is_some_and(|value| !value.is_null());
            }
        }
        if has_family_report && executor.pending_record_assembly_count > 0 {
            family_pending = true;
            break;
        }
    }
    assert!(family_pending, "no pending family assembly was found");
    Ok(())
}
