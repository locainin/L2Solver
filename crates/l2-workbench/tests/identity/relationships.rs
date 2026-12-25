use super::support::{binding, event};
use crate::support::TestResult;
use l2_workbench::identity::{CorrelationOptions, CorrelationPlan, ResolutionStatus, correlate};

#[test]
fn shared_layer_without_host_merging() -> TestResult {
    let mut first = event("capture-a", "vlan-7", 3);
    first.fields = serde_json::json!({"source_mac":"02:00:00:00:00:01"});
    let mut second = event("capture-a", "vlan-7", 4);
    second.actor = Some("198.51.100.7".into());
    second.fields = first.fields.clone();
    let report = correlate(
        &[first, second],
        &CorrelationPlan::default(),
        CorrelationOptions::default(),
    )?;
    assert_eq!(report.header_associations.len(), 2);
    assert!(report.groups.is_empty());
    assert_eq!(
        report
            .header_associations
            .first()
            .ok_or("missing association")?
            .address,
        "192.0.2.9"
    );
    Ok(())
}

#[test]
fn binding_resolution_grouping_ambiguity_and_scope_isolation() -> TestResult {
    // Non-overlapping leases split address reuse into separate groups
    let report = correlate(
        &[
            event("capture-a", "vlan-7", 3),
            event("capture-a", "vlan-7", 12),
        ],
        &CorrelationPlan {
            bindings: vec![
                binding("lease-a", "device-a", 1, 9),
                binding("lease-b", "device-b", 10, 20),
            ],
            ..CorrelationPlan::default()
        },
        CorrelationOptions::default(),
    )?;
    assert_eq!(
        report
            .groups
            .iter()
            .map(|g| g.event_indices.as_slice())
            .collect::<Vec<_>>(),
        [&[0][..], &[1][..]]
    );

    // Competing device bindings remain ambiguous; matching device bindings merge into one group
    for (bindings, expected_status, expected_groups, expected_ids) in [
        (
            vec![
                binding("a", "device-a", 1, 9),
                binding("b", "device-b", 1, 9),
            ],
            ResolutionStatus::Ambiguous,
            0,
            None,
        ),
        (
            vec![
                binding("a", "device-a", 1, 9),
                binding("b", "device-a", 1, 9),
            ],
            ResolutionStatus::Unique,
            1,
            Some(vec!["a", "b"]),
        ),
    ] {
        let report = correlate(
            &[event("capture-a", "vlan-7", 3)],
            &CorrelationPlan {
                bindings,
                ..CorrelationPlan::default()
            },
            CorrelationOptions::default(),
        )?;
        let actor = report
            .events
            .first()
            .and_then(|e| e.actor.as_ref())
            .ok_or("missing actor")?;
        assert_eq!(
            (actor.status, report.groups.len()),
            (expected_status, expected_groups)
        );
        if let Some(ids) = expected_ids {
            assert_eq!(
                actor
                    .candidates
                    .first()
                    .ok_or("missing candidate")?
                    .binding_ids,
                ids
            );
        } else {
            assert_eq!(actor.candidates.len(), 2);
        }
    }
    Ok(())
}

#[test]
fn equal_addresses_across_distinct_scopes_stay_unmapped() -> TestResult {
    let report = correlate(
        &[
            event("capture-b", "vlan-7", 3),
            event("capture-a", "vlan-8", 3),
        ],
        &CorrelationPlan {
            bindings: vec![binding("a", "device-a", 1, 9)],
            ..CorrelationPlan::default()
        },
        CorrelationOptions::default(),
    )?;
    assert!(report.groups.is_empty());
    assert!(report.events.iter().all(|e| {
        e.actor
            .as_ref()
            .is_some_and(|a| a.status == ResolutionStatus::Unmapped)
    }));
    Ok(())
}

#[test]
fn work_limit_rejects_partial_results() -> TestResult {
    let events = vec![
        event("capture-a", "vlan-7", 3),
        event("capture-a", "vlan-7", 4),
    ];
    let report = correlate(
        &events,
        &CorrelationPlan::default(),
        CorrelationOptions {
            max_events: 1,
            ..CorrelationOptions::default()
        },
    )?;
    assert_eq!((report.omitted_events, report.complete), (1, false));
    assert!(
        correlate(
            &events,
            &CorrelationPlan {
                bindings: vec![binding("a", "device-a", 1, 9)],
                ..CorrelationPlan::default()
            },
            CorrelationOptions {
                max_work_items: 1,
                ..CorrelationOptions::default()
            }
        )
        .is_err()
    );
    Ok(())
}
