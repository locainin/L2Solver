use super::helpers::three_flow_frames;
use crate::store::{
    TestResult, find_node, flow_id, frames, ingest_frames, open_db, packet_records, temp_store,
    udp, verify_selection, vlan,
};
use l2_workbench::{evidence::Case, reconstruction::Limits, store::FlowCohortCoverage};
use rusqlite::params;
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[test]
fn pair_cohort_groups_chunks_and_cleanup() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    ingest_frames(
        &mut store,
        "pair-scopes.pcap",
        &[
            frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
            frames::tcp_ports(true, (41_000, 21), 100, 2, b"")?,
            udp(false, b"")?,
            vlan(&frames::tcp_ports(false, (42_000, 22), 100, 2, b"")?, 7)?,
        ],
    )?;
    let mut cohorts = Vec::new();
    let mut packet_maps = Vec::new();
    let cov = store.visit_ip_pair_cohort_analyses(Limits::default(), |a| {
        cohorts.push(
            a.member_flows
                .iter()
                .map(|f| (f.id, f.protocol, f.port_a))
                .collect::<Vec<_>>(),
        );
        packet_maps.push(a.packet_flow_ids);
        Ok(())
    })?;
    assert_eq!(cohorts.len(), 1);
    let cohort = cohorts.first().ok_or("IP-pair cohort missing")?;
    assert_eq!(cohort.len(), 3);
    let (c0, c1, c2) = (
        cohort.first().ok_or("first missing")?,
        cohort.get(1).ok_or("second missing")?,
        cohort.get(2).ok_or("third missing")?,
    );
    assert_ne!(c0.2, c1.2);
    assert_eq!(
        cohort.iter().map(|(_, p, _)| *p).collect::<BTreeSet<_>>(),
        [6, 17].into_iter().collect()
    );
    assert_eq!(packet_maps, [vec![(1, c0.0), (2, c1.0), (3, c2.0)]]);
    assert_eq!(
        (
            cov.multi_flow_groups,
            cov.complete_groups,
            cov.analysis_chunks,
            cov.reanalyzed_flows
        ),
        (1, 1, 1, 3)
    );

    // Visitor error cleans spools so a subsequent scan succeeds
    assert!(
        store
            .visit_ip_pair_cohort_analyses(Limits::default(), |_| Err("stop".into()))
            .is_err()
    );
    let mut visited = 0;
    let cov = store.visit_ip_pair_cohort_analyses(Limits::default(), |_| {
        visited += 1;
        Ok(())
    })?;
    assert_eq!((visited, cov.multi_flow_groups), (1, 1));
    Ok(())
}

#[test]
fn pair_cohort_chunks_follow_capture_order() -> TestResult {
    // Chunked IP-pair cohorts follow capture order
    let (_t2, mut s2) = temp_store()?;
    let pkts = (0..5_u16)
        .map(|i| frames::tcp_ports(false, (40_000 + i * 1_000, 80), 100, 2, b""))
        .collect::<Result<Vec<_>, _>>()?;
    let src = ingest_frames(&mut s2, "split-pair.pcap", &pkts)?;
    let [a, b, c, d] = [1, 2, 3, 4].map(|n| flow_id(&s2, &src.source_id, n));
    let [a, b, c, d] = [a?, b?, c?, d?];
    let mut chunks = Vec::new();
    let cov = s2.visit_ip_pair_cohort_analyses(
        Limits {
            frames: 2,
            units: 2,
            ..Limits::default()
        },
        |an| {
            chunks.push((
                an.split,
                an.member_flows.iter().map(|f| f.id).collect::<Vec<_>>(),
                an.packet_flow_ids,
            ));
            Ok(())
        },
    )?;
    assert_eq!(
        chunks,
        [
            (true, vec![a, b], vec![(1, a), (2, b)]),
            (true, vec![c, d], vec![(3, c), (4, d)])
        ]
    );
    assert_eq!(
        cov,
        FlowCohortCoverage {
            multi_flow_groups: 1,
            split_groups: 1,
            incomplete_groups: 1,
            analysis_chunks: 2,
            complete_chunks: 2,
            reanalyzed_flows: 4,
            selected_records: 5,
            retained_records: 4,
            omitted_records: 1,
            singleton_chunks_skipped: 1,
            ..FlowCohortCoverage::default()
        }
    );
    Ok(())
}

#[test]
fn pair_rejects_damaged_and_empty_rows() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let packets = [
        frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
    ];
    let source = ingest_frames(&mut store, "damaged-flow.pcap", &packets)?;
    let other = ingest_frames(
        &mut store,
        "other.pcap",
        packets.get(..1).ok_or("missing packet")?,
    )?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let foreign = flow_id(&store, &other.source_id, 1)?;
    let conn = open_db(tmp.path())?;
    conn.pragma_update(None, "foreign_keys", false)?;
    let lim = Limits {
        frames: 1,
        ..Limits::default()
    };
    let reject = |b| {
        store
            .visit_ip_pair_cohort_analyses(b, |_| Ok(()))
            .err()
            .ok_or("damaged pair must fail")
    };

    for number in [-1_i64, 0, 3] {
        conn.execute(
            "UPDATE packets SET number=?1 WHERE flow=?2",
            params![number, flow],
        )?;
        for b in [lim, Limits::default()] {
            reject(b)?;
        }
    }
    conn.execute("UPDATE packets SET number=1 WHERE flow=?1", [flow])?;

    let swap = "UPDATE flows SET a=b,b=a,ap=bp,bp=ap WHERE id=?1";
    conn.execute(swap, [flow])?;
    assert!(reject(lim)?.to_string().contains("noncanonical"));
    conn.execute(swap, [flow])?;

    let reassign =
        "UPDATE packets SET flow=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2)";
    assert_eq!(conn.execute(reassign, params![flow, other.source_id])?, 1);
    for b in [lim, Limits::default()] {
        assert!(reject(b)?.to_string().contains("incomplete flow metadata"));
    }
    assert_eq!(
        conn.execute(reassign, params![foreign, other.source_id])?,
        1
    );

    conn.execute("UPDATE packets SET flow=0 WHERE flow=?1", [flow])?;
    conn.execute("UPDATE flows SET id=0 WHERE id=?1", [flow])?;
    assert!(
        reject(lim)?
            .to_string()
            .contains("indexed flow IDs must be positive")
    );

    // Empty flow rejection
    let (t2, mut s2) = temp_store()?;
    let src2 = ingest_frames(
        &mut s2,
        "empty-flow.pcap",
        &[
            frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
            frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
            frames::tcp_ports(false, (42_000, 80), 100, 2, b"")?,
        ],
    )?;
    let empty_flow = flow_id(&s2, &src2.source_id, 3)?;
    let c2 = open_db(t2.path())?;
    c2.pragma_update(None, "foreign_keys", false)?;
    c2.execute("DELETE FROM packets WHERE flow=?1", [empty_flow])?;
    assert!(
        s2.visit_ip_pair_cohort_analyses(Limits::default(), |_| Ok(()))
            .is_err()
    );
    Ok(())
}

#[test]
fn generated_receipts_errors_and_session_limits() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let err = store
        .investigate_flows(&[99_999], Limits::default())
        .err()
        .ok_or("missing flow must fail")?;
    assert!(err.to_string().contains("flow 99999 was not found"));

    let source = ingest_frames(&mut store, "receipt.pcap", &three_flow_frames()?)?;
    let other = ingest_frames(
        &mut store,
        "second.pcap",
        &[frames::tcp_ports(
            false,
            (42_000, 8_001),
            900,
            2,
            b"other source",
        )?],
    )?;
    let [f1, f2] = [
        flow_id(&store, &source.source_id, 1)?,
        flow_id(&store, &source.source_id, 2)?,
    ];
    let f_other = flow_id(&store, &other.source_id, 1)?;
    let err = store
        .investigate_flows(&[f1, f_other], Limits::default())
        .err()
        .ok_or("cross-source must fail")?;
    assert!(err.to_string().contains("different retained sources"));

    for (requested, limits, flow_count, selected, retained, first_rec) in [
        (vec![f1], Limits::default(), 1, 2, 2, None),
        (vec![f1, f1], Limits::default(), 1, 2, 2, None),
        (
            vec![f2, f1, f2],
            Limits {
                frames: 1,
                units: 1,
                ..Limits::default()
            },
            2,
            3,
            1,
            Some(1_u64),
        ),
    ] {
        let result = store.investigate_flows(&requested, limits)?;
        let case = Case::from_json(&result.case.to_json()?)?;
        let (_, r) = verify_selection(&case)?;
        assert!(r.verified);
        assert_eq!(r.source_id, source.source_id);
        let req_len = u64::try_from(requested.len())?;
        assert_eq!(
            (
                r.requested_flow_count,
                r.flow_count,
                r.duplicate_flow_selections_removed
            ),
            (req_len, flow_count, req_len - flow_count)
        );
        assert_eq!(
            (
                r.selected_records,
                r.retained_input_records,
                r.omitted_records
            ),
            (selected, retained, selected - retained)
        );
        assert_eq!(u64::try_from(packet_records(&case).len())?, retained);
        if let Some(first_rec) = first_rec {
            assert!(!result.complete);
            assert!(
                case.limitations()
                    .iter()
                    .any(|l| l.contains('2') && l.contains("omitted"))
            );
            assert_eq!(packet_records(&case).first().copied(), Some(first_rec));
        }
    }
    Ok(())
}

#[test]
fn session_limit_reports_omitted_tcp_records() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "receipt.pcap", &three_flow_frames()?)?;
    let [f1, f2] = [
        flow_id(&store, &source.source_id, 1)?,
        flow_id(&store, &source.source_id, 2)?,
    ];
    // Session limit preserves full packet retention while reporting omitted TCP records
    let limited = store.investigate_flows(
        &[f1, f2],
        Limits {
            sessions: 1,
            ..Limits::default()
        },
    )?;
    assert!(!limited.complete);
    let sel = find_node(&limited.case, "index_flow_selection")?;
    assert_eq!(sel.details.get("retained_input_records"), Some(&json!(3)));
    assert_eq!(sel.details.get("omitted_records"), Some(&json!(0)));
    let summary = find_node(&limited.case, "capture_summary")?;
    assert!(
        summary
            .details
            .get("omitted_tcp_records")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
    );
    Ok(())
}
