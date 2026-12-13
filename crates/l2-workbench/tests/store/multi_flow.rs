use super::{
    TestResult, find_node, flow_id, frames, ingest_frames, open_db, packet_records, temp_store,
    udp, verify_selection, vlan,
};
use l2_workbench::{
    evidence::{Case, Node, SourceRange},
    reconstruction::Limits,
    store::{FlowCohortCoverage, Store},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{collections::BTreeSet, error::Error};

fn three_flow_frames() -> Result<Vec<l2_capture::CapturedFrame>, Box<dyn Error>> {
    Ok(vec![
        frames::tcp(false, 100, 2, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 2, b"middle")?,
        frames::tcp(false, 105, 0x10, b"last")?,
    ])
}

fn sparse_records() -> Result<Vec<l2_capture::CapturedFrame>, Box<dyn Error>> {
    let mut packets = vec![
        frames::tcp_ports(false, (40_000, 8_000), 100, 2, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 100, 2, b"other")?,
        frames::tcp_ports(false, (40_000, 8_000), 105, 0x10, b"last")?,
    ];
    for port in 41_001..=41_048 {
        packets.push(frames::tcp_ports(false, (port, 8_000), 100, 2, b"other")?);
    }
    Ok(packets)
}

fn receipt_json(case: &Case, selection: &Node) -> Result<Value, Box<dyn Error>> {
    let id = selection
        .blob
        .as_deref()
        .ok_or("selection receipt missing")?;
    let blob = case
        .blobs()
        .iter()
        .find(|b| b.id == id)
        .ok_or("selection receipt blob missing")?;
    Ok(serde_json::from_slice(&blob.bytes)?)
}

#[test]
fn single_flow_prefix() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let pkts = sparse_records()?;
    let source = ingest_frames(&mut store, "sparse.pcap", &pkts)?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let f0 = pkts.first().ok_or("first frame missing")?.bytes().len();
    let f1 = pkts.get(1).ok_or("second frame missing")?.bytes().len();
    let f2 = pkts.get(2).ok_or("third frame missing")?.bytes().len();
    let expected = [
        SourceRange {
            source: source.source_id.clone(),
            packet: Some(1),
            offset: 40,
            length: u64::try_from(f0)?,
        },
        SourceRange {
            source: source.source_id,
            packet: Some(3),
            offset: 72 + u64::try_from(f0 + f1)?,
            length: u64::try_from(f2)?,
        },
    ];
    for (limits, retained, reasons) in [
        (Limits::default(), 2, json!([])),
        (
            Limits {
                frames: 1,
                units: 1,
                ..Limits::default()
            },
            1,
            json!(["frames", "units"]),
        ),
        (
            Limits {
                bytes: f0,
                ..Limits::default()
            },
            1,
            json!(["bytes"]),
        ),
    ] {
        let result = store.investigate_flows(&[flow, flow], limits)?;
        let case = Case::from_json(&result.case.to_json()?)?;
        case.validate()?;
        let (sel, receipt) = verify_selection(&case)?;
        let content = receipt_json(&case, sel)?;
        assert!(receipt.verified);
        assert_eq!((receipt.requested_flow_count, receipt.flow_count), (2, 1));
        assert_eq!(
            content.get("requested_flow_ids"),
            Some(&json!([flow, flow]))
        );
        assert_eq!(
            content.get("flow_contributions"),
            Some(&json!([{"flow_id": flow, "packet_records": 2}]))
        );
        assert_eq!(
            (
                receipt.selected_records,
                receipt.retained_input_records,
                receipt.omitted_records
            ),
            (2, retained, 2 - retained)
        );
        assert_eq!(sel.details.get("retention_limits"), Some(&reasons));
        let ranges: Vec<_> = case
            .nodes()
            .iter()
            .filter(|n| n.kind == "packet")
            .flat_map(|n| n.ranges.iter().cloned())
            .collect();
        assert_eq!(
            Some(ranges.as_slice()),
            expected.get(..usize::try_from(retained)?)
        );
        assert_eq!(result.complete, retained == 2);
    }
    Ok(())
}

#[test]
fn flow_source() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "first.pcap", &sparse_records()?)?;
    let other_frames = (45_000..45_005)
        .map(|port| frames::tcp_ports(false, (port, 8_000), 100, 2, b"foreign"))
        .collect::<Result<Vec<_>, _>>()?;
    let other = ingest_frames(&mut store, "other.pcap", &other_frames)?;
    let [flow, second, third] = [
        flow_id(&store, &source.source_id, 1)?,
        flow_id(&store, &source.source_id, 2)?,
        flow_id(&store, &source.source_id, 4)?,
    ];
    let original = flow_id(&store, &other.source_id, 5)?;
    let conn = open_db(tmp.path())?;
    let update = "UPDATE packets SET flow=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=5";
    let update_off = "UPDATE packets SET offset=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=1";
    let limits = Limits {
        frames: 1,
        ..Limits::default()
    };
    let packet = store.packet(&source.source_id, 1)?;

    for (flows, selected) in [
        (vec![flow], 2),
        (vec![second, flow, second], 3),
        (vec![flow, second, third], 4),
    ] {
        assert_eq!(conn.execute(update, params![flow, other.source_id])?, 1);
        for budget in [limits, Limits::default()] {
            let err = store
                .investigate_flows(&flows, budget)
                .err()
                .ok_or("foreign must fail")?;
            assert!(err.to_string().contains(
                "selected flow counts disagree with the source-local cohort packet count"
            ));
        }
        assert_eq!(conn.execute(update, params![original, other.source_id])?, 1);
        let result = store.investigate_flows(&flows, limits)?;
        let (_, receipt) = verify_selection(&result.case)?;
        assert!(receipt.verified);
        assert_eq!(
            (
                receipt.selected_records,
                receipt.retained_input_records,
                receipt.omitted_records
            ),
            (selected, 1, selected - 1)
        );
        assert_eq!(packet_records(&result.case), [1]);

        assert_eq!(
            conn.execute(update_off, params![source.bytes, source.source_id])?,
            1
        );
        let err = store
            .investigate_flows(&flows, Limits::default())
            .err()
            .ok_or("damaged range must fail")?;
        assert!(
            err.to_string()
                .contains("indexed frame range exceeds its retained source")
        );
        assert_eq!(
            conn.execute(update_off, params![packet.range.offset, source.source_id])?,
            1
        );
        assert!(store.investigate_flows(&flows, Limits::default())?.complete);
    }
    assert_byte_limits(
        &store,
        &conn,
        &source.source_id,
        source.bytes,
        &[second, flow, second],
    )
}

fn assert_byte_limits(
    store: &Store,
    conn: &Connection,
    source: &str,
    source_bytes: u64,
    flows: &[i64],
) -> TestResult {
    let first = store.packet(source, 1)?;
    let third = store.packet(source, 3)?;
    let selected_bytes = (1..=3).try_fold(0_u64, |acc, n| {
        Ok::<_, Box<dyn Error>>(acc + store.packet(source, n)?.range.length)
    })?;
    assert!(selected_bytes < source_bytes);
    for (bytes, retained, hash) in [
        (
            first.range.length,
            1,
            "df2f1993b09015732e0a89e992b7ebcf67b9c82a0a1b1f7319eeb318708a234c",
        ),
        (
            selected_bytes,
            3,
            "350f7bad2417db395ee6a9e181fbc3f9d5c45f0968500df2ea175683241dd884",
        ),
    ] {
        let limits = Limits {
            bytes: usize::try_from(bytes)?,
            ..Limits::default()
        };
        let result = store.investigate_flows(flows, limits)?;
        let (sel, receipt) = verify_selection(&result.case)?;
        assert!(receipt.verified);
        assert_eq!(
            (
                receipt.selected_records,
                receipt.retained_input_records,
                receipt.omitted_records
            ),
            (3, retained, 3 - retained)
        );
        assert_eq!(result.complete, retained == 3);
        let expected_reasons = if retained == 1 {
            json!(["bytes"])
        } else {
            json!([])
        };
        assert_eq!(sel.details.get("retention_limits"), Some(&expected_reasons));
        let case_json = result.case.to_json()?;
        assert_eq!(l2_workbench::sha256(&case_json), hash);
        if retained == 1 {
            // An unread damaged row must not change the retained prefix
            let sql = "UPDATE packets SET length=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=3";
            assert_eq!(conn.execute(sql, params![i64::MAX, source])?, 1);
            assert_eq!(
                store.investigate_flows(flows, limits)?.case.to_json()?,
                case_json
            );
            assert_eq!(conn.execute(sql, params![third.range.length, source])?, 1);
        }
    }
    let full = store.investigate_flows(flows, Limits::default())?;
    assert_eq!(
        l2_workbench::sha256(&full.case.to_json()?),
        "64d9ea068261c3cca2d8c33143b7491787a23cfae6378721addabccc445b4375"
    );
    Ok(())
}

#[test]
fn flow_no_index() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "sparse.pcap", &sparse_records()?)?;
    ingest_frames(
        &mut store,
        "other.pcap",
        &[frames::tcp_ports(
            false,
            (45_000, 8_000),
            100,
            2,
            b"other source",
        )?],
    )?;
    let [f1, f2, f3] = [
        flow_id(&store, &source.source_id, 1)?,
        flow_id(&store, &source.source_id, 2)?,
        flow_id(&store, &source.source_id, 4)?,
    ];
    let selections = [vec![f1], vec![f2, f1, f2], vec![f1, f2, f3]];
    let expected: Vec<_> = selections
        .iter()
        .map(|fs| {
            Ok(store
                .investigate_flows(fs, Limits::default())?
                .case
                .to_json()?)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    open_db(tmp.path())?
        .execute_batch("DROP INDEX packets_flow; DROP INDEX packets_flow_direction")?;
    for (flows, exp) in selections.iter().zip(expected) {
        assert_eq!(
            store
                .investigate_flows(flows, Limits::default())?
                .case
                .to_json()?,
            exp
        );
    }
    Ok(())
}

#[test]
fn large_flow_and_selected_provenance() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let packets = (0..128_u16)
        .map(|i| frames::tcp_ports(false, (40_000 + i, 8_000), u32::from(i), 2, b"x"))
        .collect::<Result<Vec<_>, _>>()?;
    let source = ingest_frames(&mut store, "large-cohort.pcap", &packets)?;
    let ids: Vec<_> = (1..=128_u32)
        .map(|n| flow_id(&store, &source.source_id, n))
        .collect::<Result<_, _>>()?;
    let result = store.investigate_flows(&ids, Limits::default())?;
    let sel = find_node(&result.case, "index_flow_selection")?;
    assert_eq!(sel.details.get("flow_count"), Some(&json!(128)));
    assert_eq!(sel.details.get("requested_flow_count"), Some(&json!(128)));
    assert_eq!(sel.details.get("representation"), Some(&json!("json_blob")));
    let receipt = receipt_json(&result.case, sel)?;
    assert_eq!(
        receipt
            .get("requested_flow_ids")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(128)
    );
    assert_eq!(
        receipt
            .get("flow_contributions")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(128)
    );
    assert_eq!(
        result
            .case
            .nodes()
            .iter()
            .filter(|n| n.kind == "index_flow_cohort")
            .count(),
        0
    );

    // Selected flow capture provenance
    let (_t2, mut s2) = temp_store()?;
    let src = ingest_frames(&mut s2, "cohort.pcap", &three_flow_frames()?)?;
    let [f1, f2] = [
        flow_id(&s2, &src.source_id, 1)?,
        flow_id(&s2, &src.source_id, 2)?,
    ];
    let res = s2.investigate_flows(&[f2, f1], Limits::default())?;
    let sel = find_node(&res.case, "index_flow_selection")?;
    assert_eq!(sel.details.get("selected_records"), Some(&json!(3)));
    assert_eq!(sel.details.get("retained_input_records"), Some(&json!(3)));
    let rec = receipt_json(&res.case, sel)?;
    assert_eq!(rec.get("requested_flow_ids"), Some(&json!([f2, f1])));
    assert_eq!(
        rec.get("flow_contributions"),
        Some(&json!([{"flow_id": f2, "packet_records": 1}, {"flow_id": f1, "packet_records": 2}]))
    );
    assert_eq!(packet_records(&res.case), [1, 2, 3]);
    assert!(res.complete);
    assert_eq!(res.case.sources().len(), 1);
    Ok(())
}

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
