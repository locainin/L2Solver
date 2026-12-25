use super::helpers::{receipt_json, sparse_records, three_flow_frames};
use crate::store::{
    TestResult, find_node, flow_id, frames, ingest_frames, open_db, packet_records, temp_store,
    verify_selection,
};
use l2_workbench::{
    evidence::{Case, SourceRange},
    reconstruction::Limits,
    store::Store,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::error::Error;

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
