use super::{frames, support::capture, vlan};
use l2_workbench::{
    evidence::{Case, Node, ReceiptVerificationLimits, SourceRange, verify_index_flow_selection},
    reconstruction::Limits,
    store::{FlowCohortCoverage, Options, Store},
};
use rusqlite::{Connection, params};
use serde_json::json;
use std::{error::Error, io::Cursor};

fn three_flow_records() -> Result<Vec<u8>, Box<dyn Error>> {
    let records = [
        frames::tcp(false, 100, 2, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 2, b"middle")?,
        frames::tcp(false, 105, 0x10, b"last")?,
    ];
    capture(&records)
}

fn flow_id(store: &Store, source: &str, packet: u32) -> Result<i64, Box<dyn Error>> {
    store
        .packet(source, packet)?
        .flow
        .ok_or_else(|| "packet has no indexed flow".into())
}

fn flow_selection(case: &Case) -> Result<&Node, Box<dyn Error>> {
    case.nodes()
        .iter()
        .find(|node| node.kind == "index_flow_selection")
        .ok_or_else(|| "flow selection evidence is missing".into())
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

#[test]
fn single_flow_prefix() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let frames = sparse_records()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("sparse.pcap", Cursor::new(capture(&frames)?))?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let first = frames.first().ok_or("first frame missing")?;
    let second = frames.get(1).ok_or("second frame missing")?;
    let third = frames.get(2).ok_or("third frame missing")?;
    let expected = [
        SourceRange {
            source: source.source_id.clone(),
            packet: Some(1),
            offset: 40,
            length: u64::try_from(first.bytes().len())?,
        },
        SourceRange {
            source: source.source_id,
            packet: Some(3),
            offset: 72 + u64::try_from(first.bytes().len() + second.bytes().len())?,
            length: u64::try_from(third.bytes().len())?,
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
                bytes: first.bytes().len(),
                ..Limits::default()
            },
            1,
            json!(["bytes"]),
        ),
    ] {
        let result = store.investigate_flows(&[flow, flow], limits)?;
        let case = Case::from_json(&result.case.to_json()?)?;
        case.validate()?;
        assert_single_receipt(&case, flow, retained, &reasons)?;
        let ranges = case
            .nodes()
            .iter()
            .filter(|node| node.kind == "packet")
            .flat_map(|node| node.ranges.iter().cloned())
            .collect::<Vec<_>>();
        assert_eq!(
            Some(ranges.as_slice()),
            expected.get(..usize::try_from(retained)?)
        );
        assert_eq!(result.complete, retained == 2);
    }
    Ok(())
}

fn assert_single_receipt(
    case: &Case,
    flow: i64,
    retained: u64,
    reasons: &serde_json::Value,
) -> Result<(), Box<dyn Error>> {
    let selection = flow_selection(case)?;
    let receipt =
        verify_index_flow_selection(case, selection.id, ReceiptVerificationLimits::default())?;
    let blob = case
        .blobs()
        .iter()
        .find(|blob| Some(blob.id.as_str()) == selection.blob.as_deref())
        .ok_or("selection receipt blob missing")?;
    let content: serde_json::Value = serde_json::from_slice(&blob.bytes)?;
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
    assert_eq!(selection.details.get("retention_limits"), Some(reasons));
    Ok(())
}

#[test]
fn flow_source() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("first.pcap", Cursor::new(capture(&sparse_records()?)?))?;
    let other_frames = (45_000..45_005)
        .map(|port| frames::tcp_ports(false, (port, 8_000), 100, 2, b"foreign"))
        .collect::<Result<Vec<_>, _>>()?;
    let other = store.ingest("other.pcap", Cursor::new(capture(&other_frames)?))?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let second = flow_id(&store, &source.source_id, 2)?;
    let third = flow_id(&store, &source.source_id, 4)?;
    let original = flow_id(&store, &other.source_id, 5)?;
    let connection = Connection::open(temporary.path().join("index.sqlite"))?;
    let update = "UPDATE packets SET flow=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=5";
    let limits = Limits {
        frames: 1,
        ..Limits::default()
    };
    let packet = store.packet(&source.source_id, 1)?;
    let update_offset = "UPDATE packets SET offset=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=1";
    for (flows, selected) in [
        (vec![flow], 2),
        (vec![second, flow, second], 3),
        (vec![flow, second, third], 4),
    ] {
        assert_eq!(
            connection.execute(update, params![flow, other.source_id])?,
            1
        );
        // Prefix counts come from SQL while complete cohorts can count the visited rows
        for budget in [limits, Limits::default()] {
            let error = store
                .investigate_flows(&flows, budget)
                .err()
                .ok_or("foreign membership must fail")?;
            assert!(error.to_string().contains(
                "selected flow counts disagree with the source-local cohort packet count"
            ));
        }
        assert_eq!(
            connection.execute(update, params![original, other.source_id])?,
            1
        );
        let result = store.investigate_flows(&flows, limits)?;
        assert_retained_prefix(&result.case, selected)?;

        assert_eq!(
            connection.execute(update_offset, params![source.bytes, source.source_id])?,
            1
        );
        let error = store
            .investigate_flows(&flows, Limits::default())
            .err()
            .ok_or("damaged range must fail")?;
        assert!(
            error
                .to_string()
                .contains("indexed frame range exceeds its retained source")
        );
        assert_eq!(
            connection.execute(
                update_offset,
                params![packet.range.offset, source.source_id]
            )?,
            1
        );
        let result = store.investigate_flows(&flows, Limits::default())?;
        assert!(result.complete);
    }
    assert_byte_limits(
        &store,
        &connection,
        &source.source_id,
        source.bytes,
        &[second, flow, second],
    )?;
    Ok(())
}

fn assert_retained_prefix(case: &Case, selected: u64) -> Result<(), Box<dyn Error>> {
    let selection = flow_selection(case)?;
    let receipt =
        verify_index_flow_selection(case, selection.id, ReceiptVerificationLimits::default())?;
    assert!(receipt.verified);
    assert_eq!(
        (
            receipt.selected_records,
            receipt.retained_input_records,
            receipt.omitted_records
        ),
        (selected, 1, selected - 1)
    );
    let packets = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "packet")
        .filter_map(|node| {
            node.details
                .get("record")
                .and_then(serde_json::Value::as_u64)
        })
        .collect::<Vec<_>>();
    assert_eq!(packets, [1]);
    Ok(())
}

fn assert_byte_limits(
    store: &Store,
    connection: &Connection,
    source: &str,
    source_bytes: u64,
    flows: &[i64],
) -> Result<(), Box<dyn Error>> {
    let first = store.packet(source, 1)?;
    let third = store.packet(source, 3)?;
    let selected_bytes = (1..=3).try_fold(0_u64, |total, number| {
        Ok::<_, Box<dyn Error>>(total + store.packet(source, number)?.range.length)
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
        let selection = flow_selection(&result.case)?;
        let receipt = verify_index_flow_selection(
            &result.case,
            selection.id,
            ReceiptVerificationLimits::default(),
        )?;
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
        assert_eq!(
            selection.details.get("retention_limits"),
            Some(&if retained == 1 {
                json!(["bytes"])
            } else {
                json!([])
            })
        );
        let case = result.case.to_json()?;
        assert_eq!(l2_workbench::sha256(&case), hash);
        if retained == 1 {
            // An unread damaged row must not change the retained prefix
            let update = "UPDATE packets SET length=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2) AND number=3";
            assert_eq!(connection.execute(update, params![i64::MAX, source])?, 1);
            assert_eq!(
                store.investigate_flows(flows, limits)?.case.to_json()?,
                case
            );
            assert_eq!(
                connection.execute(update, params![third.range.length, source])?,
                1
            );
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
fn flow_no_index() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("sparse.pcap", Cursor::new(capture(&sparse_records()?)?))?;
    store.ingest(
        "other.pcap",
        Cursor::new(capture(&[frames::tcp_ports(
            false,
            (45_000, 8_000),
            100,
            2,
            b"other source",
        )?])?),
    )?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let second = flow_id(&store, &source.source_id, 2)?;
    let third = flow_id(&store, &source.source_id, 4)?;
    let selections = [
        vec![flow],
        vec![second, flow, second],
        vec![flow, second, third],
    ];
    let expected = selections
        .iter()
        .map(|flows| {
            Ok(store
                .investigate_flows(flows, Limits::default())?
                .case
                .to_json()?)
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let connection = Connection::open(temporary.path().join("index.sqlite"))?;
    connection.execute_batch("DROP INDEX packets_flow; DROP INDEX packets_flow_direction")?;
    for (flows, expected) in selections.iter().zip(expected) {
        let actual = store.investigate_flows(flows, Limits::default())?;
        assert_eq!(actual.case.to_json()?, expected);
    }
    Ok(())
}

#[test]
fn large_flow_bounded_node_details() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let packets = (0..128_u16)
        .map(|index| frames::tcp_ports(false, (40_000 + index, 8_000), u32::from(index), 2, b"x"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("large-cohort.pcap", Cursor::new(capture(&packets)?))?;
    let flow_ids = (1..=128_u32)
        .map(|packet| flow_id(&store, &source.source_id, packet))
        .collect::<Result<Vec<_>, _>>()?;

    let result = store.investigate_flows(&flow_ids, Limits::default())?;

    let selection = flow_selection(&result.case)?;
    assert_eq!(selection.details.get("flow_count"), Some(&json!(128)));
    assert_eq!(
        selection.details.get("requested_flow_count"),
        Some(&json!(128))
    );
    assert_eq!(
        selection.details.get("representation"),
        Some(&json!("json_blob"))
    );
    let receipt_id = selection
        .blob
        .as_deref()
        .ok_or("flow selection receipt is missing")?;
    let receipt_blob = result
        .case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_id)
        .ok_or("flow selection receipt blob is missing")?;
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_blob.bytes)?;
    assert_eq!(
        receipt
            .get("requested_flow_ids")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(128)
    );
    assert_eq!(
        receipt
            .get("flow_contributions")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(128)
    );
    assert_eq!(
        result
            .case
            .nodes()
            .iter()
            .filter(|node| node.kind == "index_flow_cohort")
            .count(),
        0
    );
    Ok(())
}

#[test]
fn selected_flow_capture_provenance() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let first_capture = three_flow_records()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("cohort.pcap", Cursor::new(first_capture))?;
    let first_flow = flow_id(&store, &source.source_id, 1)?;
    let second_flow = flow_id(&store, &source.source_id, 2)?;

    let result = store.investigate_flows(&[second_flow, first_flow], Limits::default())?;
    let selection = flow_selection(&result.case)?;
    assert_eq!(selection.details.get("selected_records"), Some(&json!(3)));
    assert_eq!(
        selection.details.get("retained_input_records"),
        Some(&json!(3))
    );
    let receipt_id = selection
        .blob
        .as_deref()
        .ok_or("selection receipt is missing")?;
    let receipt: serde_json::Value = serde_json::from_slice(
        &result
            .case
            .blobs()
            .iter()
            .find(|blob| blob.id == receipt_id)
            .ok_or("selection receipt blob is missing")?
            .bytes,
    )?;
    assert_eq!(
        receipt.get("requested_flow_ids"),
        Some(&json!([second_flow, first_flow]))
    );
    assert_eq!(
        receipt.get("flow_contributions"),
        Some(&json!([
            {"flow_id": second_flow, "packet_records": 1},
            {"flow_id": first_flow, "packet_records": 2}
        ]))
    );

    let packets: Vec<_> = result
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == "packet")
        .filter_map(|node| {
            node.details
                .get("record")
                .and_then(serde_json::Value::as_u64)
        })
        .collect();
    assert_eq!(packets, [1, 2, 3]);
    assert!(result.complete);
    assert_eq!(result.case.sources().len(), 1);
    Ok(())
}

#[test]
fn pair_cohort_groups_cross_protocol_flows() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let first = frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?;
    let second = frames::tcp_ports(true, (41_000, 21), 100, 2, b"")?;
    let third = frames::tcp_ports(false, (42_000, 22), 100, 2, b"")?;
    let udp = super::udp(false, b"")?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    store.ingest(
        "pair-scopes.pcap",
        Cursor::new(capture(&[first, second, udp, vlan(&third, 7)?])?),
    )?;

    let mut cohorts = Vec::new();
    let mut packet_maps = Vec::new();
    let coverage = store.visit_ip_pair_cohort_analyses(Limits::default(), |analysis| {
        cohorts.push(
            analysis
                .member_flows
                .iter()
                .map(|flow| (flow.id, flow.protocol, flow.port_a))
                .collect::<Vec<_>>(),
        );
        packet_maps.push(analysis.packet_flow_ids);
        Ok(())
    })?;

    assert_eq!(cohorts.len(), 1);
    let cohort = cohorts.first().ok_or("IP-pair cohort is missing")?;
    assert_eq!(cohort.len(), 3);
    let first = cohort.first().ok_or("first cohort flow is missing")?;
    let second = cohort.get(1).ok_or("second cohort flow is missing")?;
    let third = cohort.get(2).ok_or("third cohort flow is missing")?;
    assert_ne!(first.2, second.2);
    let protocols = cohort
        .iter()
        .map(|(_, protocol, _)| *protocol)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(protocols, [6, 17].into_iter().collect());
    assert_eq!(
        packet_maps,
        [vec![(1, first.0), (2, second.0), (3, third.0)]]
    );
    assert_eq!(coverage.multi_flow_groups, 1);
    assert_eq!(coverage.complete_groups, 1);
    assert_eq!(coverage.analysis_chunks, 1);
    assert_eq!(coverage.reanalyzed_flows, 3);
    Ok(())
}

#[test]
fn pair_chunks_follow_capture_order() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let packets = [
        frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (42_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (43_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (44_000, 80), 100, 2, b"")?,
    ];
    let source = store.ingest("split-pair.pcap", Cursor::new(capture(&packets)?))?;
    let id = |number| flow_id(&store, &source.source_id, number);
    let [a, b, c, d] = [id(1)?, id(2)?, id(3)?, id(4)?];

    let limits = Limits {
        frames: 2,
        units: 2,
        ..Limits::default()
    };
    let mut chunks = Vec::new();
    let coverage = store.visit_ip_pair_cohort_analyses(limits, |analysis| {
        chunks.push((
            analysis.split,
            analysis
                .member_flows
                .iter()
                .map(|flow| flow.id)
                .collect::<Vec<_>>(),
            analysis.packet_flow_ids,
        ));
        Ok(())
    })?;

    assert_eq!(
        chunks,
        [
            (true, vec![a, b], vec![(1, a), (2, b)]),
            (true, vec![c, d], vec![(3, c), (4, d)]),
        ]
    );
    assert_eq!(
        coverage,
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
fn visitor_error_cleans_spools() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let packets = [
        frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
    ];
    store.ingest("cohort-cleanup.pcap", Cursor::new(capture(&packets)?))?;

    let failed = store.visit_ip_pair_cohort_analyses(Limits::default(), |_| {
        Err("stop after first cohort".into())
    });
    assert!(failed.is_err());

    let mut visited = 0;
    let coverage = store.visit_ip_pair_cohort_analyses(Limits::default(), |_| {
        visited += 1;
        Ok(())
    })?;
    assert_eq!(visited, 1);
    assert_eq!(coverage.multi_flow_groups, 1);
    Ok(())
}

#[test]
fn pair_rejects_damaged_rows() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let packets = [
        frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
    ];
    let source = store.ingest("damaged-flow.pcap", Cursor::new(capture(&packets)?))?;
    let other = store.ingest("other.pcap", Cursor::new(capture(&packets[..1])?))?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let foreign = flow_id(&store, &other.source_id, 1)?;
    let connection = Connection::open(temporary.path().join("index.sqlite"))?;
    connection.pragma_update(None, "foreign_keys", false)?;
    let limits = Limits {
        frames: 1,
        ..Limits::default()
    };
    // Each flow would be skipped as a singleton under this budget
    let reject = |budget| {
        store
            .visit_ip_pair_cohort_analyses(budget, |_| Ok(()))
            .err()
            .ok_or("damaged pair must fail")
    };
    for number in [-1_i64, 0, 3] {
        connection.execute(
            "UPDATE packets SET number=?1 WHERE flow=?2",
            params![number, flow],
        )?;
        for budget in [limits, Limits::default()] {
            reject(budget)?;
        }
    }
    connection.execute("UPDATE packets SET number=1 WHERE flow=?1", [flow])?;

    let swap = "UPDATE flows SET a=b,b=a,ap=bp,bp=ap WHERE id=?1";
    connection.execute(swap, [flow])?;
    assert!(reject(limits)?.to_string().contains("noncanonical"));
    connection.execute(swap, [flow])?;

    // Keep a local packet on the flow so filtering out the foreign row would hide the damage
    let reassign =
        "UPDATE packets SET flow=?1 WHERE source=(SELECT id FROM sources WHERE sha256=?2)";
    assert_eq!(
        connection.execute(reassign, params![flow, other.source_id])?,
        1
    );
    for budget in [limits, Limits::default()] {
        let error = reject(budget)?;
        assert!(error.to_string().contains("incomplete flow metadata"));
    }
    assert_eq!(
        connection.execute(reassign, params![foreign, other.source_id])?,
        1
    );

    connection.execute("UPDATE packets SET flow=0 WHERE flow=?1", [flow])?;
    connection.execute("UPDATE flows SET id=0 WHERE id=?1", [flow])?;

    let error = reject(limits)?;
    assert!(
        error
            .to_string()
            .contains("indexed flow IDs must be positive")
    );
    Ok(())
}

#[test]
fn pair_rejects_empty_flow() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let packets = [
        frames::tcp_ports(false, (40_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (41_000, 80), 100, 2, b"")?,
        frames::tcp_ports(false, (42_000, 80), 100, 2, b"")?,
    ];
    let source = store.ingest("empty-flow.pcap", Cursor::new(capture(&packets)?))?;
    let flow = flow_id(&store, &source.source_id, 3)?;
    let connection = Connection::open(temporary.path().join("index.sqlite"))?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.execute("DELETE FROM packets WHERE flow=?1", [flow])?;

    assert!(
        store
            .visit_ip_pair_cohort_analyses(Limits::default(), |_| Ok(()))
            .is_err()
    );
    Ok(())
}

#[test]
fn generated_receipts() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("receipt.pcap", Cursor::new(three_flow_records()?))?;
    let first_flow = flow_id(&store, &source.source_id, 1)?;
    let second_flow = flow_id(&store, &source.source_id, 2)?;

    for (requested, limits, flow_count, selected, retained, first_record) in [
        (vec![first_flow], Limits::default(), 1, 2, 2, None),
        (
            vec![first_flow, first_flow],
            Limits::default(),
            1,
            2,
            2,
            None,
        ),
        (
            vec![second_flow, first_flow, second_flow],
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
        // Reload the generated case so raw detail validation is part of the production path
        let case = Case::from_json(&result.case.to_json()?)?;
        let selection = flow_selection(&case)?;
        let report =
            verify_index_flow_selection(&case, selection.id, ReceiptVerificationLimits::default())?;

        assert!(report.verified);
        assert_eq!(report.source_id, source.source_id);
        assert_eq!(report.requested_flow_count, u64::try_from(requested.len())?);
        assert_eq!(report.flow_count, flow_count);
        assert_eq!(
            report.duplicate_flow_selections_removed,
            u64::try_from(requested.len())? - flow_count
        );
        assert_eq!(report.selected_records, selected);
        assert_eq!(report.retained_input_records, retained);
        assert_eq!(report.omitted_records, selected - retained);
        assert_eq!(
            u64::try_from(
                case.nodes()
                    .iter()
                    .filter(|node| node.kind == "packet")
                    .count()
            )?,
            retained
        );
        if let Some(first_record) = first_record {
            assert!(!result.complete);
            assert!(
                case.limitations()
                    .iter()
                    .any(|limitation| limitation.contains('2') && limitation.contains("omitted"))
            );
            let packet = case
                .nodes()
                .iter()
                .find(|node| node.kind == "packet")
                .ok_or("first capture-order packet is missing")?;
            assert_eq!(packet.details.get("record"), Some(&json!(first_record)));
        }
    }
    Ok(())
}

#[test]
fn missing_flow_is_reported_explicitly() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let store = Store::create(temporary.path(), Options::default())?;
    let error = store
        .investigate_flows(&[99_999], Limits::default())
        .err()
        .ok_or("missing flow must fail")?;
    assert!(error.to_string().contains("flow 99999 was not found"));
    Ok(())
}

#[test]
fn cross_source_flow_rejection() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let first_capture = three_flow_records()?;
    let other_capture = capture(&[frames::tcp_ports(
        false,
        (42_000, 8_001),
        900,
        2,
        b"other source",
    )?])?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let first = store.ingest("first.pcap", Cursor::new(first_capture))?;
    let second = store.ingest("second.pcap", Cursor::new(other_capture))?;
    let first_flow = flow_id(&store, &first.source_id, 1)?;
    let second_flow = flow_id(&store, &second.source_id, 1)?;

    let error = store
        .investigate_flows(&[first_flow, second_flow], Limits::default())
        .err()
        .ok_or("cross-source cohort must fail")?;
    assert!(error.to_string().contains("different retained sources"));
    Ok(())
}

#[test]
fn reconstruction_session_reported_packet_retention() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture = three_flow_records()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("session-limited.pcap", Cursor::new(capture))?;
    let first_flow = flow_id(&store, &source.source_id, 1)?;
    let second_flow = flow_id(&store, &source.source_id, 2)?;
    let limits = Limits {
        sessions: 1,
        ..Limits::default()
    };

    let result = store.investigate_flows(&[first_flow, second_flow], limits)?;
    assert!(!result.complete);
    let selection = flow_selection(&result.case)?;
    assert_eq!(
        selection.details.get("retained_input_records"),
        Some(&json!(3))
    );
    assert_eq!(selection.details.get("omitted_records"), Some(&json!(0)));
    let summary = result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "capture_summary")
        .ok_or("capture summary evidence is missing")?;
    assert!(
        summary
            .details
            .get("omitted_tcp_records")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|omitted| omitted > 0)
    );
    Ok(())
}
