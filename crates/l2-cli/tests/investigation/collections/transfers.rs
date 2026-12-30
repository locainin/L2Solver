use super::{Connection, Flow, ReconstructionReport, Result, Value, observe, page, prepare};
use crate::investigation::collections::streams::{endpoint, stream};
use l2_audit::ForensicScope;
use l2_workbench::reconstruction::{
    Endpoint, HandshakeAssessment, Origin, Reconstructor, TcpSession, UdpMessage,
};
use serde_json::json;
use std::net::IpAddr;

fn scope() -> ForensicScope {
    ForensicScope {
        section: 0,
        interface: 0,
        vlan_ids: vec![],
        vlan_aux: None,
        cooked_ifindex: None,
    }
}

fn flow(id: i64, protocol: u8) -> Flow {
    Flow {
        id,
        protocol,
        source_id: "selected".into(),
        scope: json!({}),
        endpoint_a: IpAddr::from([192, 0, 2, 1]),
        endpoint_b: IpAddr::from([192, 0, 2, 2]),
        port_a: 3000,
        port_b: 69,
        first_packet: 1,
        last_packet: 500,
        packets: 500,
        frame_bytes: 0,
        payload_bytes: 0,
    }
}

fn datagram(packet: u32, source: Endpoint, destination: Endpoint, bytes: Vec<u8>) -> UdpMessage {
    UdpMessage {
        scope: scope(),
        source,
        destination,
        packet,
        origins: vec![Origin {
            packet,
            frame_offset: 42,
            offset: 0,
            length: bytes.len(),
        }],
        bytes,
        trailing_bytes: vec![],
        trailing_origins: vec![],
        fragment_candidate: None,
    }
}

fn request() -> Result<ReconstructionReport> {
    let mut report = Reconstructor::new().finish()?;
    report.udp.push(datagram(
        1,
        endpoint(1, 3000),
        endpoint(2, 69),
        b"\0\x01pools/test.tar.gz\0octet\0".to_vec(),
    ));
    Ok(report)
}

fn tftp_data(blocks: &[(u16, &[u8])]) -> Result<ReconstructionReport> {
    let mut report = Reconstructor::new().finish()?;
    for (i, (ordinal, body)) in blocks.iter().enumerate() {
        let mut bytes = vec![0, 3];
        bytes.extend(ordinal.to_be_bytes());
        bytes.extend_from_slice(body);
        report.udp.push(datagram(
            2 + u32::try_from(i)?,
            endpoint(2, 57000),
            endpoint(1, 3000),
            bytes,
        ));
    }
    Ok(report)
}

fn collect(db: &Connection) -> Result<(Vec<u8>, Value)> {
    let mut witnesses = Vec::new();
    page(db, (0, 0), |path, bytes, receipt| {
        assert_eq!(path, "pools/test.tar.gz");
        witnesses.push((bytes.to_vec(), receipt));
        Ok(())
    })?;
    assert_eq!(witnesses.len(), 1);
    witnesses.pop().ok_or_else(|| "missing transfer".into())
}

#[test]
fn tftp_orders_blocks_and_retains_identical_repeats() -> Result<()> {
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    let mut first = [0x91; 512];
    first[..3].copy_from_slice(b"\x1f\x8b\x08");
    let data = tftp_data(&[(2, b"end"), (1, &first), (1, &first)])?;
    observe(&db, &flow(13, 17), &data)?;
    observe(&db, &flow(12, 17), &request()?)?;
    let (bytes, receipt) = collect(&db)?;
    assert_eq!(bytes, [first.as_slice(), b"end"].concat());
    assert_eq!(receipt.get("request_flow"), Some(&json!(12)));
    assert_eq!(receipt.get("data_flow"), Some(&json!(13)));
    assert_eq!(receipt.pointer("/data/blocks"), Some(&json!(2)));
    assert_eq!(receipt.pointer("/data/duplicates"), Some(&json!(1)));
    assert_eq!(
        receipt.pointer("/data/observations"),
        Some(&json!([
            [1, 3, 46, 0, 512],
            [1, 4, 46, 0, 512],
            [2, 2, 46, 512, 3]
        ]))
    );
    Ok(())
}

#[test]
fn transfer_pages_keep_competing_owners_when_a_flow_spans_pages() -> Result<()> {
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    // The two requests in flow 8 occupy positions eight and nine in key order
    for id in 1..=7 {
        let mut unrelated = request()?;
        unrelated.udp.first_mut().ok_or("request")?.source.port = 3000 + u16::try_from(id)?;
        observe(&db, &flow(id, 17), &unrelated)?;
    }
    let mut competing = request()?;
    competing.udp.push(datagram(
        2,
        endpoint(1, 3000),
        endpoint(2, 69),
        b"\0\x01pools/race.tar.gz\0octet\0".to_vec(),
    ));
    observe(&db, &flow(8, 17), &competing)?;
    let mut payload = tftp_data(&[(1, b"\x1f\x8b\x08payload")])?;
    let data = payload.udp.first_mut().ok_or("DATA")?;
    data.packet = 3;
    data.origins.first_mut().ok_or("origin")?.packet = 3;
    observe(&db, &flow(10, 17), &payload)?;
    // A higher flow id can restart at a smaller packet number
    let mut later = request()?;
    later.udp.first_mut().ok_or("request")?.source.port = 3100;
    observe(&db, &flow(9, 17), &later)?;

    let mut seen = Vec::new();
    let mut ambiguous = Vec::new();
    let mut emit = |path: &str, bytes: &[u8], receipt: Value| -> Result<()> {
        assert_eq!(bytes, b"");
        seen.push(
            receipt
                .get("request_flow")
                .and_then(Value::as_i64)
                .ok_or("flow")?,
        );
        if receipt.get("reason") == Some(&json!("ambiguous transfer")) {
            ambiguous.push(path.to_string());
        }
        Ok(())
    };
    let first = page(&db, (0, 0), &mut emit)?.ok_or("missing first page")?;
    assert_eq!(first, (8, 1));
    let last = page(&db, first, &mut emit)?.ok_or("missing second page")?;
    assert_eq!(last, (9, 1));
    assert_eq!(page(&db, last, &mut emit)?, None);
    assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7, 8, 8, 9]);
    assert_eq!(ambiguous, ["pools/test.tar.gz", "pools/race.tar.gz"]);
    Ok(())
}

#[test]
fn transfer_page_can_retry_after_receipt_failure() -> Result<()> {
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    observe(&db, &flow(1, 17), &request()?)?;
    let after = (0, 0);
    let failed = page(&db, after, |_, _, _| Err("receipt failed".into()));
    assert_eq!(
        failed.err().ok_or("expected failure")?.to_string(),
        "receipt failed"
    );
    let mut delivered = Vec::new();
    let next = page(&db, after, |name, _, _| {
        delivered.push(name.to_owned());
        Ok(())
    })?;
    assert_eq!(next, Some((1, 1)));
    assert_eq!(delivered, ["pools/test.tar.gz"]);
    Ok(())
}

#[test]
fn tftp_refuses_conflicts_gaps_missing_tail_and_scope_mismatch() -> Result<()> {
    let mut first = [0x91; 512];
    first[..3].copy_from_slice(b"\x1f\x8b\x08");
    let mut other = tftp_data(&[(1, &first), (2, b"end")])?;
    for item in &mut other.udp {
        item.scope.interface = 4;
    }
    for invalid in [
        tftp_data(&[(1, &first), (2, b"end"), (2, b"bad")])?,
        tftp_data(&[(1, &first), (3, b"end")])?,
        tftp_data(&[(1, &first)])?,
        tftp_data(&[(1, b"\x1f\x8b\x08"), (2, b"after")])?,
        other,
    ] {
        let db = Connection::open_in_memory()?;
        prepare(&db)?;
        observe(&db, &flow(4, 17), &request()?)?;
        observe(&db, &flow(5, 17), &invalid)?;
        let (bytes, receipt) = collect(&db)?;
        assert_eq!(bytes, b"");
        assert!(receipt.get("reason").is_some());
    }
    Ok(())
}

fn tcp(
    first: u32,
    client: u16,
    server: u16,
    request: &[u8],
    reply: &[u8],
) -> Result<ReconstructionReport> {
    let mut report = Reconstructor::new().finish()?;
    let c = endpoint(1, client);
    let s = endpoint(2, server);
    report.sessions.push(TcpSession {
        scope: scope(),
        endpoints: [c.clone(), s.clone()],
        first_packet: first,
        initiator: Some(c.clone()),
        generation_ambiguous: false,
        reset_packets: vec![],
        handshake: HandshakeAssessment::default(),
        directions: [
            stream(c.clone(), s.clone(), first + 1, request),
            stream(s, c, first + 2, reply),
        ],
    });
    Ok(report)
}

fn ftp_control(command: &[u8]) -> Result<ReconstructionReport> {
    let mut control = tcp(
        1,
        3000,
        21,
        command,
        b"227 Ready (192,0,2,2,207,8)\r\n150 Sending\r\n226 OK\r\n",
    )?;
    let [client, server] = &mut control.sessions.first_mut().ok_or("session")?.directions;
    let command_len = b"PASV\r\n".len();
    client.origins.first_mut().ok_or("control request")?.length = command_len;
    client.origins.push(Origin {
        packet: 4,
        frame_offset: 54,
        offset: command_len,
        length: command.len() - command_len,
    });
    client.packets.push(4);
    let first = server.origins.first_mut().ok_or("origin")?;
    first.length = b"227 Ready (192,0,2,2,207,8)\r\n".len();
    let offset = first.length;
    let opening = b"150 Sending\r\n".len();
    server.origins.push(Origin {
        packet: 5,
        frame_offset: 54,
        offset,
        length: opening,
    });
    let offset = offset + opening;
    server.origins.push(Origin {
        packet: 10,
        frame_offset: 54,
        offset,
        length: 8,
    });
    server.packets.extend([5, 10]);
    Ok(control)
}

#[test]
fn ftp_ignores_an_unsolicited_passive_endpoint() -> Result<()> {
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    let control = ftp_control(b"NOOP\r\nRETR pools/test.tar.gz\r\n")?;
    observe(&db, &flow(4, 6), &control)?;
    let data = tcp(6, 3001, 53_000, b"", b"\x1f\x8b\x08payload")?;
    observe(&db, &flow(5, 6), &data)?;
    assert_eq!(
        page(&db, (0, 0), |_, _, _| Err("unsolicited transfer".into()))?,
        None
    );
    Ok(())
}

#[test]
fn passive_ftp_requires_one_complete_scoped_data_stream() -> Result<()> {
    let control = ftp_control(b"PASV\r\nRETR pools/test.tar.gz\r\n")?;
    let payload = b"\x1f\x8b\x08payload";
    let mut data = tcp(6, 3001, 53_000, b"", payload)?;
    let server = &mut data.sessions.first_mut().ok_or("session")?.directions[1];
    server.packets.push(9);
    server.origins.push(Origin {
        packet: 9,
        frame_offset: 66,
        offset: 0,
        length: payload.len(),
    });
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    observe(&db, &flow(4, 6), &control)?;
    let mut unmapped = tcp(6, 3001, 53_000, b"", payload)?;
    unmapped
        .sessions
        .first_mut()
        .ok_or("missing session")?
        .directions[1]
        .origins
        .first_mut()
        .ok_or("missing origin")?
        .length -= 1;
    observe(&db, &flow(3, 6), &unmapped)?;
    let (bytes, receipt) = collect(&db)?;
    assert_eq!(bytes, b"");
    assert!(receipt.get("reason").is_some());

    // Start a separate case before adding another observation of this tuple
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    observe(&db, &flow(4, 6), &control)?;
    observe(&db, &flow(5, 6), &data)?;
    let (bytes, receipt) = collect(&db)?;
    assert_eq!(bytes, payload);
    assert_eq!(
        receipt.pointer("/data/origins"),
        Some(&json!([
            [8, 54, 0, payload.len()],
            [9, 66, 0, payload.len()]
        ]))
    );
    let other = tcp(7, 3002, 53_000, b"", payload)?;
    observe(&db, &flow(6, 6), &other)?;
    let (bytes, receipt) = collect(&db)?;
    assert_eq!(bytes, b"");
    assert!(receipt.get("reason").is_some());
    Ok(())
}

#[test]
fn range_join_needs_one_strong_entity_tag() -> Result<()> {
    use crate::investigation::collections::{http, parts};
    for (tag, valid) in [
        (r#""one,two""#, true),
        (r#""""#, true),
        (r#"W/"weak""#, false),
        (r#""one", "two""#, false),
        (r#""has space""#, false),
        (r#"""#, false),
    ] {
        let db = Connection::open_in_memory()?;
        parts::prepare(&db)?;
        let reply = format!(
            "HTTP/1.1 206 Partial Content\r\nETag: {tag}\r\nContent-Range: bytes 0-1/4\r\nContent-Length: 2\r\n\r\nab"
        );
        let report = tcp(
            1,
            4025,
            80,
            b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n",
            reply.as_bytes(),
        )?;
        http::observe(&db, 1, report.sessions.first().ok_or("missing session")?)?;
        let recorded: bool =
            db.query_row("SELECT EXISTS(SELECT 1 FROM parts)", [], |r| r.get(0))?;
        assert_eq!(recorded, valid, "{tag}");
        if !valid {
            let reason: String = db.query_row(
                "SELECT body ->> '$.detail.reason' FROM events WHERE body ->> '$.status'='blocked'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(reason, "missing_or_weak_entity_tag");
        }
    }
    Ok(())
}
