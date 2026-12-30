//! Correlate passive FTP downloads and octet-mode TFTP reads across indexed flows

use super::{MAX_BYTES, Result, parts};
use l2_audit::ForensicScope;
use l2_workbench::{
    application::{
        ByteRange, ParseContext, ParseStatus,
        ftp::{FtpCommandAction, FtpItem, FtpKind, decode_ftp},
    },
    reconstruction::{Endpoint, ReconstructionReport, Stream, TcpSession, UdpMessage},
    store::Flow,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const DATA_SIZE: usize = 512;

pub(super) fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS transfer_requests (
            flow INTEGER NOT NULL, name TEXT NOT NULL, peers TEXT NOT NULL,
            first INTEGER NOT NULL, last INTEGER NOT NULL, details TEXT NOT NULL,
            PRIMARY KEY(flow,first)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS transfer_request_peers ON transfer_requests(peers,first);
        CREATE TABLE IF NOT EXISTS transfer_payloads (
            flow INTEGER NOT NULL, peers TEXT NOT NULL, first INTEGER NOT NULL,
            last INTEGER NOT NULL, body BLOB NOT NULL, details TEXT NOT NULL,
            PRIMARY KEY(flow,first)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS transfer_payload_peers ON transfer_payloads(peers,first);",
    )?;
    Ok(())
}

pub(super) fn observe(db: &Connection, flow: &Flow, report: &ReconstructionReport) -> Result<()> {
    // A truncated report could conceal a conflicting retransmission
    if report.complete {
        for session in &report.sessions {
            ftp(db, flow, session)?;
        }
        tftp(db, flow, &report.udp)?;
    }
    Ok(())
}

// Include the capture identity, link membership, both peer addresses and
// the negotiated endpoint. The opposite ephemeral port changes between flows
fn peers(
    flow: &Flow,
    scope: &ForensicScope,
    client: &Endpoint,
    server: &Endpoint,
    port: u16,
) -> Result<String> {
    Ok(serde_json::to_string(&(
        &flow.source_id,
        &flow.scope,
        scope,
        flow.protocol,
        client.address,
        server.address,
        port,
    ))?)
}

// The remote path is a label. No part is opened as a local filesystem path
fn archive_name(bytes: &[u8]) -> Option<&str> {
    let name = std::str::from_utf8(bytes).ok()?;
    (name.len() <= 1024
        && !name.contains(['\\', '\0', '\r', '\n'])
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && (name.to_ascii_lowercase().ends_with(".tar.gz")
            || name.to_ascii_lowercase().ends_with(".tgz")))
    .then_some(name)
}

fn complete_bytes(stream: &Stream) -> Option<&[u8]> {
    let bytes = super::unique(stream)?;
    (stream.end_observed && bytes.len() == stream.coverage.as_ref()?.length).then_some(bytes)
}

fn packet_at(stream: &Stream, position: usize) -> Option<u32> {
    stream
        .origins
        .iter()
        .filter(|o| o.offset <= position && position - o.offset < o.length)
        .map(|o| o.packet)
        .min()
}

fn ftp(db: &Connection, flow: &Flow, session: &TcpSession) -> Result<()> {
    if session.generation_ambiguous || !session.reset_packets.is_empty() {
        return Ok(());
    }
    let [a, b] = &session.directions;
    let (client, server) = match &session.initiator {
        Some(peer) if *peer == a.source => (a, b),
        Some(peer) if *peer == b.source => (b, a),
        _ => return Ok(()),
    };
    let Some(reply) = complete_bytes(server) else {
        return Ok(());
    };
    if server.source.port == 21 {
        if let Some(command) = complete_bytes(client) {
            ftp_request(db, flow, &session.scope, client, server, command, reply)?;
        }
    } else if reply.starts_with(b"\x1f\x8b\x08") {
        let key = peers(
            flow,
            &session.scope,
            &client.source,
            &server.source,
            server.source.port,
        )?;
        let Some(last) = server.origins.iter().map(|o| o.packet).max() else {
            return Ok(());
        };
        // Retain an unmapped candidate as a blocker if a second download could
        // otherwise be mistaken for the only observation of the negotiated tuple
        let range = ByteRange::new(0, reply.len());
        let mut origins = Vec::new();
        let (body, details) = if reply.len() > MAX_BYTES {
            (
                &[][..],
                json!({"reason":"FTP transfer exceeds collection limit"}),
            )
        } else if parts::packet_span(range, &server.origins, &mut origins).is_ok() {
            (
                reply,
                json!({"server_port":server.source.port,"client_port":client.source.port,
                "fields":["packet","frame_offset","output_offset","length"],
                "origins":origins,"start_sequence":server.start_sequence}),
            )
        } else {
            (&[][..], json!({"reason":"incomplete FTP packet mapping"}))
        };
        db.execute(
            "INSERT INTO transfer_payloads VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                flow.id,
                key,
                session.first_packet,
                last,
                body,
                details.to_string()
            ],
        )?;
    }
    Ok(())
}

// A single control episode may have many commands. Only a unique RETR after
// a matching PASV or EPSV exchange can establish this download window
fn passive_download(
    client: &Stream,
    items: &[FtpItem],
) -> Option<(u32, u16, ByteRange, ByteRange)> {
    let mut passive = None;
    let mut download = None;
    for item in items {
        let FtpKind::Command(c) = &item.kind else {
            continue;
        };
        if item.status != ParseStatus::Complete {
            return None;
        }
        match c.action {
            FtpCommandAction::Passive | FtpCommandAction::ExtendedPassive => {
                let code = if c.action == FtpCommandAction::Passive {
                    227
                } else {
                    229
                };
                passive = Some((packet_at(client, item.range.offset)?, code));
            }
            FtpCommandAction::Retrieve if download.is_none() => {
                let (packet, code) = passive?;
                download = Some((packet, code, item.range, c.argument_range?));
            }
            FtpCommandAction::Other => {}
            // A second transfer or a switch to active mode has its own endpoint
            _ => return None,
        }
    }
    download
}

fn ftp_request(
    db: &Connection,
    flow: &Flow,
    scope: &ForensicScope,
    client: &Stream,
    server: &Stream,
    command: &[u8],
    reply: &[u8],
) -> Result<()> {
    let context = ParseContext {
        start_known: true,
        end_observed: true,
    };
    let commands = decode_ftp(command, context);
    let replies = decode_ftp(reply, context);
    if !commands.budget_omissions.is_empty()
        || !replies.budget_omissions.is_empty()
        || !commands.unparsed.is_empty()
        || !replies.unparsed.is_empty()
    {
        return Ok(());
    }
    let Some((negotiation, expected, range, arg)) = passive_download(client, &commands.findings)
    else {
        return Ok(());
    };
    let Some(name) = arg.slice(command).and_then(archive_name) else {
        return Ok(());
    };
    let Some(request) = packet_at(client, range.offset) else {
        return Ok(());
    };
    let mut passive = None;
    let mut accepted = false;
    for item in &replies.findings {
        let FtpKind::Reply(r) = &item.kind else {
            continue;
        };
        let Some(packet) = packet_at(server, item.range.offset) else {
            continue;
        };
        if item.status != ParseStatus::Complete {
            continue;
        }
        match r.code {
            code if code == expected && negotiation < packet && packet < request => {
                passive = r
                    .endpoint
                    .filter(|e| e.address.is_none_or(|a| a == server.source.address))
                    .map(|e| (packet, e.port));
            }
            125 | 150 if packet >= request => accepted = true,
            400..=599 if packet >= request => return Ok(()),
            226 | 250 if packet > request && accepted => {
                let Some((start, port)) = passive else {
                    return Ok(());
                };
                let key = peers(flow, scope, &client.source, &server.source, port)?;
                let details = json!({"protocol":"ftp","request_packet":request,"passive_packet":start,
                    "passive_command_packet":negotiation,
                    "completion_packet":packet,"server_port":port,"command_range":range,
                    "client_origins":client.origins,"server_origins":server.origins});
                db.execute(
                    "INSERT INTO transfer_requests VALUES (?1,?2,?3,?4,?5,?6)",
                    params![flow.id, name, key, start, packet, details.to_string()],
                )?;
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

fn tftp(db: &Connection, flow: &Flow, messages: &[UdpMessage]) -> Result<()> {
    for m in messages.iter().filter(|m| m.destination.port == 69) {
        let Some(request) = m.bytes.strip_prefix(b"\0\x01") else {
            continue;
        };
        let Some(end) = request.iter().position(|b| *b == 0) else {
            continue;
        };
        let (name, mode) = request.split_at(end);
        let Some(name) = archive_name(name) else {
            continue;
        };
        // Negotiated block sizes and netascii are distinct transfer layouts
        if !mode.eq_ignore_ascii_case(b"\0octet\0") || !m.trailing_bytes.is_empty() {
            continue;
        }
        let key = peers(flow, &m.scope, &m.source, &m.destination, m.source.port)?;
        let details = json!({"protocol":"tftp","request_packet":m.packet,"origins":m.origins,
            "client_port":m.source.port,"mode":"octet"});
        db.execute(
            "INSERT INTO transfer_requests VALUES (?1,?2,?3,?4,?5,?6)",
            params![flow.id, name, key, m.packet, u32::MAX, details.to_string()],
        )?;
    }
    let mut data: Vec<_> = messages
        .iter()
        .filter(|m| m.bytes.starts_with(b"\0\x03"))
        .collect();
    let Some(&first) = data.first() else {
        return Ok(());
    };
    if !data
        .iter()
        .any(|m| m.bytes.starts_with(b"\0\x03\0\x01\x1f\x8b\x08"))
    {
        return Ok(());
    }
    let key = peers(
        flow,
        &first.scope,
        &first.destination,
        &first.source,
        first.destination.port,
    )?;
    let start = data.iter().map(|m| m.packet).min();
    let end = data.iter().map(|m| m.packet).max();
    let (bytes, receipt) = match assemble_blocks(&mut data) {
        Ok(pair) => pair,
        Err(reason) => (
            Vec::new(),
            json!({"reason":reason,"server_port":first.source.port}),
        ),
    };
    db.execute(
        "INSERT INTO transfer_payloads VALUES (?1,?2,?3,?4,?5,?6)",
        params![flow.id, key, start, end, bytes, receipt.to_string()],
    )?;
    Ok(())
}

fn assemble_blocks(
    data: &mut [&UdpMessage],
) -> std::result::Result<(Vec<u8>, Value), &'static str> {
    let first = *data.first().ok_or("missing DATA")?;
    if data.iter().any(|m| {
        m.scope != first.scope
            || m.source != first.source
            || m.destination != first.destination
            || !m.trailing_bytes.is_empty()
            || !(4..=DATA_SIZE + 4).contains(&m.bytes.len())
    }) {
        return Err("inconsistent DATA endpoint, scope or packet length");
    }
    // The two-byte ordinal is big-endian, so header order is numeric order
    data.sort_unstable_by_key(|m| (m.bytes.get(..4), m.packet));
    let mut bytes = Vec::new();
    let mut observations = Vec::new();
    let mut done = false;
    let mut count = 0usize;
    for group in data.chunk_by(|a, b| a.bytes.get(..4) == b.bytes.get(..4)) {
        let m = group.first().ok_or("empty DATA group")?;
        let [0, 3, hi, lo, payload @ ..] = m.bytes.as_slice() else {
            return Err("invalid DATA header");
        };
        let block = u16::from_be_bytes([*hi, *lo]);
        if done || usize::from(block) != count + 1 {
            return Err("noncontiguous DATA or block after terminal fragment");
        }
        if bytes.len() + payload.len() > MAX_BYTES {
            return Err("TFTP transfer exceeds collection limit");
        }
        for repeat in group {
            if repeat.bytes != m.bytes {
                return Err("conflicting DATA retransmission");
            }
            // Preserve every identical witness, excluding the TFTP header from
            // byte provenance. Fragmented payloads need an independent mapping
            let [origin] = repeat.origins.as_slice() else {
                return Err("fragmented DATA");
            };
            if origin.offset != 0
                || origin.length != repeat.bytes.len()
                || origin.packet != repeat.packet
            {
                return Err("incomplete DATA provenance");
            }
            observations.push((
                block,
                repeat.packet,
                origin
                    .frame_offset
                    .checked_add(4)
                    .ok_or("invalid DATA offset")?,
                bytes.len(),
                payload.len(),
            ));
        }
        count += 1;
        bytes.extend_from_slice(payload);
        done = payload.len() < DATA_SIZE;
    }
    if !done {
        return Err("missing terminal DATA block");
    }
    Ok((
        bytes,
        json!({"blocks":count,"duplicates":data.len()-count,"block_size":DATA_SIZE,
        "server_port":first.source.port,
        "fields":["block","packet","frame_offset","output_offset","length"],"observations":observations}),
    ))
}

pub(super) fn page(
    db: &Connection,
    after: (i64, i64),
    mut emit: impl FnMut(&str, &[u8], Value) -> Result<()>,
) -> Result<Option<(i64, i64)>> {
    // A single flow can contain multiple requests. Page by the complete primary
    // key and return a cursor only after every receipt has been emitted
    let mut requests = db.prepare(
        "SELECT flow,name,peers,first,last,details FROM transfer_requests
         WHERE (flow,first) > (?1,?2) ORDER BY flow,first LIMIT 8",
    )?;
    // Scope both uniqueness checks to the entire case. A competing owner on a
    // previous or subsequent page must block this association too
    let mut candidates = db.prepare(
        "SELECT flow,first,last FROM transfer_payloads
         WHERE peers=?1 AND first>?2 AND last<=?3 LIMIT 2",
    )?;
    let mut owners = db.prepare(
        "SELECT count(*) FROM (SELECT 1 FROM transfer_requests
         WHERE peers=?1 AND first<?2 AND last>=?3 LIMIT 2)",
    )?;
    let mut payload =
        db.prepare("SELECT body,details FROM transfer_payloads WHERE flow=?1 AND first=?2")?;
    let mut rows = requests.query(after)?;
    let mut cursor = None;
    while let Some(r) = rows.next()? {
        let request_flow: i64 = r.get(0)?;
        let first: u32 = r.get(3)?;
        cursor = Some((request_flow, i64::from(first)));
        let name = r.get_ref(1)?.as_str()?;
        let key = r.get_ref(2)?.as_str()?;
        let request: Value = serde_json::from_str(r.get_ref(5)?.as_str()?)?;
        let mut receipt = serde_json::Map::new();
        receipt.insert("protocol".into(), json!(request.get("protocol")));
        receipt.insert("request_flow".into(), json!(request_flow));
        receipt.insert("peers".into(), serde_json::from_str(key)?);
        receipt.insert("request".into(), request);
        receipt.insert("name".into(), json!(name));
        let mut matches = candidates.query(params![key, first, r.get::<_, u32>(4)?])?;
        let Some(candidate) = matches.next()? else {
            receipt.insert("reason".into(), json!("no complete matching transfer"));
            emit(name, &[], Value::Object(receipt))?;
            continue;
        };
        let (flow, start, end) = (
            candidate.get::<_, i64>(0)?,
            candidate.get::<_, u32>(1)?,
            candidate.get::<_, u32>(2)?,
        );
        if matches.next()?.is_some()
            || owners.query_row(params![key, start, end], |r| r.get::<_, u8>(0))? != 1
        {
            receipt.insert("reason".into(), json!("ambiguous transfer"));
            emit(name, &[], Value::Object(receipt))?;
            continue;
        }
        let mut body = payload.query(params![flow, start])?;
        let row = body.next()?.ok_or("missing matched transfer")?;
        let bytes = row.get_ref(0)?.as_blob()?;
        let data: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
        receipt.insert("data_flow".into(), json!(flow));
        if let Some(reason) = data.get("reason") {
            receipt.insert("reason".into(), reason.clone());
        }
        receipt.insert("data".into(), data);
        emit(name, bytes, Value::Object(receipt))?;
    }
    Ok(cursor)
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/transfers.rs"]
mod tests;
