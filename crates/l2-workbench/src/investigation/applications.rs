use super::{
    artifacts,
    graph::{Context, MappedRange, clip},
    network::value_node,
};
use crate::{
    application::{
        BudgetOmission, ByteRange, ParseContext, ParseReport, ParseStatus, ParserBudget,
        dns_tcp::decode_dns_tcp,
        ftp::{FtpItem, decode_ftp},
        http::{HttpBody, HttpFraming, HttpMessage, HttpRequestMethod, decode_http_with_methods},
        smtp,
    },
    evidence::{
        CheckedByteMappingCursor, Edge, EvidenceError, EvidenceStatus, MAX_NODE_DETAILS_BYTES,
        MAX_TOTAL_SOURCE_RANGES,
    },
};
use serde_json::json;
use std::{borrow::Cow, error::Error};

pub(super) fn add(
    context: &mut Context<'_>,
    input_node: u64,
    bytes: &[u8],
    mappings: &[MappedRange],
    parse_context: ParseContext,
    request_methods: &[Option<HttpRequestMethod>],
    predecoded_http: Option<ParseReport<HttpMessage>>,
) -> Result<ParseReport<FtpItem>, Box<dyn Error>> {
    let dns = decode_dns_tcp(bytes, parse_context);
    let http = predecoded_http
        .unwrap_or_else(|| decode_http_with_methods(bytes, parse_context, request_methods));
    let ftp = decode_ftp(bytes, parse_context);
    note_limits(context, "DNS over TCP", &dns.budget_omissions)?;
    note_limits(context, "HTTP", &http.budget_omissions)?;
    let mut checks = json!({
        "dns_tcp": {"status": dns.status, "structural_messages": dns.findings.iter().filter(|item| item.message.is_some()).count(),
            "unparsed": &dns.unparsed, "budget_omissions": &dns.budget_omissions},
        "http": {"status": http.status, "messages": http.findings.len(),
            "unparsed": &http.unparsed, "budget_omissions": &http.budget_omissions},
        "ftp": {"status": ftp.status, "items": ftp.findings.len(),
            "unparsed": &ftp.unparsed, "budget_omissions": &ftp.budget_omissions},
        "start_known": parse_context.start_known, "end_observed": parse_context.end_observed,
        "interpretation": "Independent framing candidates; ports and printable data do not select a protocol",
    });
    // Preserve canonical receipts for unaffected candidates and attach the
    // distinction only when there is an actual FTP omission to explain
    if !ftp.budget_omissions.is_empty() {
        let impact = if let Some((field, range)) =
            alternative_body(bytes, parse_context, &ftp.budget_omissions, &http)
        {
            checks
                .as_object_mut()
                .ok_or("invalid application receipt")?
                .insert(field.into(), json!(range));
            "alternative_candidate"
        } else {
            note_limits(context, "FTP", &ftp.budget_omissions)?;
            "incomplete"
        };
        checks
            .get_mut("ftp")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("missing FTP receipt")?
            .insert("budget_impact".into(), json!(impact));
    }
    let checks = value_node(context, "application_checks", checks, &[])?;
    context.edge(
        input_node,
        checks,
        "tested_by",
        EvidenceStatus::Observed,
        "Bounded parsers were applied to these exact bytes",
    )?;
    for frame in dns.findings.iter().filter(|item| item.message.is_some()) {
        let ranges = clip(mappings, frame.frame_range.offset, frame.frame_range.length)?;
        let id = value_node(
            context,
            "dns_tcp_candidate",
            serde_json::to_value(frame)?,
            &ranges,
        )?;
        context.edge(
            input_node,
            id,
            "parsed_as",
            EvidenceStatus::Hypothesis,
            "A length-prefixed candidate passes the supported DNS wire decoder",
        )?;
    }
    http_candidates(context, input_node, bytes, mappings, &http)?;
    Ok(ftp)
}

// FTP accepts arbitrary printable lines. Its entry cap can fall inside the
// body of another exchange, but only a fully framed stream explains the tail
fn alternative_body(
    bytes: &[u8],
    context: ParseContext,
    omissions: &[BudgetOmission],
    http: &ParseReport<HttpMessage>,
) -> Option<(&'static str, ByteRange)> {
    let [omission] = omissions else {
        return None;
    };
    if omission.budget != ParserBudget::Entries || !context.start_known || !context.end_observed {
        return None;
    }
    let (field, body) = if let [message] = http.findings.as_slice()
        && http.status == ParseStatus::Complete
        && message.range == ByteRange::new(0, bytes.len())
        && matches!(message.framing, HttpFraming::ContentLength { .. })
        && let HttpBody::Contiguous {
            range,
            complete: true,
        } = message.body
    {
        ("http_body_candidate", range)
    } else {
        ("smtp_data_candidate", smtp::single_data(bytes)?)
    };
    (omission.range.offset >= body.offset).then_some((field, body))
}

// Keep one stable reason per parser and limit across runs. The evidence node
// carries the individual offsets, which could otherwise exhaust the limitation quota
fn note_limits(
    context: &mut Context<'_>,
    parser: &str,
    omissions: &[BudgetOmission],
) -> Result<(), Box<dyn Error>> {
    let mut reported = Vec::new();
    for omission in omissions {
        if reported.contains(&omission.budget) {
            continue;
        }
        reported.push(omission.budget);
        let limit = match omission.budget {
            ParserBudget::InputBytes => "input size",
            ParserBudget::Entries => "entry",
            ParserBudget::HttpChunks => "HTTP data chunk",
            ParserBudget::LineBytes => "line length",
            ParserBudget::HeaderBytes => "header size",
            ParserBudget::ReplyBytes => "reply size",
            ParserBudget::DnsMessageBytes => "message size",
            ParserBudget::DnsEntries => "DNS entry",
        };
        context.incomplete = true;
        context.case.add_limitation(&format!(
            "The optional {parser} parser reached its {limit} limit. See application_checks for untested ranges. Captured bytes remain available"
        ))?;
    }
    Ok(())
}

fn message_node(
    context: &mut Context<'_>,
    message: &HttpMessage,
    mappings: &[MappedRange],
) -> Result<u64, Box<dyn Error>> {
    // Serialize directly so large chunk lists never become an in-memory JSON tree
    let bytes = serde_json::to_vec(message)?;
    let ranges = mappings
        .iter()
        .map(|mapping| mapping.range.clone())
        .collect();
    let kind = "http_message_candidate";
    if bytes.len() <= MAX_NODE_DETAILS_BYTES {
        return Ok(context
            .case
            .add_node(kind, None, ranges, serde_json::from_slice(&bytes)?)?);
    }

    // Framing discovery reads these fields without loading receipt payloads
    let chunks = match &message.body {
        HttpBody::Chunked { chunks, .. } => Some(chunks.len()),
        _ => None,
    };
    Ok(context.case.add_bytes_node(
        kind,
        &bytes,
        ranges,
        json!({
            "representation": "json_blob", "bytes": bytes.len(),
            "range": message.range, "status": message.status,
            "framing": message.framing, "start": message.start, "chunk_count": chunks,
        }),
    )?)
}

fn http_candidates(
    context: &mut Context<'_>,
    input_node: u64,
    bytes: &[u8],
    mappings: &[MappedRange],
    http: &crate::application::ParseReport<crate::application::http::HttpMessage>,
) -> Result<(), Box<dyn Error>> {
    for message in &http.findings {
        let ranges = clip(mappings, message.range.offset, message.range.length)?;
        let id = message_node(context, message, &ranges)?;
        context.edge(
            input_node,
            id,
            "parsed_as",
            EvidenceStatus::Hypothesis,
            "Supported HTTP syntax and framing were tested on retained contiguous bytes",
        )?;
        match &message.body {
            HttpBody::Contiguous { range, complete } => {
                body(
                    context,
                    id,
                    bytes,
                    mappings,
                    &[*range],
                    message.status,
                    *complete,
                )?;
            }
            HttpBody::Chunked {
                chunks, complete, ..
            } => {
                body(
                    context,
                    id,
                    bytes,
                    mappings,
                    chunks,
                    message.status,
                    *complete,
                )?;
            }
            // Unresolved framing and tunnels have no justified HTTP body boundary
            HttpBody::Empty | HttpBody::Unresolved { .. } | HttpBody::Tunnel { .. } => {}
        }
    }
    Ok(())
}

fn body(
    context: &mut Context<'_>,
    message: u64,
    input: &[u8],
    mappings: &[MappedRange],
    chunks: &[ByteRange],
    status: ParseStatus,
    complete: bool,
) -> Result<(), Box<dyn Error>> {
    let (bytes, origins): (Cow<'_, [u8]>, Vec<MappedRange>) = if let [single] = chunks {
        let data = single
            .slice(input)
            .ok_or("HTTP body range exceeds its input")?;
        let clipped = clip(mappings, single.offset, single.length)?;
        (Cow::Borrowed(data), clipped)
    } else {
        let mut cursor = CheckedByteMappingCursor::new(mappings)?;
        let mut bytes = Vec::new();
        let mut origins = Vec::new();
        // Overlapping observations can multiply a large number of chunks.
        // Stop before materializing more ranges than the graph can retain
        let available = context
            .case
            .source_range_limit()
            .saturating_sub(context.case.resource_usage().source_ranges)
            .min(MAX_TOTAL_SOURCE_RANGES);
        for chunk in chunks {
            let data = chunk
                .slice(input)
                .ok_or("HTTP body range exceeds its input")?;
            let start = bytes.len();
            let end = chunk
                .offset
                .checked_add(chunk.length)
                .ok_or("HTTP chunk range overflow")?;
            let clipped = match cursor.as_mut() {
                Some(active) => match active.clip_range(chunk.offset..end)? {
                    Some(clipped) => clipped,
                    None => clip(mappings, chunk.offset, chunk.length)?,
                },
                None => clip(mappings, chunk.offset, chunk.length)?,
            };
            if clipped.len() > available.saturating_sub(origins.len()) {
                return Err(EvidenceError::QuotaExceeded {
                    field: "source ranges",
                    maximum: context
                        .case
                        .source_range_limit()
                        .min(MAX_TOTAL_SOURCE_RANGES),
                }
                .into());
            }
            origins.extend(clipped.into_iter().map(|mut mapping| {
                mapping.offset += start;
                mapping
            }));
            bytes.extend_from_slice(data);
        }
        (Cow::Owned(bytes), origins)
    };
    publish_body(context, message, &bytes, &origins, chunks, status, complete)
}

fn publish_body(
    context: &mut Context<'_>,
    message: u64,
    bytes: &[u8],
    origins: &[MappedRange],
    chunks: &[ByteRange],
    status: ParseStatus,
    complete: bool,
) -> Result<(), Box<dyn Error>> {
    // A large chunk list already lives in the message receipt. The independent
    // byte mapping receipt links the dechunked output back to capture offsets
    let mut details = json!({
        "status": status, "framing_complete": complete, "body_length": bytes.len(),
        "interpretation": "Body bytes under this framing candidate; content encoding and authenticity are unresolved",
    });
    let fields = details.as_object_mut().ok_or("invalid HTTP body details")?;
    if chunks.len() > 1
        && context
            .case
            .node(message)
            .is_some_and(|node| node.blob.is_some())
    {
        fields.insert("input_ranges_receipt".into(), json!(message));
        fields.insert("input_ranges_pointer".into(), json!("/body/chunks"));
        fields.insert("input_range_count".into(), json!(chunks.len()));
    } else {
        fields.insert("input_ranges".into(), json!(chunks));
    }
    // A retained receipt requires the parent edge, including at quota boundaries
    let id = context.case.transaction(|case| {
        let id = case.add_mapped_bytes_node("http_body", bytes, origins, details)?;
        case.add_edge(Edge {
            from: message,
            to: id,
            relation: "derived_from".into(),
            status: if status == ParseStatus::Complete && complete {
                EvidenceStatus::ConstraintSatisfied
            } else {
                EvidenceStatus::Unresolved
            },
            reason: "HTTP body framing supplies the listed byte ranges; chunk metadata is excluded"
                .into(),
        })?;
        Ok::<_, EvidenceError>(id)
    })?;
    artifacts::add(context, id, bytes, origins)
}
