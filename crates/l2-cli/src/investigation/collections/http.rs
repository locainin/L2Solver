//! Retain exact byte slices of complete HTTP entities and dechunked range parts

mod pages;
use super::{
    Result,
    parts::{self, Part, issue, record},
};
use l2_workbench::{
    application::{
        ByteRange, MAX_ENTRIES, ParseContext, ParseReport, ParserBudget,
        http::{self, HttpBody, HttpFraming, HttpMessage, HttpRequestMethod, HttpStart},
    },
    reconstruction::{Stream, TcpSession},
};
use pages::Delivery;
use rusqlite::Connection;
use serde_json::json;
use std::borrow::Cow;

fn header<'a>(msg: &HttpMessage, bytes: &'a [u8], name: &[u8]) -> Option<&'a str> {
    let mut values = msg.headers.iter().filter(|h| {
        h.name
            .slice(bytes)
            .is_some_and(|v| v.eq_ignore_ascii_case(name))
    });
    // The HTTP parser already removed wire whitespace. Unicode trimming
    // would change opaque validator bytes before comparing them
    let value = std::str::from_utf8(values.next()?.value.slice(bytes)?).ok()?;
    values.next().is_none().then_some(value)
}

struct Request<'a> {
    path: &'a str,
    host: &'a str,
    method: HttpRequestMethod,
}

fn request<'a>(bytes: &'a [u8], msg: &HttpMessage) -> Option<Request<'a>> {
    let HttpStart::Request { method, target } = msg.start else {
        return None;
    };
    let method = match method.slice(bytes)? {
        b"HEAD" => HttpRequestMethod::Head,
        b"CONNECT" => HttpRequestMethod::Connect,
        _ => HttpRequestMethod::Other,
    };
    Some(Request {
        path: std::str::from_utf8(target.slice(bytes)?).ok()?,
        host: header(msg, bytes, b"host")?,
        method,
    })
}

pub(super) fn observe(db: &Connection, flow: i64, session: &TcpSession) -> Result<()> {
    let [a, b] = &session.directions;
    let (Some(first), Some(second)) = (super::unique(a), super::unique(b)) else {
        return Ok(());
    };
    let (req, resp, source) = if second.starts_with(b"HTTP/1.") {
        (first, second, b)
    } else if first.starts_with(b"HTTP/1.") {
        (second, first, a)
    } else {
        return Ok(());
    };
    let context = ParseContext {
        start_known: true,
        end_observed: source.end_observed,
    };
    let requests = http::decode_http(req, context);
    let methods: Vec<_> = requests
        .findings
        .iter()
        .map(|m| request(req, m).map(|r| r.method))
        .collect();
    let responses = http::decode_http_with_methods(resp, context, &methods);
    diagnostics(db, flow, "request", &requests)?;
    diagnostics(db, flow, "response", &responses)?;
    let mut pairs = requests.findings.iter();
    for msg in &responses.findings {
        let HttpStart::Response { status_code } = msg.start else {
            continue;
        };
        if status_code < 200 {
            continue;
        }
        let pair = pairs.next().and_then(|m| request(req, m));
        if matches!(msg.framing, HttpFraming::NoBody) {
            continue;
        }
        if !matches!(status_code, 200 | 206) {
            skipped(db, flow, msg, resp, "response_status_outside_plan")?;
            continue;
        }
        let Some(pair) = pair else {
            issue(
                db,
                "http_range",
                json!({"flow":flow,"reason":"unpaired_response"}),
            )?;
            continue;
        };
        collect(db, flow, source, resp, msg, &pair)?;
    }
    Ok(())
}

fn diagnostics(
    db: &Connection,
    flow: i64,
    direction: &str,
    report: &ParseReport<HttpMessage>,
) -> Result<()> {
    let mut used = 0;
    let mut entries = report.findings.len();
    let mut messages = Vec::new();
    for msg in &report.findings {
        entries += msg.headers.len();
        if let HttpBody::Chunked {
            chunks,
            terminal_chunk,
            trailers,
            complete,
            ..
        } = &msg.body
        {
            used += chunks.len();
            entries += trailers.len();
            messages.push(json!({"start":msg.range.offset,"chunks":chunks.len(),
                "terminator_examined":terminal_chunk.is_some(),"terminal_chunk":terminal_chunk,
                "complete":complete}));
        }
    }
    // A header can reach the metadata limit before the message is emitted
    if report
        .budget_omissions
        .iter()
        .any(|o| o.budget == ParserBudget::Entries)
    {
        entries = MAX_ENTRIES;
    }
    if !report.unparsed.is_empty() {
        let reason = if report.budget_omissions.is_empty() {
            "unparsed_http_bytes"
        } else {
            "http_parser_limit"
        };
        issue(
            db,
            "http",
            json!({"flow":flow,"direction":direction,"reason":reason,
            "unparsed":report.unparsed,"limits":report.budget_omissions,
            "entries_used":entries,"entries_allowed":MAX_ENTRIES,
            "chunks_used":used,"chunks_allowed":http::MAX_HTTP_CHUNKS,"messages":messages}),
        )?;
    } else if !messages.is_empty() {
        parts::event(
            db,
            &json!({"stage":"http_chunks","status":"completed","flow":flow,
            "direction":direction,"entries_used":entries,"entries_allowed":MAX_ENTRIES,
            "used":used,"allowed":http::MAX_HTTP_CHUNKS,"messages":messages}),
        )?;
    }
    Ok(())
}

fn skipped(
    db: &Connection,
    flow: i64,
    msg: &HttpMessage,
    bytes: &[u8],
    reason: &str,
) -> Result<()> {
    parts::event(
        db,
        &json!({"stage":"http_body","flow":flow,"status":"negative",
        "reason":reason,"response":msg.start,"range":msg.range,
        "content_type":header(msg,bytes,b"content-type")}),
    )
}

fn zip_name(value: &str) -> bool {
    value
        .as_bytes()
        .last_chunk::<4>()
        .is_some_and(|tail| tail.eq_ignore_ascii_case(b".zip"))
}

fn zip_hint(msg: &HttpMessage, bytes: &[u8], path: &str) -> Option<&'static str> {
    let kind = header(msg, bytes, b"content-type")
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim();
    if kind.eq_ignore_ascii_case("application/zip")
        || kind.eq_ignore_ascii_case("application/x-zip-compressed")
    {
        return Some("content_type");
    }
    if path.split(['?', '#']).next().is_some_and(zip_name) {
        return Some("request_path");
    }
    let disposition = header(msg, bytes, b"content-disposition")?;
    disposition
        .split(';')
        .skip(1)
        .any(|field| {
            parts::parameter(field, "filename")
                .or_else(|| parts::parameter(field, "filename*"))
                .is_some_and(zip_name)
        })
        .then_some("attachment_filename")
}

// A request and response offset identify a single selected download.
// Unlike range keys these require no validator and may be metadata-only hits
type DownloadKey<T> = (i64, usize, T, T);

pub(super) fn full_download(key: &str) -> bool {
    serde_json::from_str::<DownloadKey<String>>(key).is_ok()
}

struct Payload<'a> {
    pieces: &'a [ByteRange],
    length: usize,
}

fn payload<'a>(db: &Connection, flow: i64, msg: &'a HttpMessage) -> Result<Option<Payload<'a>>> {
    let pieces: &[ByteRange] = match &msg.body {
        HttpBody::Empty if matches!(msg.framing, HttpFraming::ContentLength { expected: 0 }) => &[],
        HttpBody::Contiguous {
            range,
            complete: true,
        } => std::slice::from_ref(range),
        HttpBody::Chunked {
            chunks,
            complete: true,
            ..
        } => chunks.as_slice(),
        _ => {
            issue(
                db,
                "http_range",
                json!({"flow":flow,"reason":"incomplete_response","response_start":msg.range.offset}),
            )?;
            return Ok(None);
        }
    };
    let length = pieces
        .iter()
        .try_fold(0usize, |n, piece| n.checked_add(piece.length));
    let Some(length) = length.filter(|n| *n <= super::MAX_BYTES) else {
        issue(
            db,
            "http",
            json!({"flow":flow,"reason":"body_byte_limit",
            "response_start":msg.range.offset,"length":length,"limit":super::MAX_BYTES}),
        )?;
        return Ok(None);
    };
    Ok(Some(Payload { pieces, length }))
}

impl Payload<'_> {
    // Full responses need only a signature prefix before their receipt pages
    // stream to SQLite. Multipart delimiters need contiguous representation
    fn prefix<'a>(&self, wire: &'a [u8], max: usize) -> Result<Cow<'a, [u8]>> {
        let length = self.length.min(max);
        if let [piece] = self.pieces {
            return Ok(Cow::Borrowed(
                piece
                    .slice(wire)
                    .and_then(|b| b.get(..length))
                    .ok_or("invalid HTTP body range")?,
            ));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length)?;
        for piece in self.pieces {
            if bytes.len() == length {
                break;
            }
            let n = piece.length.min(length - bytes.len());
            bytes.extend_from_slice(
                ByteRange::new(piece.offset, n)
                    .slice(wire)
                    .ok_or("invalid HTTP chunk range")?,
            );
        }
        Ok(Cow::Owned(bytes))
    }
}

fn collect(
    db: &Connection,
    flow: i64,
    stream: &Stream,
    bytes: &[u8],
    msg: &HttpMessage,
    request: &Request<'_>,
) -> Result<()> {
    let Some(payload) = payload(db, flow, msg)? else {
        return Ok(());
    };
    if matches!(msg.start, HttpStart::Response { status_code: 200 }) {
        let body = payload.prefix(bytes, 512)?;
        // Names and media types select candidates but never validate them
        let selection = if super::zip_signature(&body) {
            "zip_signature"
        } else if super::super::tree::fragments::download(&body) {
            "capture_or_container_signature"
        } else if let Some(hint) = zip_hint(msg, bytes, request.path) {
            hint
        } else {
            return skipped(db, flow, msg, bytes, "no_supported_signature_or_zip_hint");
        };
        let identity: DownloadKey<_> = (flow, msg.range.offset, request.host, request.path);
        let key = serde_json::to_string(&identity)?;
        let source = json!({"flow":flow,"response_start":msg.range.offset,
            "selection":selection,"content_type":header(msg,bytes,b"content-type"),
            "content_disposition":header(msg,bytes,b"content-disposition")});
        return Delivery {
            stream,
            key: &key,
            name: request.path,
            source,
            total: payload.length,
        }
        .record(db, bytes, payload.pieces, 0);
    }
    // Only one strong entity tag can bind byte ranges. A comma inside the
    // opaque value is valid, but a combined list contains extra quotes
    let Some((tag, opaque)) = header(msg, bytes, b"etag").and_then(|tag| {
        let opaque = tag.strip_prefix('"')?.strip_suffix('"')?;
        opaque
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x7e | 0x80..=0xff))
            .then_some((tag, opaque))
    }) else {
        return issue(
            db,
            "http_range",
            json!({"flow":flow,"reason":"missing_or_weak_entity_tag"}),
        );
    };
    // Treat a digest-shaped validator as a cross-origin hypothesis only.
    // Assembly must match its entire SHA-256 before any derived evidence is used
    let digest = opaque.len() == 64 && opaque.bytes().all(|b| b.is_ascii_hexdigit());
    let key = serde_json::to_string(&((!digest).then_some(request.host), request.path, tag))?;
    let mime = header(msg, bytes, b"content-type").unwrap_or("");
    let body = payload.prefix(bytes, payload.length)?;
    let Some(ranges) = parse_parts(mime, header(msg, bytes, b"content-range"), &body) else {
        return issue(
            db,
            "http_range",
            json!({"flow":flow,"key":key,"reason":"invalid_content_range"}),
        );
    };
    for (offset, part) in ranges {
        let spans = piece_ranges(payload.pieces, offset, part.data.len())?;
        let source = json!({"flow":flow,"host":request.host,"response_start":msg.range.offset});
        Delivery {
            stream,
            key: &key,
            name: request.path,
            source,
            total: part.total,
        }
        .record(db, bytes, &spans, part.start)?;
    }
    Ok(())
}

pub(super) fn matches_validator(key: &str, digest: &str) -> bool {
    // Full responses and opaque tags are scoped to one origin
    if let Ok((None, _, tag)) = serde_json::from_str::<(Option<String>, String, String)>(key) {
        return tag.eq_ignore_ascii_case(&format!("\"{digest}\""));
    }
    true
}

// Map a dechunked slice back to the original directional stream
fn piece_ranges(pieces: &[ByteRange], first: usize, len: usize) -> Result<Vec<ByteRange>> {
    let end = first.checked_add(len).ok_or("range overflow")?;
    let mut cursor = 0;
    let mut ranges = Vec::new();
    for piece in pieces {
        let next = cursor + piece.length;
        let lo = first.max(cursor);
        let hi = end.min(next);
        if lo < hi {
            ranges.push(ByteRange::new(piece.offset + lo - cursor, hi - lo));
        }
        cursor = next;
    }
    if end > cursor {
        return Err("incomplete HTTP origin".into());
    }
    Ok(ranges)
}

fn range(header: &str) -> Option<(usize, usize, usize)> {
    let (unit, range) = header.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (span, total) = range.split_once('/')?;
    let (start, last) = span.split_once('-')?;
    let start = start.parse::<usize>().ok()?;
    let end = last.parse::<usize>().ok()?.checked_add(1)?;
    let total = total.parse::<usize>().ok()?;
    (start < end && end <= total && total <= super::MAX_BYTES).then_some((
        start,
        end - start,
        total,
    ))
}

fn parse_parts<'a>(
    mime: &str,
    content_range: Option<&str>,
    body: &'a [u8],
) -> Option<Vec<(usize, Part<'a>)>> {
    if let Some(value) = content_range {
        let (start, len, total) = range(value)?;
        return (len == body.len()).then(|| {
            vec![(
                0,
                Part {
                    start,
                    total,
                    data: body,
                },
            )]
        });
    }
    let mut fields = mime.split(';');
    if !fields
        .next()?
        .trim()
        .eq_ignore_ascii_case("multipart/byteranges")
    {
        return None;
    }
    let boundary = fields.find_map(|part| parts::parameter(part, "boundary"))?;
    if boundary.is_empty() || boundary.len() > 70 {
        return None;
    }
    let marker = format!("--{boundary}");
    let mut remaining = body.strip_prefix(marker.as_bytes())?;
    let mut result = Vec::new();
    while !matches!(remaining, b"--" | b"--\r\n") {
        if result.len() >= 256 {
            return None;
        }
        let (head, data) = parts::headers(remaining.strip_prefix(b"\r\n")?)?;
        let (start, len, total) = range(parts::field(head, "content-range")?)?;
        result.push((
            body.len() - data.len(),
            Part {
                start,
                total,
                data: data.get(..len)?,
            },
        ));
        remaining = data
            .get(len..)?
            .strip_prefix(b"\r\n")?
            .strip_prefix(marker.as_bytes())?;
    }
    (!result.is_empty()).then_some(result)
}
