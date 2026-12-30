//! Keep each input observation and its packet mapping, including equal repeats

use super::{MAX_BYTES, Result};
use l2_workbench::{
    application::{ByteRange, smtp},
    reconstruction::{Origin, Stream},
    sha256,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

pub(super) struct Part<'a> {
    pub start: usize,
    pub total: usize,
    pub data: &'a [u8],
}

pub(super) fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE parts(kind TEXT,identity TEXT,name TEXT,start INTEGER,total INTEGER,body BLOB,sha TEXT,receipt TEXT) STRICT;
        CREATE INDEX part_order ON parts(kind,identity,start);
        CREATE TABLE events(id INTEGER PRIMARY KEY,body TEXT NOT NULL) STRICT;
        CREATE TABLE resources(name TEXT NOT NULL,role TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(name,role,digest)) STRICT;
        CREATE INDEX resource_order ON resources(role,name,digest);
        CREATE VIEW journal_pairs AS
          SELECT w.name,w.digest AS journal,
            (SELECT COUNT(*) FROM resources b WHERE b.name=w.name AND b.role='database') AS bases,
            (SELECT COUNT(*) FROM resources j WHERE j.name=w.name AND j.role='wal') AS journals,
            (SELECT MIN(b.digest) FROM resources b WHERE b.name=w.name AND b.role='database') AS base
          FROM resources w WHERE w.role='wal';
        CREATE TABLE pool(digest TEXT PRIMARY KEY,body BLOB NOT NULL) STRICT;")?;
    Ok(())
}

pub(super) fn event(db: &Connection, value: &Value) -> Result<()> {
    db.execute(
        "INSERT INTO events(body) VALUES(?1)",
        [serde_json::to_string(value)?],
    )?;
    Ok(())
}

pub(super) fn issue(db: &Connection, stage: &str, detail: Value) -> Result<()> {
    // Move the diagnostic into the receipt without cloning its ranges
    let mut row = serde_json::Map::new();
    row.insert("stage".into(), stage.into());
    row.insert("status".into(), "blocked".into());
    row.insert("detail".into(), detail);
    event(db, &Value::Object(row))
}

pub(super) fn record(
    db: &Connection,
    kind: &str,
    identity: &str,
    name: &str,
    part: &Part<'_>,
    source: &Value,
) -> Result<()> {
    let sha = sha256(part.data);
    db.execute(
        "INSERT INTO parts VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            kind,
            identity,
            name,
            part.start,
            part.total,
            part.data,
            sha,
            serde_json::to_string(source)?
        ],
    )?;
    Ok(())
}

// Clip only the supplied origin window. Identical re-observations retain
// their packet positions even when their bytes overlap a previous witness
pub(super) fn packet_span<'a>(
    range: ByteRange,
    origins: impl IntoIterator<Item = &'a Origin>,
    result: &mut Vec<[usize; 4]>,
) -> Result<()> {
    let end = range
        .offset
        .checked_add(range.length)
        .ok_or("stream range overflow")?;
    let first = result.len();
    for origin in origins {
        let start = range.offset.max(origin.offset);
        let stop = end.min(origin.offset.saturating_add(origin.length));
        if start < stop {
            let frame = origin
                .frame_offset
                .checked_add(start - origin.offset)
                .ok_or("frame offset overflow")?;
            result.push([usize::try_from(origin.packet)?, frame, start, stop - start]);
        }
    }
    let observed = result.get_mut(first..).ok_or("missing packet window")?;
    observed.sort_unstable_by_key(|v| v[2]);
    let mut cursor = range.offset;
    for [_, _, start, len] in observed.iter() {
        if *start > cursor {
            return Err("unmapped stream interval".into());
        }
        cursor = cursor.max(start + len);
    }
    if cursor != end {
        return Err("missing stream origin".into());
    }
    Ok(())
}

pub(super) fn headers(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let at = bytes
        .windows(4)
        .take(32768)
        .position(|s| s == b"\r\n\r\n")?;
    Some((
        std::str::from_utf8(bytes.get(..at)?).ok()?,
        bytes.get(at + 4..)?,
    ))
}

pub(super) fn parameter<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (k, v) = text.split_once('=')?;
    let v = v.trim();
    let value = if v.starts_with('"') {
        v.strip_prefix('"')?.strip_suffix('"')?
    } else {
        v
    };
    (k.trim().eq_ignore_ascii_case(name) && !value.is_empty()).then_some(value)
}

pub(super) fn field<'a>(head: &'a str, key: &str) -> Option<&'a str> {
    let mut found = head
        .lines()
        .filter_map(|s| s.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(key));
    let value = found.next()?.1.trim();
    found.next().is_none().then_some(value)
}

pub(super) fn mail(db: &Connection, flow: i64, stream: &Stream) -> Result<()> {
    let Some(bytes) = super::unique(stream) else {
        return Ok(());
    };
    for message in smtp::messages(bytes) {
        mail_piece(db, flow, stream, bytes, message)?;
    }
    Ok(())
}

fn mail_piece(
    db: &Connection,
    flow: i64,
    stream: &Stream,
    bytes: &[u8],
    message: smtp::Data,
) -> Result<()> {
    let (wire, problem) = match message {
        smtp::Data::Complete(range) => (range, None),
        smtp::Data::InvalidLines(range) => (range, Some("invalid_data_lines")),
        smtp::Data::MissingTerminator(range) => (range, Some("missing_terminator")),
    };
    let block = |reason: &str| {
        issue(
            db,
            "message_partial",
            json!({"flow":flow,"message":wire,"reason":reason}),
        )
    };
    let raw = wire.slice(bytes).ok_or("missing SMTP message")?;
    // A blank first line ends the headers. Never interpret DATA inside a body
    // as a new transaction or let a later message complete these headers
    if raw.starts_with(b"\r\n") {
        return Ok(());
    }
    let candidate = |text: &[u8]| {
        text.windows(b"message/partial".len())
            .any(|part| part.eq_ignore_ascii_case(b"message/partial"))
    };
    let Some((head, body)) = headers(raw) else {
        if candidate(raw) {
            return block(problem.unwrap_or("invalid_headers"));
        }
        return Ok(());
    };
    if !candidate(head.as_bytes()) {
        return Ok(());
    }
    // Unfold only the bounded header text. Keep the original wire offsets
    // and refuse a second Content-Type, even when the two values agree
    let unfolded = head.replace("\r\n ", " ").replace("\r\n\t", "\t");
    let value = match mime_content_type(&unfolded) {
        Ok(Some(value)) => value,
        Ok(None) => return Ok(()),
        Err(reason) => return block(reason),
    };
    let (media, parameters) = value.split_once(';').unwrap_or((value, ""));
    if !media.trim().eq_ignore_ascii_case("message/partial") {
        return Ok(());
    }
    if let Some(reason) = problem {
        return block(reason);
    }
    let Some((key, start, total)) = partial_parameters(parameters) else {
        return block("invalid_piece");
    };
    if body.is_empty() {
        return block("empty_piece");
    }
    let range = ByteRange::new(wire.offset + (raw.len() - body.len()), body.len());
    let Some((data, link)) = mail_body(stream, bytes, range, flow)? else {
        return block("mail_receipt_limit");
    };
    record(
        db,
        "mail",
        key,
        key,
        &Part {
            start,
            total,
            data: &data,
        },
        &link,
    )
}

fn mime_content_type(head: &str) -> std::result::Result<Option<&str>, &'static str> {
    let mut content_type = None;
    for line in head.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or("invalid_headers")?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid_headers");
        }
        if !name.eq_ignore_ascii_case("Content-Type") {
            continue;
        }
        // Reject characters which Unicode trimming could silently turn into
        // parameter separators, including non-breaking spaces in field names
        if !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
            return Err("invalid_content_type");
        }
        if content_type.replace(value).is_some() {
            return Err("ambiguous_content_type");
        }
    }
    Ok(content_type)
}

fn mime_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

// Consume one complete parameter before looking for a delimiter. Quoted IDs
// may contain semicolons. Escapes and continuation parameters are unsupported
fn mime_parameter(text: &str) -> Option<(&str, &str, &str)> {
    let (name, value) = text.split_once('=')?;
    let name = name.trim();
    if !mime_token(name) || name.contains('*') {
        return None;
    }
    let value = value.trim_start();
    let (value, tail) = if let Some(quoted) = value.strip_prefix('"') {
        let (value, after) = quoted.split_once('"')?;
        if value.is_empty()
            || value.trim() != value
            || value.bytes().any(|b| b == b'\\' || b.is_ascii_control())
        {
            return None;
        }
        (value, after.trim_start())
    } else {
        let (token, tail) = value.split_at(value.find(';').unwrap_or(value.len()));
        let token = token.trim_end();
        if !mime_token(token) {
            return None;
        }
        (token, tail)
    };
    let tail = if tail.is_empty() {
        tail
    } else {
        tail.strip_prefix(';')?.trim_start()
    };
    Some((name, value, tail))
}

fn partial_parameters(mut text: &str) -> Option<(&str, usize, usize)> {
    let mut id = None;
    let mut number = None;
    let mut total = None;
    while !text.is_empty() {
        let (name, value, tail) = mime_parameter(text)?;
        text = tail;
        let slot = if name.eq_ignore_ascii_case("id") {
            &mut id
        } else if name.eq_ignore_ascii_case("number") {
            &mut number
        } else if name.eq_ignore_ascii_case("total") {
            &mut total
        } else {
            continue;
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let decimal = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<usize>().ok())
            .flatten()
    };
    let (number, total) = (decimal(number?)?, decimal(total?)?);
    (number > 0 && number <= total && total <= 65_536).then_some((id?, number, total))
}

// Bound the ranges and their packet witnesses together so even a stream
// made of short repeated dot lines fits the verifier's 2 MiB receipt limit
const MAIL_RECEIPT_ITEMS: usize = 16_384;

fn mail_body<'a>(
    stream: &Stream,
    bytes: &'a [u8],
    wire: ByteRange,
    flow: i64,
) -> Result<Option<(std::borrow::Cow<'a, [u8]>, Value)>> {
    let body = wire.slice(bytes).ok_or("missing message part")?;
    let mut ranges = Vec::new();
    let mut start = wire.offset;
    let mut offset = start;
    // The scanner has checked CRLF framing. Remove exactly the first dot
    // of each stuffed line, coalescing every intervening contiguous run
    for line in body.split_inclusive(|byte| *byte == b'\n') {
        if line.starts_with(b"..") {
            if start < offset {
                if ranges.len() >= MAIL_RECEIPT_ITEMS / 2 {
                    return Ok(None);
                }
                ranges.push(ByteRange::new(start, offset - start));
            }
            start = offset + 1;
        }
        offset += line.len();
    }
    ranges.push(ByteRange::new(start, offset - start));
    let mut witnesses = Vec::new();
    for range in &ranges {
        packet_span(*range, &stream.origins, &mut witnesses)?;
        if ranges.len() + witnesses.len() > MAIL_RECEIPT_ITEMS {
            return Ok(None);
        }
    }
    if ranges.as_slice() == [wire] {
        return Ok(Some((
            body.into(),
            json!({"flow":flow,"range":wire,"packets":witnesses}),
        )));
    }
    let mut data = Vec::new();
    data.try_reserve_exact(body.len())?;
    for range in &ranges {
        data.extend_from_slice(range.slice(bytes).ok_or("missing unstuffed SMTP range")?);
    }
    let link = json!({"flow":flow,"wire_range":wire,"transform":"smtp_dot_unstuff",
        "ranges":ranges,"packets":witnesses});
    Ok(Some((data.into(), link)))
}

// Parts are ordered by start, so a forward jump proves that an interval is
// missing. Keep checking overlaps after each gap without filling absent bytes
struct Assembly {
    body: Vec<u8>,
    next: usize,
    total: Option<usize>,
    previous: Option<String>,
    missing: bool,
}

impl Assembly {
    fn append_mail(&mut self, number: usize, part: &[u8], digest: String) -> Option<&'static str> {
        if number == 0 {
            return Some("invalid_sequence_number");
        }
        if number < self.next {
            // Equal repeats have their own receipts but contribute bytes only once
            return (self.previous.as_ref() != Some(&digest)).then_some("conflicting_parts");
        }
        if self.body.len().saturating_add(part.len()) > MAX_BYTES {
            return Some("assembly_byte_limit");
        }
        self.body.extend_from_slice(part);
        self.previous = Some(digest);
        self.next = number + 1;
        None
    }

    fn append_http(&mut self, start: usize, part: &[u8]) -> Option<&'static str> {
        // Ordered starts make the overlap a suffix of the current contiguous
        // run or a subrange of that suffix, even after earlier gaps
        let back = self.next.saturating_sub(start);
        let overlap = back.min(part.len());
        if back > self.body.len() {
            return Some("invalid_range");
        }
        let offset = self.body.len() - back;
        let (existing, suffix) = part.split_at(overlap);
        if self.body.get(offset..offset + overlap) != Some(existing) {
            return Some("conflicting_parts");
        }
        self.body.extend_from_slice(suffix);
        self.next = self.next.max(start + part.len());
        None
    }

    fn gap(&mut self, db: &Connection, kind: &str, key: &str, end: usize) -> Result<()> {
        if end > self.next {
            self.missing = true;
            let unit = if kind == "mail" {
                "sequence_number"
            } else {
                "byte"
            };
            // A separate receipt for each gap keeps memory independent of gap count
            issue(
                db,
                kind,
                json!({"key":key,"reason":"missing_parts","total":self.total,
                "missing":{"unit":unit,"start":self.next,"end_exclusive":end}}),
            )?;
        }
        Ok(())
    }
}

pub(super) fn assemble(db: &Connection, kind: &str, identity: &str) -> Result<Option<Vec<u8>>> {
    let mut stmt=db.prepare("SELECT start,total,body,sha,receipt FROM parts WHERE kind=?1 AND identity=?2 ORDER BY start,rowid")?;
    let mut rows = stmt.query(params![kind, identity])?;
    let is_mail = kind == "mail";
    let mut group = Assembly {
        body: Vec::new(),
        next: usize::from(is_mail),
        total: None,
        previous: None,
        missing: false,
    };
    let mut failed = false;
    while let Some(row) = rows.next()? {
        let start: usize = row.get(0)?;
        let length: usize = row.get(1)?;
        let part = row.get_ref(2)?.as_blob()?;
        let sha: String = row.get(3)?;
        if sha256(part) != sha {
            return Err("part checksum changed".into());
        }
        let source: Value = serde_json::from_str(row.get_ref(4)?.as_str()?)?;
        event(
            db,
            &json!({"stage":kind,"status":"completed","key":identity,"start":start,"length":part.len(),"total":length,"sha256":sha,"source":source}),
        )?;
        if failed {
            continue;
        }
        let problem = if *group.total.get_or_insert(length) != length {
            Some("inconsistent_total")
        } else if length > MAX_BYTES {
            Some("assembly_limit")
        } else if start > length || (!is_mail && part.len() > length - start) {
            Some("invalid_range")
        } else {
            group.gap(db, kind, identity, start)?;
            if is_mail {
                group.append_mail(start, part, sha)
            } else {
                group.append_http(start, part)
            }
        };
        if let Some(reason) = problem {
            issue(
                db,
                kind,
                json!({"key":identity,"reason":reason,"start":start,"total":length}),
            )?;
            failed = true;
        }
    }
    if failed {
        return Ok(None);
    }
    let total = group.total.ok_or("missing assembly inputs")?;
    group.gap(db, kind, identity, total + usize::from(is_mail))?;
    if group.missing {
        return Ok(None);
    }
    let body = group.body;
    let digest = sha256(&body);
    if kind == "http" && !super::http::matches_validator(identity, &digest) {
        issue(
            db,
            kind,
            json!({"key":identity,"reason":"validator_digest_mismatch","sha256":digest}),
        )?;
        return Ok(None);
    }
    event(
        db,
        &json!({"stage":"assembly","kind":kind,"key":identity,"bytes":body.len(),"sha256":digest,"status":"completed"}),
    )?;
    Ok(Some(body))
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/mail.rs"]
mod tests;
