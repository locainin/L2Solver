//! Bounded SMTP DATA framing for contiguous client streams

use super::{
    BudgetOmission, ByteRange, MAX_ENTRIES, MAX_INPUT_BYTES, MAX_LINE_BYTES, ParseContext,
    ParserBudget,
};

/// DATA contents in wire coordinates, excluding the terminating dot line
/// Completed ranges retain dot stuffing and their final CRLF
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Data {
    Complete(ByteRange),
    InvalidLines(ByteRange),
    MissingTerminator(ByteRange),
}

/// Recognize consecutive SMTP transactions following a HELO or EHLO greeting
/// Only a delimited body permits another envelope. Unknown commands stop the scan
pub fn messages(bytes: &[u8]) -> impl Iterator<Item = Data> + '_ {
    let mut rest = greeting(bytes).unwrap_or_default();
    std::iter::from_fn(move || transaction(bytes.len(), &mut rest)).fuse()
}

// A gap, ambiguous stream start or unfinished exchange leaves the normal FTP
// coverage decision intact. This checks framing only, without assigning identity
pub(crate) fn alternative(
    bytes: &[u8],
    context: ParseContext,
    omissions: &[BudgetOmission],
) -> Option<ByteRange> {
    let [omission] = omissions else {
        return None;
    };
    if omission.budget != ParserBudget::Entries
        || !context.start_known
        || !context.end_observed
        || bytes.len() > MAX_INPUT_BYTES
    {
        return None;
    }
    // Only one complete envelope qualifies for the established wire receipt
    let mut rest = greeting(bytes)?;
    let Data::Complete(range) = transaction(bytes.len(), &mut rest)? else {
        return None;
    };
    (omission.range.offset >= range.offset
        && (rest.is_empty() || rest.eq_ignore_ascii_case(b"QUIT\r\n")))
    .then_some(range)
}

fn greeting(mut rest: &[u8]) -> Option<&[u8]> {
    let greeting = command(&mut rest)?;
    [b"EHLO ", b"HELO "]
        .iter()
        .any(|verb| {
            argument(greeting, *verb).is_some_and(|name| name.iter().all(u8::is_ascii_graphic))
        })
        .then_some(rest)
}

fn transaction(length: usize, rest: &mut &[u8]) -> Option<Data> {
    if !path(command(rest)?, b"MAIL FROM:", true) {
        return None;
    }
    let mut recipients = 0;
    loop {
        let recipient = command(rest)?;
        if recipient.eq_ignore_ascii_case(b"DATA") {
            break;
        }
        if recipients == MAX_ENTRIES || !path(recipient, b"RCPT TO:", false) {
            return None;
        }
        recipients += 1;
    }
    if recipients == 0 {
        return None;
    }
    // A malformed message cannot supply bytes, but its terminator still
    // delimits the start of the next independently framed envelope
    let start = length - rest.len();
    let mut valid = true;
    while let Some(end) = memchr::memchr(b'\n', rest) {
        let offset = length - rest.len();
        let (raw, tail) = rest.split_at_checked(end + 1)?;
        *rest = tail;
        if raw == b".\r\n" {
            let range = ByteRange::new(start, offset - start);
            return Some(if valid {
                Data::Complete(range)
            } else {
                Data::InvalidLines(range)
            });
        }
        valid &=
            content(raw).is_some_and(|line| !line.starts_with(b".") || line.starts_with(b".."));
    }
    *rest = &[];
    Some(Data::MissingTerminator(ByteRange::new(
        start,
        length - start,
    )))
}

fn command<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = memchr::memchr(b'\n', rest.get(..MAX_LINE_BYTES + 2).unwrap_or(rest))?;
    let (raw, tail) = rest.split_at_checked(end + 1)?;
    *rest = tail;
    content(raw)
}

fn content(raw: &[u8]) -> Option<&[u8]> {
    let line = raw.strip_suffix(b"\r\n")?;
    (line.len() <= MAX_LINE_BYTES && memchr::memchr2(b'\r', 0, line).is_none()).then_some(line)
}

fn argument<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (head, value) = line.split_at_checked(prefix.len())?;
    (head.eq_ignore_ascii_case(prefix) && !value.is_empty()).then_some(value)
}

fn path(line: &[u8], prefix: &[u8], allow_empty: bool) -> bool {
    let Some(address) = argument(line, prefix)
        .and_then(|value| value.strip_prefix(b"<"))
        .and_then(|value| value.strip_suffix(b">"))
    else {
        return false;
    };
    (allow_empty || !address.is_empty())
        && address
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>'))
}
