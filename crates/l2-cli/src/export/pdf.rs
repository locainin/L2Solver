//! Locate PDF boundaries without interpreting page contents or running embedded actions

use std::ops::Range;

#[cfg(test)]
#[path = "../../tests/export/pdf.rs"]
mod tests;

fn header(bytes: &[u8]) -> bool {
    matches!(
        bytes.strip_prefix(b"%PDF-"),
        Some([b'1', b'.', b'0'..=b'7', b'\r' | b'\n', ..] | [b'2', b'.', b'0', b'\r' | b'\n', ..])
    )
}

// Keep the lookbehind bounded even for a payload full of bogus end markers
fn cross_reference(document: &[u8], revision_start: usize) -> Option<&[u8]> {
    let base = document.len().saturating_sub(128);
    let footer = document.get(base..)?.trim_ascii_end();
    let digits = footer
        .iter()
        .rposition(|b| !b.is_ascii_digit())?
        .checked_add(1)?;
    let (before, offset) = footer.split_at_checked(digits)?;
    if !before.last()?.is_ascii_whitespace() {
        return None;
    }
    let before = before.trim_ascii_end().strip_suffix(b"startxref")?;
    if !before.last()?.is_ascii_whitespace() {
        return None;
    }
    let offset = std::str::from_utf8(offset).ok()?.parse::<usize>().ok()?;
    // A repeated footer pointing at an earlier revision cannot extend the file
    if offset < revision_start {
        return None;
    }
    document.get(offset..base + before.len())
}

fn has_reference(document: &[u8], revision_start: usize) -> bool {
    let Some(reference) = cross_reference(document, revision_start) else {
        return false;
    };
    // Inspect only the table preamble and trailer, or the cross-reference stream dictionary
    let head = reference.split_at(reference.len().min(1024)).0;
    if head.first().is_none_or(u8::is_ascii_whitespace) {
        return false;
    }
    // The dictionary delimiter can immediately follow the object keyword
    let mut fields = head
        .split(|byte| byte.is_ascii_whitespace() || *byte == b'<')
        .filter(|part| !part.is_empty());
    let number = |field: Option<&[u8]>| field.is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let first = fields.next();
    if first == Some(b"xref") {
        let tail = reference.split_at(reference.len().saturating_sub(4096)).1;
        return number(fields.next())
            && number(fields.next())
            && tail.windows(7).any(|word| word == b"trailer")
            && tail.windows(5).any(|word| word == b"/Size");
    }
    number(first)
        && number(fields.next())
        && fields.next() == Some(b"obj")
        && head.windows(5).any(|word| word == b"/XRef")
        && head.windows(6).any(|word| word == b"stream")
}

/// Retain the last complete revision before the next header, including its line ending
pub(super) fn documents(bytes: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut first = None;
    let mut latest = None;
    let mut complete: Option<Range<usize>> = None;
    bytes
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'%')
        .map(|(i, _)| i)
        .chain(std::iter::once(bytes.len()))
        .filter_map(move |offset| {
            let rest = bytes.get(offset..)?;
            if rest.is_empty() {
                return complete.take();
            }
            if header(rest) {
                // A header can be a comment inside a document or follow a truncated file
                // Keep both possibilities without growing a list of untrusted offsets
                if complete.is_some() || first.is_none() {
                    first = Some(offset);
                }
                latest = Some(offset);
                return complete.take();
            }
            let suffix = rest.strip_prefix(b"%%EOF")?;
            let begin = first
                .into_iter()
                .chain(latest.filter(|s| Some(*s) != first))
                .find(|&start| {
                    let revision = complete
                        .as_ref()
                        .map_or(0, |prior| prior.end.saturating_sub(start));
                    bytes
                        .get(start..offset)
                        .is_some_and(|data| has_reference(data, revision))
                })?;
            let ending = match suffix {
                [b'\r', b'\n', ..] => 2,
                [b'\r' | b'\n', ..] => 1,
                _ => 0,
            };
            complete = Some(begin..bytes.len() - suffix.len() + ending);
            None
        })
}

pub(super) fn is_document(bytes: &[u8]) -> bool {
    header(bytes) && documents(bytes).next() == Some(0..bytes.len())
}
