//! Locate file boundaries in contiguous bytes without decoding or rewriting payloads

mod av;
mod images;

use super::pdf;
use std::{ops::Range, path::Path};

// Use the exporter's boundary checks when screening a paged frame or its derivatives
pub fn contains_bounded_media(bytes: &[u8]) -> bool {
    candidates(bytes).next().is_some()
}

pub(super) struct Candidate {
    pub range: Range<usize>,
    pub extension: &'static str,
    pub boundary: &'static str,
}

// MP4 and boxed JPEG XL share ISO box headers and extended length encoding
fn read_box(bytes: &[u8]) -> Option<(&[u8; 4], &[u8], &[u8])> {
    let (size, rest) = bytes.split_first_chunk()?;
    let (kind, rest) = rest.split_first_chunk()?;
    let (length, payload) = match u32::from_be_bytes(*size) {
        // A box extending to EOF has no independent boundary
        0 => return None,
        1 => {
            let (large, rest) = rest.split_first_chunk()?;
            (u64::from_be_bytes(*large).checked_sub(16)?, rest)
        }
        size => (u64::from(size.checked_sub(8)?), rest),
    };
    let (body, tail) = payload.split_at_checked(usize::try_from(length).ok()?)?;
    Some((kind, body, tail))
}

// Dispatch by the fixed part of each signature before inspecting variable fields
fn at_start(bytes: &[u8]) -> Option<Candidate> {
    let (extension, boundary, length) = match bytes {
        [b'G', b'I', b'F', ..] => ("gif", "gif_trailer", images::gif(bytes)?),
        [0xff, 0xd8, ..] => ("jpg", "jpeg_eoi", images::jpeg(bytes)?),
        [0, 0, 0, 12, b'J', ..] => ("jxl", "jxl_codestream_box", images::jxl(bytes)?),
        [b'R', b'I', b'F', b'F', ..] => ("wav", "wave_riff_size", av::wav(bytes)?),
        [b'I', b'D', b'3', ..] | [0xff, 0xe0..=0xff, ..] => ("mp3", "mp3_frames", av::mp3(bytes)?),
        [_, _, _, _, b'f', b't', b'y', b'p', ..] => ("mp4", "mp4_boxes", av::mp4(bytes)?),
        _ => return None,
    };
    Some(Candidate {
        range: 0..length,
        extension,
        boundary,
    })
}

pub(super) fn candidates(bytes: &[u8]) -> impl Iterator<Item = Candidate> + '_ {
    let documents = pdf::documents(bytes).map(|range| Candidate {
        range,
        extension: "pdf",
        boundary: "pdf_startxref_eof",
    });
    // Stay outside a successfully bounded stream so each audio frame does not
    // become a separate copy of the remaining file
    let mut offset = 0;
    documents.chain(std::iter::from_fn(move || {
        while let Some(rest) = bytes.get(offset..).filter(|rest| rest.len() >= 8) {
            if let Some(mut file) = at_start(rest) {
                let end = offset + file.range.end;
                file.range = offset..end;
                offset = end;
                return Some(file);
            }
            offset += 1;
        }
        None
    }))
}

pub(super) fn whole(bytes: &[u8]) -> Option<&'static str> {
    if pdf::is_document(bytes) {
        return Some("pdf");
    }
    // A bare JPEG XL codestream has no independent end marker. Only suggest
    // this extension when a protocol or a container already delimits the bytes
    if bytes.starts_with(&[0xff, 0x0a]) && bytes.len() >= 8 {
        return Some("jxl");
    }
    at_start(bytes)
        .filter(|file| file.range.end == bytes.len())
        .map(|file| file.extension)
}

pub(super) fn note(bytes: &[u8], extension: Option<&str>, path: Option<&str>) -> Option<String> {
    if let Some(ext) = extension {
        let suffix = path.and_then(|p| Path::new(p).extension()?.to_str());
        let mut notes = Vec::new();
        if ext == "jxl" && bytes.starts_with(&[0xff, 0x0a]) {
            notes.push("possible bare JPEG XL (signature only)".to_owned());
        }
        if let Some(suffix) = suffix
            && !suffix.eq_ignore_ascii_case(ext)
            && !(ext == "jpg" && suffix.eq_ignore_ascii_case("jpeg"))
            && !(ext == "wav" && suffix.eq_ignore_ascii_case("wave"))
        {
            notes.push(format!("extension mismatch (content suggests .{ext})"));
        }
        return (!notes.is_empty()).then(|| notes.join(", "));
    }
    suspicious_header(bytes)
}

// Compare just the fixed header of an already delimited object. Never patch
// evidence or invent an endpoint from a near match in an arbitrary stream
fn suspicious_header(bytes: &[u8]) -> Option<String> {
    let signatures: &[(&str, &[u8])] = &[
        ("GIF", b"GIF87a"),
        ("GIF", b"GIF89a"),
        ("PNG", b"\x89PNG\r\n\x1a\n"),
        ("PDF", b"%PDF-"),
        ("JPEG XL", b"\0\0\0\x0cJXL \r\n\x87\n"),
    ];
    // A valid version must not be reported as a one-byte error in another version
    if !signatures
        .iter()
        .any(|(_, header)| bytes.starts_with(header))
    {
        for &(name, header) in signatures {
            if let Some(offset) = mismatch(bytes, header) {
                return Some(format!(
                    "possible {name} header differs at byte offset {offset}"
                ));
            }
        }
    }
    // Look past a replaced signature only when independent framing survives
    if bytes.ends_with(b";") && images::gif_body(bytes) == Some(bytes.len()) {
        return Some("possible GIF with a replaced header (intact block framing)".to_owned());
    }
    let (head, rest) = bytes.split_at_checked(6)?;
    if (rest.starts_with(b"JFIF\0") || rest.starts_with(b"Exif\0\0"))
        && !head.starts_with(b"\xff\xd8\xff")
    {
        if let Some(offset) = mismatch(head, b"\xff\xd8\xff") {
            return Some(format!(
                "possible JPEG header differs at byte offset {offset}"
            ));
        }
        if bytes.ends_with(b"\xff\xd9") {
            return Some(
                "possible JPEG with a replaced header (identifier and end marker)".to_owned(),
            );
        }
    }
    None
}

fn mismatch(bytes: &[u8], header: &[u8]) -> Option<usize> {
    let mut offsets = bytes
        .get(..header.len())?
        .iter()
        .zip(header)
        .enumerate()
        .filter_map(|(offset, (a, b))| (a != b).then_some(offset));
    let offset = offsets.next()?;
    offsets.next().is_none().then_some(offset)
}
