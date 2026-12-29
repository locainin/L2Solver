//! Locate file boundaries in contiguous bytes without decoding or rewriting payloads

use super::pdf;
use std::ops::Range;

pub(super) struct Candidate {
    pub range: Range<usize>,
    pub extension: &'static str,
    pub boundary: &'static str,
}

pub(super) fn candidates(bytes: &[u8]) -> impl Iterator<Item = Candidate> + '_ {
    pdf::documents(bytes).map(|range| Candidate {
        range,
        extension: "pdf",
        boundary: "pdf_startxref_eof",
    })
}

pub(super) fn whole(bytes: &[u8]) -> Option<&'static str> {
    pdf::is_document(bytes).then_some("pdf")
}
