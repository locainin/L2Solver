use super::documents;

#[test]
fn keeps_incremental_revisions_and_separates_documents() {
    // Offsets are measured from each PDF header even inside an enclosing protocol
    let base = b"%PDF-1.7\n1 0 obj\n<< /Type /XRef /Size 2 /W [1 2 1] >>\nstream\nabcdefg\nendstream\nendobj\nstartxref\n9\n%%EOF\r\n";
    let update = format!(
        "xref\n0 1\n0000000000 65535 f\r\ntrailer\n<< /Size 2 /Prev 9 >>\nstartxref\n{}\n%%EOF\n",
        base.len()
    );
    let combined = [base.as_slice(), update.as_bytes(), b"gap", base].concat();
    let end = base.len() + update.len();
    assert_eq!(
        documents(&combined).collect::<Vec<_>>(),
        [0..end, end + 3..combined.len()]
    );
}

#[test]
fn handles_compact_stream_dictionaries() {
    let bytes = b"%PDF-1.7\n5 0 obj<</Type/XRef/Size 6/W[1 2 1]>>stream\nabc\nendstream\nendobj\nstartxref\n9\n%%EOF\n";
    assert!(super::is_document(bytes));
}

#[test]
fn keeps_outer_document_when_a_comment_looks_like_a_header() {
    let bytes = b"%PDF-1.7\n%PDF-1.4\nxref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n18\n%%EOF\n";
    assert!(super::is_document(bytes));
}

#[test]
fn repeated_footer_does_not_extend_a_document() {
    let original = b"%PDF-1.4\nxref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n9\n%%EOF\n";
    let framed = [original.as_slice(), b"suffix\nstartxref\n9\n%%EOF\n"].concat();
    assert_eq!(documents(&framed).next(), Some(0..original.len()));
}

#[test]
fn ignores_incomplete_and_misleading_markers() {
    for data in [
        b"%PDF-1.4\n%%EOF".as_slice(),
        b"%PDF-1.7\n0 0 obj\n<< >>\nendobj\nstartxref\n9\n%%EOF",
        b"%PDF-1.4\nxref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n9\n%%EO",
        b"%PDF-1.4\nxref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n9999999999999999999999\n%%EOF",
    ] {
        assert_eq!(documents(data).next(), None);
    }
}
