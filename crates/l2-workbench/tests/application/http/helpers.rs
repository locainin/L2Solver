use l2_workbench::application::{
    ByteRange, ParseReport, ParseStatus, ParserBudget,
    http::{HttpMessage, HttpRequestMethod},
};

pub(super) const OTHER: [Option<HttpRequestMethod>; 1] = [Some(HttpRequestMethod::Other)];

pub(super) fn msg(
    report: &ParseReport<HttpMessage>,
    idx: usize,
) -> Result<&HttpMessage, &'static str> {
    report.findings.get(idx).ok_or("missing HTTP message")
}

pub(super) fn assert_unsupported_all(report: &ParseReport<HttpMessage>, len: usize) {
    assert_eq!(report.status, ParseStatus::Unsupported);
    assert_eq!(report.findings.len(), 0);
    assert_eq!(report.unparsed, [ByteRange::new(0, len)]);
}

pub(super) fn request_start_line(length: usize) -> Vec<u8> {
    let mut line = b"GET /".to_vec();
    line.resize(length.saturating_sub(b" HTTP/1.1".len()), b'x');
    line.extend_from_slice(b" HTTP/1.1");
    line
}

pub(super) fn append_sized_headers(bytes: &mut Vec<u8>, line_lengths: [usize; 4]) {
    for (name, len) in [b"A: ", b"B: ", b"C: ", b"D: "].iter().zip(line_lengths) {
        bytes.extend_from_slice(*name);
        bytes.resize(
            bytes.len().saturating_add(len.saturating_sub(name.len())),
            b'a',
        );
        bytes.extend_from_slice(b"\r\n");
    }
}

pub(super) fn assert_entry_budget_omission<T>(report: &ParseReport<T>, expected: ByteRange) {
    assert_eq!(
        (report.status, report.budget_omissions.len()),
        (ParseStatus::Unsupported, 1)
    );
    assert!(
        report
            .budget_omissions
            .first()
            .is_some_and(|o| { o.budget == ParserBudget::Entries && o.range == expected })
    );
    assert_eq!(report.unparsed, [expected]);
}
