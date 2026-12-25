use super::helpers::{
    OTHER, append_sized_headers, assert_entry_budget_omission, assert_unsupported_all, msg,
    request_start_line,
};
use crate::application::support::{COMPLETE, OPEN_END, UNKNOWN_START, slice};
use l2_workbench::application::{
    ByteRange, MAX_ENTRIES, MAX_HTTP_HEADER_BYTES, MAX_INPUT_BYTES, MAX_LINE_BYTES, ParseStatus,
    http::{HttpBody, HttpLineEnding, HttpStart, decode_http, decode_http_with_methods},
};

#[test]
fn line_budget_controls_and_boundaries() {
    for prefix in [b"GET /\0".as_slice(), b"GET / HTTP/1.1\r\nX: \0".as_slice()] {
        let mut input = prefix.to_vec();
        input.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES));
        let rep = decode_http(&input, COMPLETE);
        assert_unsupported_all(&rep, input.len());
        assert_eq!(rep.budget_omissions.len(), 0);
    }

    let mut exact_cr = b"GET / HTTP/1.1\r\nX: ".to_vec();
    exact_cr.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES - b"X: ".len()));
    exact_cr.push(b'\r');
    let rep = decode_http(&exact_cr, COMPLETE);
    assert_eq!(
        (rep.status, rep.budget_omissions.len()),
        (ParseStatus::Incomplete, 0)
    );

    let mut interior_cr = b"GET / HTTP/1.1\r\nX: ".to_vec();
    interior_cr.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES + 1 - b"X: ".len()));
    interior_cr.extend_from_slice(b"\rZ");
    let rep = decode_http(&interior_cr, COMPLETE);
    assert_eq!(
        (rep.status, rep.budget_omissions.len()),
        (ParseStatus::Unsupported, 0)
    );

    for (suffix, ending) in [
        (&b"\n\n"[..], HttpLineEnding::Lf),
        (&b"\r\n\r\n"[..], HttpLineEnding::CrLf),
    ] {
        let mut exact = request_start_line(MAX_LINE_BYTES);
        exact.extend_from_slice(suffix);
        let rep = decode_http(&exact, COMPLETE);
        assert_eq!(
            (rep.status, rep.findings.first().map(|m| m.line_ending)),
            (ParseStatus::Complete, Some(ending))
        );
    }

    let mut overlong_lf = request_start_line(MAX_LINE_BYTES.saturating_add(1));
    overlong_lf.extend_from_slice(b"\n\n");
    assert_unsupported_all(&decode_http(&overlong_lf, COMPLETE), overlong_lf.len());

    let unterminated = request_start_line(MAX_LINE_BYTES);
    let partial = decode_http(&unterminated, OPEN_END);
    assert_eq!(
        (partial.status, partial.findings.len()),
        (ParseStatus::Incomplete, 0)
    );
    assert_eq!(partial.unparsed, [ByteRange::new(0, unterminated.len())]);
}

#[test]
fn header_trailer_and_input_size_budgets() -> Result<(), &'static str> {
    let raw = b"GET / HTTP/1.1\r\n\r\n";
    let unk = decode_http(raw, UNKNOWN_START);
    assert_eq!(
        (unk.status, msg(&unk, 0)?.status, msg(&unk, 0)?.range),
        (
            ParseStatus::Ambiguous,
            ParseStatus::Ambiguous,
            ByteRange::new(0, raw.len())
        )
    );

    let mut oversized_hdr = b"GET / HTTP/1.1\r\nX-Long: ".to_vec();
    oversized_hdr.resize(MAX_HTTP_HEADER_BYTES + 1, b'a');
    assert_unsupported_all(&decode_http(&oversized_hdr, COMPLETE), oversized_hdr.len());

    // Relative per-message header budget (exact, over-limit, unterminated exact).
    let first = b"GET / HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    let build_msg = |lens: [usize; 4], terminate: bool| {
        let mut buf = first.to_vec();
        buf.extend_from_slice(b"GET /large HTTP/1.1\r\n");
        append_sized_headers(&mut buf, lens);
        if terminate {
            buf.extend_from_slice(b"\r\n");
        }
        buf
    };
    let exact = build_msg([8185, 8184, 8184, 8184], true);
    let exact_rep = decode_http(&exact, COMPLETE);
    assert_eq!(
        (exact_rep.status, exact_rep.findings.len()),
        (ParseStatus::Complete, 2)
    );

    let over = build_msg([8186, 8184, 8184, 8184], true);
    let over_rep = decode_http(&over, COMPLETE);
    assert_eq!(
        (over_rep.status, over_rep.findings.len()),
        (ParseStatus::Unsupported, 1)
    );
    assert_eq!(
        over_rep.unparsed,
        [ByteRange::new(first.len(), over.len() - first.len())]
    );

    let unterm = build_msg([8187, 8184, 8184, 8184], false);
    assert_eq!(unterm.len() - first.len(), MAX_HTTP_HEADER_BYTES);
    let unterm_rep = decode_http(&unterm, COMPLETE);
    assert_eq!(
        (unterm_rep.status, unterm_rep.findings.len()),
        (ParseStatus::Incomplete, 1)
    );
    assert_eq!(
        unterm_rep.unparsed,
        [ByteRange::new(first.len(), MAX_HTTP_HEADER_BYTES)]
    );

    // Chunk trailer exact limit vs overflow.
    let prefix = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    let mut exact_tr = prefix.to_vec();
    append_sized_headers(&mut exact_tr, [8190, 8189, 8189, 8190]);
    exact_tr.extend_from_slice(b"\r\n");
    let rep = decode_http(&exact_tr, COMPLETE);
    assert_eq!(rep.status, ParseStatus::Complete);
    assert!(matches!(
        &msg(&rep, 0)?.body,
        HttpBody::Chunked { complete: true, .. }
    ));

    let mut over_tr = prefix.to_vec();
    append_sized_headers(&mut over_tr, [8191, 8189, 8189, 8190]);
    over_tr.extend_from_slice(b"\r\n");
    let rep = decode_http(&over_tr, COMPLETE);
    let HttpBody::Chunked { raw_remainder, .. } = &msg(&rep, 0)?.body else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            slice(&over_tr, (*raw_remainder).ok_or("tail")?)?
        ),
        (ParseStatus::Unsupported, &b"\r\n"[..])
    );
    Ok(())
}

#[test]
fn validation_status_codes_malformed_fields_and_mixed_endings() -> Result<(), &'static str> {
    // Rejected inputs (whitespace header name, mixed line endings, invalid status lines).
    for raw in [
        &b"GET / HTTP/1.1\r\nBad Name: value\r\n\r\n"[..],
        &b"GET / HTTP/1.1\nHost: example.test\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nHost: example.test\n\n"[..],
        &b"HTTP/1.1 200\r\n\r\n"[..],
        &b"HTTP/1.1 200x\r\n\r\n"[..],
    ] {
        assert_unsupported_all(&decode_http(raw, COMPLETE), raw.len());
    }
    let bad_reason = b"HTTP/1.1 200 bad\x00reason\r\nContent-Length: 0\r\n\r\n";
    assert_unsupported_all(
        &decode_http_with_methods(bad_reason, COMPLETE, &OTHER),
        bad_reason.len(),
    );
    for code in ["000", "099", "600", "999"] {
        let raw = format!("HTTP/1.1 {code} Invalid\r\nContent-Length: 0\r\n\r\n");
        assert_unsupported_all(
            &decode_http_with_methods(raw.as_bytes(), COMPLETE, &OTHER),
            raw.len(),
        );
    }

    // Valid status boundaries and empty reason phrase after space.
    for (raw, expected) in [
        ("HTTP/1.1 100 Continue\r\n\r\n", 100_u16),
        ("HTTP/1.1 599 Unknown\r\nContent-Length: 0\r\n\r\n", 599),
        ("HTTP/1.1 200 \r\n\r\n", 200),
    ] {
        let rep = decode_http_with_methods(raw.as_bytes(), COMPLETE, &OTHER);
        assert_eq!((rep.status, rep.findings.len()), (ParseStatus::Complete, 1));
        assert_eq!(
            msg(&rep, 0)?.start,
            HttpStart::Response {
                status_code: expected
            }
        );
    }

    // Malformed chunk extension and malformed chunk trailer.
    for raw in [
        &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;=x\r\na\r\n0\r\n\r\n"[..],
        &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Value: bad\x01value\r\n\r\n"
            [..],
    ] {
        let rep = decode_http(raw, COMPLETE);
        let m = msg(&rep, 0)?;
        assert_eq!(
            (rep.status, m.status),
            (ParseStatus::Unsupported, ParseStatus::Unsupported)
        );
        assert!(matches!(
            &m.body,
            HttpBody::Chunked {
                complete: false,
                ..
            }
        ));
    }
    Ok(())
}

#[test]
fn input_and_nested_entry_budgets() -> Result<(), &'static str> {
    let oversized = vec![b'a'; MAX_INPUT_BYTES + 1];
    assert_eq!(
        (
            decode_http(&oversized, COMPLETE).status,
            decode_http(&oversized, COMPLETE).unparsed
        ),
        (
            ParseStatus::Unsupported,
            vec![ByteRange::new(0, oversized.len())]
        )
    );

    let mut stream = Vec::new();
    for _ in 0..=MAX_ENTRIES {
        stream.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
    }
    let rep = decode_http(&stream, COMPLETE);
    let last = rep.findings.last().ok_or("last")?;
    let end = last
        .range
        .offset
        .checked_add(last.range.length)
        .ok_or("ovf")?;
    let rem = stream.len().checked_sub(end).ok_or("sub")?;
    assert_eq!(
        (rep.status, rep.findings.len()),
        (ParseStatus::Unsupported, MAX_ENTRIES)
    );
    assert_eq!(rep.unparsed, [ByteRange::new(end, rem)]);

    let mut hdr_ovf = b"GET / HTTP/1.1\r\n".to_vec();
    for _ in 0..MAX_ENTRIES {
        hdr_ovf.extend_from_slice(b"X: y\r\n");
    }
    hdr_ovf.extend_from_slice(b"\r\n");
    assert_entry_budget_omission(
        &decode_http(&hdr_ovf, COMPLETE),
        ByteRange::new(0, hdr_ovf.len()),
    );

    let chunk_pre = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut chunk_ovf = chunk_pre.to_vec();
    for _ in 0..MAX_ENTRIES - 1 {
        chunk_ovf.extend_from_slice(b"1\r\na\r\n");
    }
    let first_unproc = chunk_pre.len() + (MAX_ENTRIES - 2) * 6;
    assert_entry_budget_omission(
        &decode_http(&chunk_ovf, COMPLETE),
        ByteRange::new(first_unproc, chunk_ovf.len() - first_unproc),
    );

    let tr_pre = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    let mut tr_ovf = tr_pre.to_vec();
    for _ in 0..MAX_ENTRIES - 2 {
        tr_ovf.extend_from_slice(b"X: y\r\n");
    }
    let first_unproc = tr_pre.len() + (MAX_ENTRIES - 3) * 6;
    assert_entry_budget_omission(
        &decode_http(&tr_ovf, COMPLETE),
        ByteRange::new(first_unproc, tr_ovf.len() - first_unproc),
    );
    Ok(())
}
