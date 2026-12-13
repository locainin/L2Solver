use super::support::{COMPLETE, OPEN_END, UNKNOWN_START, locate, slice};
use l2_workbench::application::{
    ByteRange, MAX_ENTRIES, MAX_HTTP_HEADER_BYTES, MAX_INPUT_BYTES, MAX_LINE_BYTES, ParseReport,
    ParseStatus, ParserBudget,
    http::{
        HttpBody, HttpFraming, HttpLineEnding, HttpMessage, HttpRequestMethod, HttpStart,
        decode_http, decode_http_with_methods,
    },
};

const OTHER: [Option<HttpRequestMethod>; 1] = [Some(HttpRequestMethod::Other)];

fn msg(report: &ParseReport<HttpMessage>, idx: usize) -> Result<&HttpMessage, &'static str> {
    report.findings.get(idx).ok_or("missing HTTP message")
}

fn assert_unsupported_all(report: &ParseReport<HttpMessage>, len: usize) {
    assert_eq!(report.status, ParseStatus::Unsupported);
    assert_eq!(report.findings.len(), 0);
    assert_eq!(report.unparsed, [ByteRange::new(0, len)]);
}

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
fn content_length_pipelining_dedup_partial_and_ambiguity() -> Result<(), &'static str> {
    let bytes = b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhelloGET /next HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    let rep = decode_http(bytes, COMPLETE);
    let (first, second) = (msg(&rep, 0)?, msg(&rep, 1)?);
    let HttpBody::Contiguous { range, complete } = &first.body else {
        return Err("expected contiguous body");
    };
    assert_eq!(
        (
            rep.status,
            rep.findings.len(),
            first.line_ending,
            *complete,
            first.status,
            second.status,
            first.framing,
        ),
        (
            ParseStatus::Complete,
            2,
            HttpLineEnding::CrLf,
            true,
            ParseStatus::Complete,
            ParseStatus::Complete,
            HttpFraming::ContentLength { expected: 5 },
        )
    );
    assert_eq!(
        (*range, slice(bytes, *range)?),
        (locate(bytes, b"hello")?, b"hello".as_slice())
    );
    assert!(matches!(&second.body, HttpBody::Empty));

    // Unique duplicate Content-Length and incomplete Content-Length prefix.
    for (raw, exp_status, exp_len, exp_complete, exp_body) in [
        (
            &b"POST / HTTP/1.1\r\nContent-Length: 3, 03\r\n\r\nabc"[..],
            ParseStatus::Complete,
            3,
            true,
            &b"abc"[..],
        ),
        (
            &b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\ndata"[..],
            ParseStatus::Incomplete,
            8,
            false,
            &b"data"[..],
        ),
    ] {
        let rep = decode_http(raw, COMPLETE);
        let m = msg(&rep, 0)?;
        let HttpBody::Contiguous { range, complete } = &m.body else {
            return Err("expected contiguous body");
        };
        assert_eq!(
            (rep.status, m.framing, *complete, slice(raw, *range)?),
            (
                exp_status,
                HttpFraming::ContentLength { expected: exp_len },
                exp_complete,
                exp_body
            )
        );
    }

    // Conflicting Content-Length and Content-Length + Transfer-Encoding are ambiguous.
    for raw in [
        &b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc"[..],
        &b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
    ] {
        let rep = decode_http(raw, COMPLETE);
        let m = msg(&rep, 0)?;
        assert_eq!(
            (rep.status, rep.findings.len(), m.status, m.framing),
            (
                ParseStatus::Ambiguous,
                1,
                ParseStatus::Ambiguous,
                HttpFraming::Ambiguous
            )
        );
        assert!(matches!(&m.body, HttpBody::Unresolved { .. }));
    }
    Ok(())
}

#[test]
fn chunked_bodies_extensions_trailers_and_partial_tails() -> Result<(), &'static str> {
    let bytes = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Check: yes\r\n\r\n";
    let rep = decode_http(bytes, COMPLETE);
    let m = msg(&rep, 0)?;
    let HttpBody::Chunked {
        chunks,
        trailers,
        trailer_range,
        raw_remainder,
        complete,
    } = &m.body
    else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            m.framing,
            chunks.len(),
            trailers.len(),
            raw_remainder.is_none(),
            *complete
        ),
        (
            ParseStatus::Complete,
            HttpFraming::Chunked,
            2,
            1,
            true,
            true
        )
    );
    assert_eq!(slice(bytes, *chunks.first().ok_or("c0")?)?, b"Wiki");
    assert_eq!(slice(bytes, *chunks.get(1).ok_or("c1")?)?, b"pedia");
    assert_eq!(
        slice(bytes, (*trailer_range).ok_or("tr")?)?,
        b"X-Check: yes\r\n\r\n"
    );
    let tr = trailers.first().ok_or("trailer")?;
    assert_eq!(
        (slice(bytes, tr.name)?, slice(bytes, tr.value)?),
        (&b"X-Check"[..], &b"yes"[..])
    );

    // Extensions with quoted values.
    let ext = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value;note=\"a\\\"b\"\r\nWiki\r\n0\r\n\r\n";
    let rep = decode_http(ext, COMPLETE);
    let HttpBody::Chunked {
        chunks, complete, ..
    } = &msg(&rep, 0)?.body
    else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            *complete,
            slice(ext, *chunks.first().ok_or("c0")?)?
        ),
        (ParseStatus::Complete, true, &b"Wiki"[..])
    );
    Ok(())
}

#[test]
fn chunked_incomplete_and_lf_tails() -> Result<(), &'static str> {
    let partial = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc";
    let rep = decode_http(partial, COMPLETE);
    let m = msg(&rep, 0)?;
    let HttpBody::Chunked {
        raw_remainder,
        complete,
        ..
    } = &m.body
    else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            m.status,
            *complete,
            slice(partial, (*raw_remainder).ok_or("tail")?)?
        ),
        (
            ParseStatus::Incomplete,
            ParseStatus::Incomplete,
            false,
            &b"5\r\nabc"[..]
        )
    );

    let eof_chunk = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n";
    let rep = decode_http(eof_chunk, COMPLETE);
    let HttpBody::Chunked {
        chunks,
        raw_remainder,
        complete,
        ..
    } = &msg(&rep, 0)?.body
    else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            *complete,
            slice(eof_chunk, *chunks.first().ok_or("c0")?)?,
            *raw_remainder
        ),
        (
            ParseStatus::Incomplete,
            false,
            &b"Wiki"[..],
            Some(ByteRange::new(eof_chunk.len(), 0))
        )
    );

    let lf_chunk = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\nWiki\n0\n\n";
    let rep = decode_http(lf_chunk, COMPLETE);
    let m = msg(&rep, 0)?;
    let HttpBody::Chunked {
        raw_remainder,
        complete,
        ..
    } = &m.body
    else {
        return Err("expected chunked");
    };
    assert_eq!(
        (
            rep.status,
            m.status,
            *complete,
            slice(lf_chunk, raw_remainder.ok_or("tail")?)?
        ),
        (
            ParseStatus::Unsupported,
            ParseStatus::Unsupported,
            false,
            &b"4\nWiki\n0\n\n"[..]
        )
    );
    Ok(())
}

#[test]
fn response_framing_close_delimited_unpaired_head_and_informational() -> Result<(), &'static str> {
    let close_raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody";
    let comp = decode_http_with_methods(close_raw, COMPLETE, &OTHER);
    let cm = msg(&comp, 0)?;
    let HttpBody::Contiguous { range, complete } = &cm.body else {
        return Err("expected close-delimited body");
    };
    assert_eq!(
        (
            comp.status,
            cm.framing,
            *complete,
            slice(close_raw, *range)?
        ),
        (
            ParseStatus::Complete,
            HttpFraming::CloseDelimited,
            true,
            &b"body"[..]
        )
    );
    let open = decode_http_with_methods(close_raw, OPEN_END, &OTHER);
    assert_eq!(
        (open.status, msg(&open, 0)?.status),
        (ParseStatus::Incomplete, ParseStatus::Incomplete)
    );

    // Unpaired response body is ambiguous.
    let unpaired = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata";
    let rep = decode_http(unpaired, COMPLETE);
    let m = msg(&rep, 0)?;
    let HttpBody::Unresolved { range } = &m.body else {
        return Err("expected unresolved body");
    };
    assert_eq!(
        (rep.status, m.status, m.framing, slice(unpaired, *range)?),
        (
            ParseStatus::Ambiguous,
            ParseStatus::Ambiguous,
            HttpFraming::Ambiguous,
            &b"data"[..]
        )
    );

    // HEAD response preserves next response; 100 Continue does not consume method slot.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
    let rep = decode_http_with_methods(
        head,
        COMPLETE,
        &[
            Some(HttpRequestMethod::Head),
            Some(HttpRequestMethod::Other),
        ],
    );
    assert_eq!(
        (rep.status, rep.findings.len(), msg(&rep, 0)?.framing),
        (ParseStatus::Complete, 2, HttpFraming::NoBody)
    );
    assert!(matches!(
        (&msg(&rep, 0)?.body, &msg(&rep, 1)?.body),
        (HttpBody::Empty, HttpBody::Empty)
    ));

    let cont = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    let rep = decode_http_with_methods(cont, COMPLETE, &[Some(HttpRequestMethod::Head)]);
    assert_eq!((rep.status, rep.findings.len()), (ParseStatus::Complete, 2));
    assert!(matches!(&msg(&rep, 1)?.body, HttpBody::Empty));
    Ok(())
}

#[test]
fn connect_tunnel_bodyless_errors_and_switching_protocols() -> Result<(), &'static str> {
    let conn = b"HTTP/1.1 200 Connection Established\r\n\r\ntunnel bytes";
    let rep = decode_http_with_methods(conn, COMPLETE, &[Some(HttpRequestMethod::Connect)]);
    let m = msg(&rep, 0)?;
    let HttpBody::Tunnel { range } = &m.body else {
        return Err("expected tunnel");
    };
    assert_eq!(
        (
            rep.status,
            rep.findings.len(),
            m.framing,
            rep.unparsed.len(),
            m.range
        ),
        (
            ParseStatus::Complete,
            1,
            HttpFraming::Tunnel,
            0,
            ByteRange::new(0, range.offset)
        )
    );
    assert_eq!(slice(conn, *range)?, b"tunnel bytes");
    assert_eq!(
        slice(conn, m.range)?,
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    );

    for hdr in ["Content-Length: 5\r\n", "Transfer-Encoding: chunked\r\n"] {
        let raw = format!("HTTP/1.1 200 Connection Established\r\n{hdr}\r\ntunnel");
        let rep = decode_http_with_methods(
            raw.as_bytes(),
            COMPLETE,
            &[Some(HttpRequestMethod::Connect)],
        );
        let m = msg(&rep, 0)?;
        let HttpBody::Tunnel { range } = &m.body else {
            return Err("expected tunnel");
        };
        assert_eq!(
            (
                rep.status,
                m.status,
                m.framing,
                slice(raw.as_bytes(), *range)?
            ),
            (
                ParseStatus::Unsupported,
                ParseStatus::Unsupported,
                HttpFraming::Tunnel,
                &b"tunnel"[..]
            )
        );
    }

    // 101 Switching Protocols leaves trailing opaque bytes unparsed.
    let sw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example\r\n\r\nopaque frame";
    let rep = decode_http_with_methods(sw, COMPLETE, &OTHER);
    let m = msg(&rep, 0)?;
    let suffix = locate(sw, b"opaque frame")?;
    assert_eq!(
        (rep.status, rep.findings.len(), m.range, m.status),
        (
            ParseStatus::Unsupported,
            1,
            ByteRange::new(0, suffix.offset),
            ParseStatus::Complete
        )
    );
    assert!(matches!(&m.body, HttpBody::Empty));
    assert_eq!(
        (rep.unparsed.as_slice(), slice(sw, suffix)?),
        ([suffix].as_slice(), &b"opaque frame"[..])
    );
    Ok(())
}

#[test]
fn bodyless_responses_with_invalid_framing_keep_next() -> Result<(), &'static str> {
    for (first_raw, method, next_raw) in [
        (
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            Some(HttpRequestMethod::Other),
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some(HttpRequestMethod::Other),
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\n",
            Some(HttpRequestMethod::Head),
            "HTTP/1.1 204 No Content\r\n\r\n",
        ),
        (
            "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            Some(HttpRequestMethod::Other),
            "HTTP/1.1 204 No Content\r\n\r\n",
        ),
    ] {
        let raw = format!("{first_raw}{next_raw}");
        let rep = decode_http_with_methods(
            raw.as_bytes(),
            COMPLETE,
            &[method, Some(HttpRequestMethod::Other)],
        );
        let (m0, m1) = (msg(&rep, 0)?, msg(&rep, 1)?);
        assert_eq!(
            (
                rep.status,
                rep.findings.len(),
                m0.status,
                m0.framing,
                m1.status,
                rep.unparsed.len()
            ),
            (
                ParseStatus::Unsupported,
                2,
                ParseStatus::Unsupported,
                HttpFraming::NoBody,
                ParseStatus::Complete,
                0
            )
        );
        assert!(matches!(m0.body, HttpBody::Empty));
    }
    Ok(())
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

#[test]
fn lf_request_lines_headers_bodies() -> Result<(), &'static str> {
    let req = b"POST /upload HTTP/1.1\nHost: example.test\nContent-Length: 5\n\nhelloGET /next HTTP/1.1\nHost: example.test\n\n";
    let rep = decode_http(req, COMPLETE);
    let (m0, m1) = (msg(&rep, 0)?, msg(&rep, 1)?);
    let HttpStart::Request { method, target } = m0.start else {
        return Err("expected request");
    };
    let HttpBody::Contiguous { range, complete } = &m0.body else {
        return Err("expected contiguous body");
    };
    let host = m0.headers.first().ok_or("host")?;
    assert_eq!(
        (rep.status, m0.line_ending, *complete, m1.line_ending),
        (
            ParseStatus::Complete,
            HttpLineEnding::Lf,
            true,
            HttpLineEnding::Lf
        )
    );
    assert_eq!(
        (
            slice(req, method)?,
            slice(req, target)?,
            slice(req, host.value)?,
            slice(req, *range)?
        ),
        (
            &b"POST"[..],
            &b"/upload"[..],
            &b"example.test"[..],
            &b"hello"[..]
        )
    );

    let lf_response = b"HTTP/1.1 200 OK\nContent-Length: 4\n\nbody";
    let rep = decode_http_with_methods(lf_response, COMPLETE, &OTHER);
    let m = msg(&rep, 0)?;
    let HttpBody::Contiguous { range, complete } = &m.body else {
        return Err("expected contiguous body");
    };
    assert_eq!(
        (
            rep.status,
            m.line_ending,
            m.start,
            *complete,
            slice(lf_response, *range)?
        ),
        (
            ParseStatus::Complete,
            HttpLineEnding::Lf,
            HttpStart::Response { status_code: 200 },
            true,
            &b"body"[..]
        )
    );
    Ok(())
}

fn request_start_line(length: usize) -> Vec<u8> {
    let mut line = b"GET /".to_vec();
    line.resize(length.saturating_sub(b" HTTP/1.1".len()), b'x');
    line.extend_from_slice(b" HTTP/1.1");
    line
}

fn append_sized_headers(bytes: &mut Vec<u8>, line_lengths: [usize; 4]) {
    for (name, len) in [b"A: ", b"B: ", b"C: ", b"D: "].iter().zip(line_lengths) {
        bytes.extend_from_slice(*name);
        bytes.resize(
            bytes.len().saturating_add(len.saturating_sub(name.len())),
            b'a',
        );
        bytes.extend_from_slice(b"\r\n");
    }
}

fn assert_entry_budget_omission<T>(report: &ParseReport<T>, expected: ByteRange) {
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
