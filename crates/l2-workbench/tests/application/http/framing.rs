use super::helpers::{OTHER, msg};
use crate::application::support::{COMPLETE, OPEN_END, locate, slice};
use l2_workbench::application::{
    ByteRange, ParseStatus,
    http::{
        HttpBody, HttpFraming, HttpLineEnding, HttpRequestMethod, HttpStart, decode_http,
        decode_http_with_methods,
    },
};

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
        ..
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
