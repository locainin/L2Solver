use super::support::{COMPLETE, locate};
use l2_workbench::application::{
    ParseStatus,
    http::{HttpBody, decode_http},
};

const HEAD: &str = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";

#[test]
fn whitespace_before_extensions_keeps_exact_data_ranges() -> Result<(), &'static str> {
    let input = format!(
        "{HEAD}4 \t; name = \"a\\\"b\" \t; flag\r\nDATA\r\n0\t; end = token\r\nX-End: yes\r\n\r\n"
    );
    let report = decode_http(input.as_bytes(), COMPLETE);
    let message = report.findings.first().ok_or("missing HTTP message")?;
    let HttpBody::Chunked {
        chunks,
        trailer_range,
        raw_remainder,
        complete,
        ..
    } = &message.body
    else {
        return Err("expected chunked body");
    };
    assert_eq!(report.status, ParseStatus::Complete);
    assert!(complete);
    assert!(raw_remainder.is_none());
    assert_eq!(chunks, &[locate(input.as_bytes(), b"DATA")?]);
    assert_eq!(
        *trailer_range,
        Some(locate(input.as_bytes(), b"X-End: yes\r\n\r\n")?)
    );
    Ok(())
}

#[test]
fn invalid_sizes_or_extension_tails_are_not_accepted() {
    for line in [
        "",
        " 4;name",
        "4 a;name",
        "4g;name",
        "4 ",
        "4 ;name ",
        "4 ;name=value\t",
        "4 ;name=\"unterminated",
        "4 ;name=\"quoted\"junk",
        "4 ;=value",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
    ] {
        let input = format!("{HEAD}{line}\r\nDATA\r\n0\r\n\r\n");
        let report = decode_http(input.as_bytes(), COMPLETE);
        assert_eq!(report.status, ParseStatus::Unsupported, "line: {line:?}");
        assert!(
            matches!(
                report.findings.first().map(|message| &message.body),
                Some(HttpBody::Chunked {
                    complete: false,
                    ..
                })
            ),
            "line: {line:?}"
        );
    }
}

#[test]
fn truncated_data_after_a_valid_spaced_extension_remains_incomplete() {
    let input = format!("{HEAD}4 ;name=value\r\nDAT");
    let report = decode_http(input.as_bytes(), COMPLETE);
    assert_eq!(report.status, ParseStatus::Incomplete);
    assert!(matches!(
        report.findings.first().map(|message| &message.body),
        Some(HttpBody::Chunked {
            complete: false,
            ..
        })
    ));
}

#[test]
fn many_chunks_leave_header_budget_for_trailers_and_next_message() -> Result<(), &'static str> {
    let mut wire = HEAD.as_bytes().to_vec();
    for n in 0..512 {
        wire.extend_from_slice(b"1\r\n");
        wire.push(u8::try_from(n % 251).map_err(|_| "byte")?);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\nX-End: yes\r\n\r\nGET /more HTTP/1.1\r\nHost: next.test\r\n\r\n");
    let report = decode_http(&wire, COMPLETE);
    assert_eq!(report.status, ParseStatus::Complete);
    assert_eq!(report.budget_omissions.len(), 0);
    assert_eq!(report.findings.len(), 2);
    let HttpBody::Chunked {
        chunks,
        trailers,
        complete: true,
        ..
    } = &report.findings.first().ok_or("head")?.body
    else {
        return Err("expected a complete chunked body");
    };
    assert_eq!(chunks.len(), 512);
    assert_eq!(trailers.len(), 1);
    for (n, range) in chunks.iter().enumerate() {
        assert_eq!(range.offset, HEAD.len() + n * 6 + 3);
        assert_eq!(
            range.slice(&wire),
            Some([u8::try_from(n % 251).map_err(|_| "byte")?].as_slice())
        );
    }
    Ok(())
}

#[test]
fn chunk_limit_admits_terminator_and_spans_messages() -> Result<(), &'static str> {
    use l2_workbench::application::{ParserBudget, http::MAX_HTTP_CHUNKS};
    let mut wire = HEAD.as_bytes().to_vec();
    for _ in 0..MAX_HTTP_CHUNKS {
        wire.extend_from_slice(b"1\r\na\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    wire.extend_from_slice(HEAD.as_bytes());
    let tail = wire.len();
    wire.extend_from_slice(b"1\r\nx\r\n0\r\n\r\n");
    let report = decode_http(&wire, COMPLETE);
    let [first, second] = report.findings.as_slice() else {
        return Err("missing messages");
    };
    assert!(matches!(
        first.body,
        HttpBody::Chunked {
            complete: true,
            terminal_chunk: Some(_),
            ..
        }
    ));
    assert!(matches!(
        second.body,
        HttpBody::Chunked {
            complete: false,
            terminal_chunk: None,
            ..
        }
    ));
    let [omission] = report.budget_omissions.as_slice() else {
        return Err("missing chunk budget");
    };
    assert_eq!(omission.budget, ParserBudget::HttpChunks);
    assert_eq!(omission.range.offset, tail);
    assert_eq!(omission.range.length, wire.len() - tail);
    Ok(())
}
