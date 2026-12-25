use super::support::{COMPLETE, UNKNOWN_START, slice};
use l2_discovery::NetworkAddress;
use l2_workbench::application::ftp::{FtpCommandAction, FtpEndpoint, FtpKind};
use l2_workbench::application::{
    ByteRange, MAX_ENTRIES, MAX_LINE_BYTES, ParseStatus, ParserBudget, ftp::decode_ftp,
};

#[test]
fn invalid_controls_and_prefixes_reject_without_budget_omission() {
    for control in [0_u8, 9, 10, 13, 31, 127] {
        let mut input = b"NOOP ".to_vec();
        input.push(control);
        input.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES));
        let report = decode_ftp(&input, COMPLETE);
        assert_eq!(
            (
                report.status,
                report.budget_omissions.len(),
                report.findings.len(),
                report.unparsed.as_slice()
            ),
            (
                ParseStatus::Unsupported,
                0,
                0,
                [ByteRange::new(0, input.len())].as_slice()
            )
        );
    }

    for prefix in [
        b"<tag ".as_slice(),
        b"1x ".as_slice(),
        b"ABCDEFGHIJKLMNOPQ ".as_slice(),
    ] {
        let mut input = prefix.to_vec();
        input.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES));
        let report = decode_ftp(&input, COMPLETE);
        assert_eq!(
            (
                report.status,
                report.budget_omissions.len(),
                report.unparsed.as_slice()
            ),
            (
                ParseStatus::Unsupported,
                0,
                [ByteRange::new(0, input.len())].as_slice()
            )
        );
    }

    // Long printable continuation replies DO trip the line-bytes budget
    let mut long_reply = b"220-first line\r\n<tag ".to_vec();
    long_reply.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES));
    let report = decode_ftp(&long_reply, COMPLETE);
    assert_eq!(
        (
            report.status,
            report.budget_omissions.len(),
            report.budget_omissions.first().map(|o| o.budget)
        ),
        (ParseStatus::Unsupported, 1, Some(ParserBudget::LineBytes))
    );
}

#[test]
fn unfinished_crlf_and_interior_cr_boundary_cases() {
    let mut exact_cr = b"RETR ".to_vec();
    exact_cr.resize(MAX_LINE_BYTES, b'A');
    exact_cr.push(b'\r');
    let mut over_cr = b"RETR ".to_vec();
    over_cr.resize(MAX_LINE_BYTES + 1, b'A');
    over_cr.extend_from_slice(b"\rZ");

    for (input, expected) in [
        (b"NOOP\r".as_slice(), ParseStatus::Incomplete),
        (exact_cr.as_slice(), ParseStatus::Incomplete),
        (over_cr.as_slice(), ParseStatus::Unsupported),
    ] {
        let report = decode_ftp(input, COMPLETE);
        assert_eq!(
            (report.status, report.budget_omissions.len()),
            (expected, 0)
        );
    }
}

#[test]
fn transfer_commands_and_active_endpoints_extract_exact_ranges() -> Result<(), &'static str> {
    type ActiveCase<'a> = (&'a [u8], usize, FtpEndpoint, Option<&'a [u8]>);
    let bytes = b"RETR /pub/file name.bin\r\nSTOR ./incoming.bin\r\n";
    let report = decode_ftp(bytes, COMPLETE);
    assert_eq!(report.status, ParseStatus::Complete);
    for (idx, action, expected_arg) in [
        (
            0,
            FtpCommandAction::Retrieve,
            b"/pub/file name.bin".as_slice(),
        ),
        (1, FtpCommandAction::Store, b"./incoming.bin".as_slice()),
    ] {
        let line = report.findings.get(idx).ok_or("missing transfer command")?;
        let FtpKind::Command(cmd) = &line.kind else {
            return Err("expected FTP command");
        };
        assert_eq!(cmd.action, action);
        assert_eq!(
            slice(bytes, cmd.argument_range.ok_or("missing path")?)?,
            expected_arg
        );
    }

    // Active PORT, IPv6 EPRT, and alternate-delimiter EPRT
    let active_cases: [ActiveCase<'_>; 3] = [
        (
            b"PORT 203,0,113,7,195,80\r\nEPRT |2|2001:db8::7|6446|\r\n",
            0,
            FtpEndpoint {
                address: Some(NetworkAddress::Ipv4([203, 0, 113, 7])),
                port: 50_000,
            },
            Some(b"203,0,113,7,195,80"),
        ),
        (
            b"PORT 203,0,113,7,195,80\r\nEPRT |2|2001:db8::7|6446|\r\n",
            1,
            FtpEndpoint {
                address: Some(NetworkAddress::Ipv6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
                ])),
                port: 6446,
            },
            Some(b"|2|2001:db8::7|6446|"),
        ),
        (
            b"EPRT (1(192.0.2.5(21(\r\n",
            0,
            FtpEndpoint {
                address: Some(NetworkAddress::Ipv4([192, 0, 2, 5])),
                port: 21,
            },
            None,
        ),
    ];
    for (wire, idx, expected_ep, expected_arg) in active_cases {
        let report = decode_ftp(wire, COMPLETE);
        assert_eq!(report.status, ParseStatus::Complete);
        let line = report.findings.get(idx).ok_or("missing endpoint command")?;
        let FtpKind::Command(cmd) = &line.kind else {
            return Err("expected FTP command");
        };
        assert_eq!(
            (cmd.action, cmd.endpoint),
            (FtpCommandAction::ActiveEndpoint, Some(expected_ep))
        );
        if let Some(arg) = expected_arg {
            assert_eq!(slice(wire, cmd.argument_range.ok_or("missing arg")?)?, arg);
        }
    }
    Ok(())
}

#[test]
fn passive_and_multiline_replies_extract_optional_endpoints() -> Result<(), &'static str> {
    let bytes = b"227 Entering Passive Mode (203,0,113,8,195,80)\r\n229 Entering Extended Passive Mode (|||6446|)\r\n";
    let report = decode_ftp(bytes, COMPLETE);
    let FtpKind::Reply(pasv) = &report.findings.first().ok_or("missing PASV")?.kind else {
        return Err("expected 227 reply");
    };
    let FtpKind::Reply(epsv) = &report.findings.get(1).ok_or("missing EPSV")?.kind else {
        return Err("expected 229 reply");
    };
    assert_eq!(report.status, ParseStatus::Complete);
    assert_eq!(
        (pasv.code, pasv.endpoint),
        (
            227,
            Some(FtpEndpoint {
                address: Some(NetworkAddress::Ipv4([203, 0, 113, 8])),
                port: 50_000,
            })
        )
    );
    assert_eq!(
        (epsv.code, epsv.endpoint),
        (
            229,
            Some(FtpEndpoint {
                address: None,
                port: 6446
            })
        )
    );
    assert_eq!(
        slice(bytes, pasv.text_range)?,
        b"Entering Passive Mode (203,0,113,8,195,80)"
    );

    let multiline =
        b"227-Entering Passive Mode\r\n(203,0,113,8,195,80)\r\n227 Transfer socket ready\r\n";
    let report = decode_ftp(multiline, COMPLETE);
    let line = report.findings.first().ok_or("missing grouped reply")?;
    let FtpKind::Reply(reply) = &line.kind else {
        return Err("expected multiline reply");
    };
    assert_eq!(
        (
            report.findings.len(),
            line.status,
            reply.code,
            reply.multiline,
            reply.endpoint.map(|v| v.port)
        ),
        (1, ParseStatus::Complete, 227, true, Some(50_000))
    );
    assert_eq!(slice(multiline, line.range)?, multiline);
    Ok(())
}

#[test]
fn malformed_and_ambiguous_endpoints_are_not_selected() -> Result<(), &'static str> {
    for (bytes, expected_status, expected_arg) in [
        (
            b"PORT 203,0,113,7,256,1\r\n".as_slice(),
            ParseStatus::Unsupported,
            Some(b"203,0,113,7,256,1".as_slice()),
        ),
        (
            b"PORT 203,0,113,7,1,256\r\n",
            ParseStatus::Unsupported,
            None,
        ),
        (
            b"227 Passive (203,0,113,7,1,256)\r\n",
            ParseStatus::Unsupported,
            None,
        ),
        (
            b"227 Choices (203,0,113,7,195,80) or (203,0,113,8,195,81)\r\n",
            ParseStatus::Ambiguous,
            None,
        ),
    ] {
        let report = decode_ftp(bytes, COMPLETE);
        let line = report.findings.first().ok_or("missing endpoint line")?;
        assert_eq!(
            (report.status, line.status),
            (expected_status, expected_status)
        );
        match &line.kind {
            FtpKind::Command(cmd) => {
                assert_eq!(cmd.endpoint, None);
                if let Some(arg) = expected_arg {
                    assert_eq!(slice(bytes, cmd.argument_range.ok_or("missing arg")?)?, arg);
                }
            }
            FtpKind::Reply(reply) => assert_eq!(reply.endpoint, None),
            FtpKind::Other => return Err("malformed endpoint line lost its parsed kind"),
        }
    }
    Ok(())
}

#[test]
fn incomplete_ambiguous_and_budget_limited_ftp_streams() -> Result<(), &'static str> {
    let partial = b"RETR /path-without-terminator";
    let partial_rep = decode_ftp(partial, COMPLETE);
    assert_eq!(
        (partial_rep.status, partial_rep.unparsed.as_slice()),
        (
            ParseStatus::Incomplete,
            [ByteRange::new(0, partial.len())].as_slice()
        )
    );

    let multiline = b"220-Welcome\r\nAdditional text\r\n";
    let ml_rep = decode_ftp(multiline, COMPLETE);
    let finding = ml_rep.findings.first().ok_or("missing incomplete reply")?;
    assert_eq!(
        (ml_rep.status, finding.status),
        (ParseStatus::Incomplete, ParseStatus::Incomplete)
    );
    assert_eq!(slice(multiline, finding.range)?, multiline);

    let unknown = b"RETR /captured/path\r\n";
    let unk_rep = decode_ftp(unknown, UNKNOWN_START);
    let finding = unk_rep.findings.first().ok_or("candidate line discarded")?;
    assert_eq!(
        (unk_rep.status, finding.status),
        (ParseStatus::Ambiguous, ParseStatus::Ambiguous)
    );
    assert_eq!(slice(unknown, finding.range)?, unknown);
    assert!(matches!(finding.kind, FtpKind::Command(_)));

    // Entry count limit and max line length limit report exact unparsed suffixes
    let stream = b"NOOP\r\n".repeat(MAX_ENTRIES + 1);
    let report = decode_ftp(&stream, COMPLETE);
    let last_line = report.findings.last().ok_or("missing retained FTP line")?;
    let retained_end = last_line
        .range
        .offset
        .checked_add(last_line.range.length)
        .ok_or("line range overflow")?;
    let retained_length = stream
        .len()
        .checked_sub(retained_end)
        .ok_or("retained range exceeds fixture")?;
    assert_eq!(
        (
            report.status,
            report.findings.len(),
            report.unparsed.as_slice()
        ),
        (
            ParseStatus::Unsupported,
            MAX_ENTRIES,
            [ByteRange::new(retained_end, retained_length)].as_slice()
        )
    );

    let long_line = vec![b'A'; MAX_LINE_BYTES + 1];
    let long_rep = decode_ftp(&long_line, COMPLETE);
    assert_eq!(
        (long_rep.status, long_rep.unparsed.as_slice()),
        (
            ParseStatus::Unsupported,
            [ByteRange::new(0, long_line.len())].as_slice()
        )
    );
    Ok(())
}
