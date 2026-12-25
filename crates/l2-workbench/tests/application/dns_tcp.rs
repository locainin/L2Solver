use super::support::{
    COMPLETE, OPEN_END, UNKNOWN_START, append_dns_frame, dns_query, dns_tcp_frame, slice,
};
use l2_discovery::dns::{DnsErrorKind, MAX_MESSAGE_BYTES};
use l2_workbench::application::{
    ByteRange, MAX_ENTRIES, ParseStatus, ParserBudget, dns_tcp::decode_dns_tcp,
};

#[test]
fn length_prefixed_concatenated_and_recovered_dns_ranges() -> Result<(), &'static str> {
    let message = dns_query();
    let bytes = dns_tcp_frame(&message)?;
    let report = decode_dns_tcp(&bytes, COMPLETE);
    let frame = report
        .findings
        .first()
        .ok_or("missing DNS-over-TCP frame")?;
    assert_eq!(
        (
            report.status,
            frame.status,
            frame.frame_range,
            frame.prefix_range,
            frame.message_range,
            frame.message.as_ref().map(|v| v.id),
            frame.error.is_none(),
            report.unparsed.len()
        ),
        (
            ParseStatus::Complete,
            ParseStatus::Complete,
            ByteRange::new(0, bytes.len()),
            ByteRange::new(0, 2),
            ByteRange::new(2, message.len()),
            Some(0x1234),
            true,
            0
        )
    );
    assert_eq!(slice(&bytes, frame.message_range)?, message);

    // Concatenated valid frames preserve independent ranges
    let mut concat = Vec::new();
    let first = append_dns_frame(&mut concat, &message)?;
    let second = append_dns_frame(&mut concat, &message)?;
    let report = decode_dns_tcp(&concat, COMPLETE);
    assert_eq!(
        (report.status, report.findings.len()),
        (ParseStatus::Complete, 2)
    );
    assert_eq!(
        (
            report.findings.first().map(|v| v.frame_range),
            report.findings.get(1).map(|v| v.frame_range)
        ),
        (Some(first), Some(second))
    );
    assert!(report.findings.iter().all(|v| v.message.is_some()));

    // Malformed leading frame still preserves following valid DNS message
    let mut mixed = vec![0, 1, 0xff];
    let valid = append_dns_frame(&mut mixed, &message)?;
    let report = decode_dns_tcp(&mixed, COMPLETE);
    assert_eq!(
        (report.status, report.findings.len()),
        (ParseStatus::Unsupported, 2)
    );
    assert_eq!(
        (
            report.findings.first().map(|v| v.status),
            report.findings.get(1).map(|v| v.frame_range),
            report.findings.get(1).is_some_and(|v| v.message.is_some())
        ),
        (Some(ParseStatus::Unsupported), Some(valid), true)
    );
    Ok(())
}

#[test]
fn partial_tail_and_stream_boundary_modes() -> Result<(), &'static str> {
    // Partial prefix and partial message body report exact unparsed tails
    let prefix_report = decode_dns_tcp(&[0], COMPLETE);
    assert_eq!(
        (prefix_report.status, prefix_report.unparsed.as_slice()),
        (ParseStatus::Incomplete, [ByteRange::new(0, 1)].as_slice())
    );

    let msg_report = decode_dns_tcp(&[0, 8, 0x12, 0x34, 0, 0], COMPLETE);
    let frame = msg_report
        .findings
        .first()
        .ok_or("missing incomplete frame")?;
    assert_eq!(
        (
            msg_report.status,
            frame.status,
            frame.message_range,
            msg_report.unparsed.as_slice()
        ),
        (
            ParseStatus::Incomplete,
            ParseStatus::Incomplete,
            ByteRange::new(2, 4),
            [ByteRange::new(2, 4)].as_slice()
        )
    );

    // Unknown start marks frames ambiguous; open end keeps decoded frames complete
    let bytes = dns_tcp_frame(&dns_query())?;
    for (mode, report_status, frame_status) in [
        (
            UNKNOWN_START,
            ParseStatus::Ambiguous,
            ParseStatus::Ambiguous,
        ),
        (OPEN_END, ParseStatus::Incomplete, ParseStatus::Complete),
    ] {
        let report = decode_dns_tcp(&bytes, mode);
        let frame = report
            .findings
            .first()
            .ok_or("candidate frame was discarded")?;
        assert_eq!(
            (
                report.status,
                frame.status,
                frame.message.is_some(),
                frame.frame_range
            ),
            (
                report_status,
                frame_status,
                true,
                ByteRange::new(0, bytes.len())
            )
        );
    }
    Ok(())
}

#[test]
fn aggregate_entry_limit_and_zero_length_prefixes() -> Result<(), &'static str> {
    let message = dns_query();
    let mut bytes = Vec::new();
    for _ in 0..=MAX_ENTRIES {
        append_dns_frame(&mut bytes, &message)?;
    }
    let report = decode_dns_tcp(&bytes, COMPLETE);
    let expected_offset = MAX_ENTRIES
        .checked_mul(message.len() + 2)
        .ok_or("fixture offset overflow")?;
    assert_eq!(
        (
            report.status,
            report.findings.len(),
            report.unparsed.as_slice(),
            report.budget_omissions.len(),
            report.budget_omissions.first().map(|o| o.budget)
        ),
        (
            ParseStatus::Unsupported,
            MAX_ENTRIES,
            [ByteRange::new(expected_offset, message.len() + 2)].as_slice(),
            1,
            Some(ParserBudget::Entries)
        )
    );

    // Zero-length prefixes do not consume frame entry budgets, with or without a trailing frame
    let zero_prefix_bytes = (MAX_ENTRIES + 17)
        .checked_mul(2)
        .ok_or("zero-prefix length overflow")?;
    for with_trailing in [false, true] {
        let mut buf = vec![0; zero_prefix_bytes];
        let valid_frame = if with_trailing {
            Some(append_dns_frame(&mut buf, &message)?)
        } else {
            None
        };
        let report = decode_dns_tcp(&buf, COMPLETE);
        assert_eq!(
            (
                report.status,
                report.unparsed.as_slice(),
                report.findings.len(),
                report.budget_omissions.len(),
                report.findings.first().map(|f| f.frame_range),
            ),
            (
                ParseStatus::Unsupported,
                [ByteRange::new(0, zero_prefix_bytes)].as_slice(),
                usize::from(with_trailing),
                0,
                valid_frame,
            )
        );
        if with_trailing {
            assert!(report.findings.first().is_some_and(|f| f.message.is_some()));
        }
    }
    Ok(())
}

#[test]
fn impossible_and_oversized_dns_headers_do_not_trigger_budget_omissions() -> Result<(), &'static str>
{
    let impossible_count = u16::try_from(MAX_ENTRIES + 1)
        .map_err(|_| "DNS question count does not fit in the header")?;
    for (msg_len, qcount) in [(12, impossible_count), (MAX_MESSAGE_BYTES + 1, 4_000_u16)] {
        let mut message = vec![0; msg_len];
        message
            .get_mut(4..6)
            .ok_or("DNS header is missing the question count")?
            .copy_from_slice(&qcount.to_be_bytes());
        let bytes = dns_tcp_frame(&message)?;
        let report = decode_dns_tcp(&bytes, COMPLETE);
        let frame = report
            .findings
            .first()
            .ok_or("missing DNS/TCP candidate frame")?;
        assert_eq!(
            (frame.error.map(|e| e.kind), report.budget_omissions.len()),
            (Some(DnsErrorKind::Incomplete), 0)
        );
    }
    Ok(())
}
