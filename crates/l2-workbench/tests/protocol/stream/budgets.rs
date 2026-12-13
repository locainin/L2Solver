use super::common::{
    assert_too_large, context, default_parser, fixed, new_parser, nl, origin, push, resume,
};
use l2_workbench::protocol::{MessageOrigin, ProtocolError, ProtocolLimits, StreamMessageParser};
use l2_workbench::reconstruction::Origin;
use std::error::Error;

fn limits_report(max_report_bytes: usize) -> ProtocolLimits {
    ProtocolLimits {
        max_report_bytes,
        ..ProtocolLimits::default()
    }
}

fn accepts_two_frame_report(max_report_bytes: usize, origins: &[Origin]) -> bool {
    let Ok(mut parser) = new_parser(fixed(2), limits_report(max_report_bytes)) else {
        return false;
    };
    parser.push_chunk(0, b"abcd", origins).is_ok() && parser.into_report().is_ok()
}

fn minimum_two_frame_budget(origins: &[Origin]) -> Result<usize, Box<dyn Error>> {
    let (mut lower, mut upper) = (0, ProtocolLimits::default().max_report_bytes);
    if !accepts_two_frame_report(upper, origins) {
        return Err("default report budget did not accept the complete fixture".into());
    }
    while lower < upper {
        let middle = lower + (upper - lower) / 2;
        if accepts_two_frame_report(middle, origins) {
            upper = middle;
        } else {
            lower = middle + 1;
        }
    }
    Ok(lower)
}

#[test]
fn empty_parser_respects_report_budget() -> Result<(), Box<dyn Error>> {
    let baseline = default_parser(nl())?;
    let base_bytes = serde_json::to_value(&baseline)?
        .get("retained_bytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or("empty parser has no retained byte estimate")?;
    let exact_bytes = usize::try_from(base_bytes)?;

    let exact = new_parser(nl(), limits_report(exact_bytes))?;
    let mut resumed = resume(serde_json::to_value(exact)?)?;
    resumed.finalize()?;
    assert_eq!(resumed.into_report()?.messages.len(), 0);

    let one_less = exact_bytes
        .checked_sub(1)
        .ok_or("empty parser estimate must be nonzero")?;
    assert_too_large(StreamMessageParser::new(
        context(),
        false,
        false,
        nl(),
        limits_report(one_less),
    ));
    Ok(())
}

#[test]
fn budget_failures_leave_parser_state_unchanged() -> Result<(), Box<dyn Error>> {
    // Large context strings charged when recording frames
    let mut large_ctx = context();
    large_ctx.source = "s".repeat(4_096);
    let mut parser = StreamMessageParser::new(large_ctx, false, false, nl(), limits_report(8_192))?;
    let before = serde_json::to_value(&parser)?;
    assert_too_large(push(&mut parser, 0, b"x\n", 1, 40));
    assert_eq!(serde_json::to_value(parser)?, before);

    // Mid-stream gap exceeding budget
    let mut gap_parser = new_parser(nl(), limits_report(800))?;
    push(&mut gap_parser, 0, b"a", 1, 40)?;
    let before = serde_json::to_value(&gap_parser)?;
    assert_too_large(push(&mut gap_parser, 5, b"b", 2, 60));
    assert_eq!(serde_json::to_value(gap_parser)?, before);

    // Finalization gap exceeding budget
    let mut fin_parser = new_parser(nl(), limits_report(800))?;
    push(&mut fin_parser, 5, b"ab", 1, 40)?;
    let before = serde_json::to_value(&fin_parser)?;
    assert_too_large(fin_parser.finalize());
    assert_eq!(serde_json::to_value(fin_parser)?, before);
    Ok(())
}

#[test]
fn source_map_coverage_overflow_and_zero_packet_rules() -> Result<(), Box<dyn Error>> {
    // Incomplete coverage rejected without retaining messages
    let mut parser = default_parser(fixed(2))?;
    assert!(parser.push_chunk(0, b"ab", &[origin(4, 54, 0, 1)]).is_err());
    assert_eq!(parser.into_report()?.messages.len(), 0);

    // Overflowing extra origin rejected even when chunk bytes are covered
    let mut parser = default_parser(fixed(2))?;
    let origins = [origin(4, 50, 0, 2), origin(5, usize::MAX, 100, 2)];
    assert!(matches!(
        parser.push_chunk(0, b"ab", &origins),
        Err(ProtocolError::StreamOffsetOverflow)
    ));
    assert_eq!(parser.into_report()?.messages.len(), 0);

    // Zero-packet and zero-length origins are skipped during range validation
    let mut parser = default_parser(fixed(2))?;
    let skipped = [
        origin(0, usize::MAX, usize::MAX, 1),
        origin(5, usize::MAX, usize::MAX, 0),
        origin(4, 50, 0, 2),
    ];
    parser.push_chunk(0, b"ab", &skipped)?;
    let report = parser.into_report()?;
    let msg = report
        .messages
        .first()
        .ok_or("expected one parsed message")?;
    assert_eq!(
        msg.origins,
        [MessageOrigin {
            packet: 4,
            frame_offset: 50,
            message_offset: 0,
            length: 2,
        }]
    );

    // Overflowing frame leaves parser reusable for subsequent valid chunk
    let mut parser = default_parser(fixed(2))?;
    assert!(matches!(
        parser.push_chunk(0, b"ab", &[origin(1, usize::MAX, 0, 2)]),
        Err(ProtocolError::StreamOffsetOverflow)
    ));
    push(&mut parser, 0, b"ab", 1, 40)?;
    assert_eq!(parser.into_report()?.messages.len(), 1);
    Ok(())
}

#[test]
fn byte_limit_runs_before_source_map_and_origin_validation() -> Result<(), Box<dyn Error>> {
    let limits = ProtocolLimits {
        max_run_bytes: 1,
        max_total_bytes: 1,
        ..ProtocolLimits::default()
    };
    for origins in [[origin(4, 50, 0, 1)], [origin(4, usize::MAX, 0, 2)]] {
        let mut parser = new_parser(fixed(2), limits)?;
        assert!(matches!(
            parser.push_chunk(0, b"ab", &origins),
            Err(ProtocolError::RunTooLarge { .. })
        ));
        assert_eq!(parser.into_report()?.messages.len(), 0);
    }
    Ok(())
}

#[test]
fn duplicate_and_distinct_origins_budget_accurately() -> Result<(), Box<dyn Error>> {
    // Duplicate origin across chunks charged once
    let mut parser = new_parser(fixed(2), limits_report(1_200))?;
    let shared = origin(1, 40, 0, 2);
    parser.push_chunk(0, b"a", std::slice::from_ref(&shared))?;
    parser.push_chunk(1, b"b", &[shared.clone(), shared])?;
    assert_eq!(parser.into_report()?.input_bytes, 2);

    // Duplicate new origins within one chunk are deduplicated in exact budget
    let full = origin(1, 40, 0, 4);
    let exact = minimum_two_frame_budget(std::slice::from_ref(&full))?;
    let mut parser = new_parser(fixed(2), limits_report(exact))?;
    parser.push_chunk(0, b"abcd", &[full.clone(), full])?;
    let report = parser.into_report()?;
    assert_eq!((report.input_bytes, report.messages.len()), (4, 2));

    // Distinct overlapping origin rows reject before mutating parser state
    let adjacent = [origin(1, 40, 0, 2), origin(1, 42, 2, 2)];
    let overlapping = [origin(1, 40, 0, 2), origin(1, 40, 0, 4)];
    let max_budget = minimum_two_frame_budget(&adjacent)? + std::mem::size_of::<MessageOrigin>();
    assert!(accepts_two_frame_report(max_budget, &adjacent));

    let mut parser = new_parser(fixed(2), limits_report(max_budget))?;
    let before = serde_json::to_value(&parser)?;
    assert_too_large(parser.push_chunk(0, b"abcd", &overlapping));
    assert_eq!(serde_json::to_value(parser)?, before);
    Ok(())
}
