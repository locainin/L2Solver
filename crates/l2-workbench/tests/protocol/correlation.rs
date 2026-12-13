use l2_workbench::protocol::{
    self, CorrelationStatus, Direction, MessageContext, MessageRole, MessageSample, ProtocolError,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn message_samples<'a>(messages: &[(&'a [u8], MessageRole)]) -> TestResult<Vec<MessageSample<'a>>> {
    messages
        .iter()
        .enumerate()
        .map(|(idx, &(bytes, role))| {
            Ok(MessageSample {
                sample: u64::try_from(idx.checked_add(1).ok_or("sample overflow")?)?,
                role,
                bytes,
                context: None,
            })
        })
        .collect()
}

#[test]
fn request_response_unique_unmatched_and_ambiguous_transitions() -> TestResult {
    // 1. Unique matches and unmatched response
    let basic = message_samples(&[
        (b"\x07a", MessageRole::Request),
        (b"b\x07", MessageRole::Response),
        (b"\x09c", MessageRole::Request),
        (b"d\x09", MessageRole::Response),
        (b"e\x0b", MessageRole::Response),
    ])?;
    let rep = protocol::correlate_fields(&basic, 0, 1, 1)?;
    let [d0] = rep.discovery.transitions.as_slice() else {
        return Err("expected 1 discovery transition".into());
    };
    let [h0, h1] = rep.holdout.transitions.as_slice() else {
        return Err("expected 2 holdout transitions".into());
    };
    assert_eq!(
        (d0.status, d0.request_sample),
        (CorrelationStatus::Unique, Some(1))
    );
    assert_eq!(
        (h0.status, h0.request_sample),
        (CorrelationStatus::Unique, Some(3))
    );
    assert_eq!(h1.status, CorrelationStatus::Unmatched);

    // 2. Competing pending requests stay ambiguous until resolved
    let competing = message_samples(&[
        (b"\x08a", MessageRole::Request),
        (b"\x08b", MessageRole::Request),
        (b"c\x08", MessageRole::Response),
        (b"d\x08", MessageRole::Response),
        (b"\x0ac", MessageRole::Request),
        (b"d\x0a", MessageRole::Response),
        (b"e\x0a", MessageRole::Response),
        (b"f\x0b", MessageRole::Response),
    ])?;
    let rep = protocol::correlate_fields(&competing, 0, 1, 1)?;
    let [da, db] = rep.discovery.transitions.as_slice() else {
        return Err("expected 2 discovery transitions".into());
    };
    assert_eq!(
        (
            da.status,
            da.candidate_count,
            db.status,
            rep.discovery.pending_requests
        ),
        (
            CorrelationStatus::Ambiguous,
            2,
            CorrelationStatus::Ambiguous,
            2
        )
    );
    let [hu, hm1, hm2] = rep.holdout.transitions.as_slice() else {
        return Err("expected 3 holdout transitions".into());
    };
    assert_eq!(
        (hu.status, hu.request_sample, hm1.status, hm2.status),
        (
            CorrelationStatus::Unique,
            Some(5),
            CorrelationStatus::Unmatched,
            CorrelationStatus::Unmatched
        )
    );
    Ok(())
}

#[test]
fn malformed_wide_and_bounded_preview_correlations() -> TestResult {
    // 1. Invalid width/range errors and untestable out-of-bounds fields
    let short = message_samples(&[
        (b"\x01", MessageRole::Request),
        (b"\x01", MessageRole::Response),
        (b"\x02", MessageRole::Request),
        (b"\x02", MessageRole::Response),
    ])?;
    assert!(matches!(
        protocol::correlate_fields(&short, 0, 0, 0),
        Err(ProtocolError::InvalidFieldWidth { .. })
    ));
    assert!(matches!(
        protocol::correlate_fields(&short, protocol::MAX_MESSAGE_BYTES, 0, 1),
        Err(ProtocolError::InvalidFieldRange { .. })
    ));
    let unt = protocol::correlate_fields(&short, 1, 1, 1)?;
    let ([du], [hu]) = (
        unt.discovery.transitions.as_slice(),
        unt.holdout.transitions.as_slice(),
    ) else {
        return Err("expected 1 untestable transition per partition".into());
    };
    assert_eq!(
        (
            unt.discovery.untestable_requests,
            du.status,
            unt.holdout.untestable_requests,
            hu.status
        ),
        (
            1,
            CorrelationStatus::Untestable,
            1,
            CorrelationStatus::Untestable
        )
    );

    // 2. Wide 24-byte selected field
    let field = vec![0x5a; 24];
    let wide = message_samples(&[
        (&field, MessageRole::Request),
        (&field, MessageRole::Response),
        (&field, MessageRole::Request),
        (&field, MessageRole::Response),
    ])?;
    let w_rep = protocol::correlate_fields(&wide, 0, 0, 24)?;
    assert!(
        w_rep
            .discovery
            .transitions
            .iter()
            .chain(&w_rep.holdout.transitions)
            .all(|t| t.status == CorrelationStatus::Unique)
    );

    // 3. Ambiguous preview caps at 16 with exact omitted count
    let mut prev: Vec<_> = (0..44)
        .map(|_| (b"\xaaQ".as_slice(), MessageRole::Request))
        .collect();
    prev.extend((0..4).map(|_| (b"R\xaa".as_slice(), MessageRole::Response)));
    let p_rep = protocol::correlate_fields(&message_samples(&prev)?, 0, 1, 1)?;
    let tr = p_rep
        .holdout
        .transitions
        .first()
        .ok_or("holdout transition")?;
    assert_eq!(
        (
            tr.status,
            tr.candidate_count,
            tr.candidate_requests.len(),
            tr.omitted_candidate_requests
        ),
        (CorrelationStatus::Ambiguous, 20, 16, 4)
    );
    Ok(())
}

#[test]
fn cross_session_preview_caps_at_sixteen_with_omitted_count() -> TestResult {
    // 4. Cross-session preview caps at 16 with exact omitted count
    let mut cross: Vec<_> = (1..=41)
        .map(|s| MessageSample {
            sample: s,
            role: MessageRole::Request,
            bytes: b"\xaaQ",
            context: Some(MessageContext {
                source: "capture".to_owned(),
                scope: "scope".to_owned(),
                session: s,
                direction: Direction::FirstToSecond,
            }),
        })
        .collect();
    cross.push(MessageSample {
        sample: 42,
        role: MessageRole::Response,
        bytes: b"R\xaa",
        context: Some(MessageContext {
            source: "capture".to_owned(),
            scope: "scope".to_owned(),
            session: 42,
            direction: Direction::SecondToFirst,
        }),
    });
    let c_rep = protocol::correlate_fields(&cross, 0, 1, 1)?;
    let tr = c_rep.holdout.transitions.first().ok_or("cross holdout")?;
    assert_eq!(
        (
            tr.status,
            tr.cross_session_equal_count,
            tr.equal_outside_context_requests.len(),
            tr.omitted_equal_outside_context_requests
        ),
        (CorrelationStatus::CrossSessionEqual, 20, 16, 4)
    );
    Ok(())
}
