use super::common::{
    assert_invalid_state, context, default_parser, nl, origin, push, remove_checkpoint_fields,
    resume, sub_retained_bytes, transition_metadata_bytes,
};
use l2_workbench::protocol::{
    ByteRange, FramingKind, StreamExtractionReport, StreamMessageParser, StreamTransitionState,
};
use l2_workbench::reconstruction::Origin;
use std::error::Error;

const fn multi_gap_origins() -> ([Origin; 1], [Origin; 1], [Origin; 1]) {
    (
        [origin(1, 40, 0, 3)],
        [origin(2, 50, 6, 4)],
        [origin(3, 70, 13, 3)],
    )
}

fn multi_gap_parser() -> Result<StreamMessageParser, Box<dyn Error>> {
    let (prefix, middle, last) = multi_gap_origins();
    let mut parser = default_parser(nl())?;
    parser.push_chunk(0, b"old", &prefix)?;
    parser.push_chunk(6, b"abcd", &middle)?;
    parser.push_chunk(13, b"xyz", &last)?;
    Ok(parser)
}

fn multi_gap_report(segmented: bool) -> Result<StreamExtractionReport, Box<dyn Error>> {
    if !segmented {
        return Ok(multi_gap_parser()?.into_report()?);
    }
    let (prefix, middle, last) = multi_gap_origins();
    let mut parser = default_parser(nl())?;
    parser.push_chunk(0, b"old", &prefix)?;
    parser.push_chunk(6, b"ab", &middle)?;
    let checkpoint = serde_json::to_vec(&parser)?;
    let mut resumed: StreamMessageParser = serde_json::from_slice(&checkpoint)?;
    resumed.push_chunk(8, b"cd", &middle)?;
    resumed.push_chunk(13, b"xyz", &last)?;
    Ok(resumed.into_report()?)
}

#[test]
fn sequence_gaps_preserve_observed_tails_without_inventing_frames() -> Result<(), Box<dyn Error>> {
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"partial", 1, 40)?;
    push(&mut parser, 12, b"later\n", 3, 40)?;
    parser.finalize()?;
    let report = parser.into_report()?;

    assert_eq!(report.messages.len(), 0);
    assert!(report.transitions.iter().any(|t| {
        t.state == StreamTransitionState::SequenceGap
            && !t.sequence_ambiguous
            && t.stream_range == ByteRange { start: 7, end: 12 }
            && t.evidence_sha256.is_none()
            && t.origins.is_empty()
    }));
    let tail = report
        .transitions
        .iter()
        .find(|t| {
            t.state == StreamTransitionState::UnresolvedTail
                && t.stream_range == ByteRange { start: 12, end: 18 }
        })
        .ok_or("post-gap bytes were not retained as an unresolved tail")?;
    assert_eq!(
        tail.evidence_sha256.as_deref(),
        Some(l2_workbench::sha256(b"later\n").as_str())
    );
    let tail_origin = tail.origins.first().ok_or("tail origin is missing")?;
    assert_eq!(tail.origins.len(), 1);
    assert_eq!(
        (
            tail_origin.packet,
            tail_origin.frame_offset,
            tail_origin.message_offset,
            tail_origin.length
        ),
        (3, 40, 0, 6)
    );
    Ok(())
}

#[test]
fn multiple_gaps_produce_independent_tails_across_segmentation() -> Result<(), Box<dyn Error>> {
    let coalesced = multi_gap_report(false)?;
    let segmented = multi_gap_report(true)?;

    assert_eq!(segmented.messages, coalesced.messages);
    assert_eq!(segmented.transitions, coalesced.transitions);
    assert_eq!(segmented.input_bytes, coalesced.input_bytes);
    assert_eq!(segmented.input_bytes, 10);

    let gap_ranges: Vec<_> = segmented
        .transitions
        .iter()
        .filter(|t| t.state == StreamTransitionState::SequenceGap)
        .map(|t| t.stream_range)
        .collect();
    assert_eq!(
        gap_ranges,
        [
            ByteRange { start: 3, end: 6 },
            ByteRange { start: 10, end: 13 }
        ]
    );

    let tails: Vec<_> = segmented
        .transitions
        .iter()
        .filter(|t| t.state == StreamTransitionState::UnresolvedTail)
        .collect();
    let tail_ranges: Vec<_> = tails.iter().map(|t| t.stream_range).collect();
    assert_eq!(
        tail_ranges,
        [
            ByteRange { start: 0, end: 3 },
            ByteRange { start: 6, end: 10 },
            ByteRange { start: 13, end: 16 },
        ]
    );
    assert_eq!(
        tails.get(1).and_then(|t| t.evidence_sha256.as_deref()),
        Some(l2_workbench::sha256(b"abcd").as_str())
    );
    assert_eq!(
        tails.get(2).and_then(|t| t.evidence_sha256.as_deref()),
        Some(l2_workbench::sha256(b"xyz").as_str())
    );
    Ok(())
}

#[test]
fn gap_checkpoints_reject_missing_tails_and_pending_bytes() -> Result<(), Box<dyn Error>> {
    // Removing middle post-gap tail with adjusted retained_bytes is still rejected
    let mut parser = multi_gap_parser()?;
    parser.finalize()?;
    let mut cp = serde_json::to_value(parser)?;
    let transitions = cp
        .get_mut("transitions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("checkpoint has no transitions")?;
    let idx = transitions
        .iter()
        .position(|t| {
            t.get("state") == Some(&serde_json::json!("unresolved_tail"))
                && t.get("stream_range").and_then(|r| r.get("start")) == Some(&serde_json::json!(6))
                && t.get("stream_range").and_then(|r| r.get("end")) == Some(&serde_json::json!(10))
        })
        .ok_or("checkpoint has no middle post-gap tail")?;
    let removed = transitions.remove(idx);
    let origins = removed
        .get("origins")
        .and_then(serde_json::Value::as_array)
        .ok_or("post-gap tail has no origins")?
        .len();
    let digest_len = removed
        .get("evidence_sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or("post-gap tail has no evidence digest")?
        .len();
    sub_retained_bytes(
        &mut cp,
        transition_metadata_bytes(&context(), origins, digest_len),
    )?;
    assert_invalid_state(resume(cp)?.finalize());

    // Dropping pending_unparsed (with or without legacy version removal) is rejected
    let mut gappy = default_parser(nl())?;
    push(&mut gappy, 0, b"old", 1, 40)?;
    push(&mut gappy, 6, b"new", 2, 60)?;
    let base = serde_json::to_value(gappy)?;
    for fields in [
        &["checkpoint_version", "pending_unparsed"][..],
        &["pending_unparsed"][..],
    ] {
        let mut mutated = base.clone();
        remove_checkpoint_fields(&mut mutated, fields)?;
        assert_invalid_state(resume(mutated)?.finalize());
    }
    Ok(())
}

#[test]
fn finalized_gappy_resume_and_competing_framings_share_observed_tails() -> Result<(), Box<dyn Error>>
{
    let mut parser = default_parser(nl())?;
    push(&mut parser, 4, b"tail", 2, 60)?;
    parser.finalize()?;
    let encoded = serde_json::to_vec(&parser)?;
    let resumed: StreamMessageParser = serde_json::from_slice(&encoded)?;
    let report = resumed.into_report()?;
    let tail = report
        .transitions
        .iter()
        .find(|t| {
            t.state == StreamTransitionState::UnresolvedTail
                && t.stream_range == ByteRange { start: 4, end: 8 }
        })
        .ok_or("finalized checkpoint lost its observed tail")?;
    assert_eq!(
        tail.evidence_sha256.as_deref(),
        Some(l2_workbench::sha256(b"tail").as_str())
    );
    assert_eq!(tail.origins.len(), 1);

    // Competing framings record matching gap and post-gap tail ranges
    let mut competing = default_parser(vec![
        FramingKind::Delimiter { byte: b'\n' },
        FramingKind::FixedSize { bytes: 2 },
    ])?;
    push(&mut competing, 0, b"old", 1, 40)?;
    push(&mut competing, 5, b"abcd", 2, 60)?;
    let report = competing.into_report()?;
    let gaps: Vec<_> = report
        .transitions
        .iter()
        .filter(|t| t.state == StreamTransitionState::SequenceGap)
        .collect();
    assert_eq!(gaps.len(), 2);
    assert!(
        gaps.iter()
            .all(|t| t.stream_range == ByteRange { start: 3, end: 5 })
    );
    let post_tails: Vec<_> = report
        .transitions
        .iter()
        .filter(|t| {
            t.state == StreamTransitionState::UnresolvedTail
                && t.stream_range == ByteRange { start: 5, end: 9 }
        })
        .collect();
    assert_eq!(post_tails.len(), 2);
    assert!(
        post_tails
            .iter()
            .all(|t| t.evidence_sha256.as_deref() == Some(l2_workbench::sha256(b"abcd").as_str()))
    );
    Ok(())
}
