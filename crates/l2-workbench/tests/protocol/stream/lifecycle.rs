use super::common::{
    assert_invalid_state, context, default_parser, fixed, new_parser, nl, push, resume,
    set_checkpoint_field, set_record_field, sub_retained_bytes, transition_metadata_bytes,
};
use l2_workbench::protocol::{
    ByteOrder, FramingKind, LengthMeaning, ProtocolLimits, StreamTransitionState,
};
use std::error::Error;

fn set_gap_start(checkpoint: &mut serde_json::Value, start: usize) -> Result<(), Box<dyn Error>> {
    let gap = checkpoint
        .get_mut("transitions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("checkpoint has no transition list")?
        .iter_mut()
        .find(|t| t.get("state") == Some(&serde_json::json!("sequence_gap")))
        .ok_or("checkpoint has no sequence gap transition")?;
    gap.get_mut("stream_range")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("gap transition has no stream range")?
        .insert("start".to_owned(), serde_json::json!(start));
    Ok(())
}

fn remove_pre_gap_tail(checkpoint: &mut serde_json::Value) -> Result<(), Box<dyn Error>> {
    let transitions = checkpoint
        .get_mut("transitions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("checkpoint has no transition list")?;
    let idx = transitions
        .iter()
        .position(|t| {
            t.get("state") == Some(&serde_json::json!("unresolved_tail"))
                && t.get("stream_range").and_then(|r| r.get("start")) == Some(&serde_json::json!(0))
                && t.get("stream_range").and_then(|r| r.get("end")) == Some(&serde_json::json!(3))
        })
        .ok_or("checkpoint has no pre-gap tail")?;
    transitions.remove(idx);
    // Keep retained metadata accounting consistent so lifecycle validation is exercised
    sub_retained_bytes(checkpoint, transition_metadata_bytes(&context(), 1, 64))
}

#[test]
fn checkpoint_rejects_understated_input_count_with_and_without_gaps() -> Result<(), Box<dyn Error>>
{
    let limits_one = ProtocolLimits {
        max_run_bytes: 1,
        max_total_bytes: 1,
        ..ProtocolLimits::default()
    };
    let mut parser = new_parser(nl(), limits_one)?;
    push(&mut parser, 0, b"a", 1, 40)?;
    let mut checkpoint = serde_json::to_value(parser)?;
    set_checkpoint_field(&mut checkpoint, "total_input_bytes", serde_json::json!(0))?;
    assert_invalid_state(push(&mut resume(checkpoint)?, 1, b"b", 2, 40));

    let limits_two = ProtocolLimits {
        max_run_bytes: 2,
        max_total_bytes: 2,
        ..ProtocolLimits::default()
    };
    let mut gappy = new_parser(nl(), limits_two)?;
    push(&mut gappy, 0, b"a", 1, 40)?;
    push(&mut gappy, 3, b"b", 2, 40)?;
    let mut checkpoint = serde_json::to_value(gappy)?;
    set_checkpoint_field(&mut checkpoint, "total_input_bytes", serde_json::json!(0))?;
    assert_invalid_state(push(&mut resume(checkpoint)?, 4, b"c", 3, 40));
    Ok(())
}

#[test]
fn checkpoint_rejects_invalid_candidate_lifecycle_mutations() -> Result<(), Box<dyn Error>> {
    // Active candidate with truncated buffer
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"abc", 1, 40)?;
    let mut cp = serde_json::to_value(parser)?;
    set_record_field(&mut cp, "candidates", 0, "buffer", serde_json::json!([]))?;
    set_record_field(
        &mut cp,
        "candidates",
        0,
        "delimiter_scanned_to",
        serde_json::json!(0),
    )?;
    sub_retained_bytes(&mut cp, 3)?;
    assert_invalid_state(resume(cp)?.into_report());

    // Reactivated terminal length-prefix candidate
    let len_prefix = vec![FramingKind::LengthPrefix {
        offset: 0,
        width: 1,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::WholeMessage,
    }];
    let mut parser = default_parser(len_prefix)?;
    push(&mut parser, 0, b"\0", 1, 40)?;
    let mut cp = serde_json::to_value(parser)?;
    set_record_field(&mut cp, "candidates", 0, "active", serde_json::json!(true))?;
    assert_invalid_state(push(&mut resume(cp)?, 1, &[2, b'x'], 2, 40));

    // Inconsistent framing across candidate, messages, and transitions
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"a\n", 1, 40)?;
    let mut cp = serde_json::to_value(parser)?;
    let bad_framing = serde_json::to_value(FramingKind::FixedSize { bytes: 1 })?;
    set_record_field(&mut cp, "candidates", 0, "framing", bad_framing.clone())?;
    set_record_field(
        &mut cp,
        "candidates",
        0,
        "delimiter_scanned_to",
        serde_json::Value::Null,
    )?;
    set_record_field(&mut cp, "messages", 0, "framing", bad_framing.clone())?;
    set_record_field(&mut cp, "transitions", 0, "framing", bad_framing)?;
    assert_invalid_state(resume(cp)?.into_report());
    Ok(())
}

#[test]
fn resource_omission_limit_enforced_live_and_in_checkpoints() -> Result<(), Box<dyn Error>> {
    let limits = ProtocolLimits {
        max_samples: 1,
        ..ProtocolLimits::default()
    };
    let mut parser = new_parser(nl(), limits)?;
    push(&mut parser, 0, b"a\nb\n", 1, 40)?;
    let mut cp = serde_json::to_value(parser)?;
    set_checkpoint_field(&mut cp, "omitted_candidates", serde_json::json!(0))?;
    assert_invalid_state(resume(cp)?.into_report());

    let mut live = new_parser(fixed(2), limits)?;
    push(&mut live, 0, b"abcd", 1, 40)?;
    let report = live.into_report()?;
    assert_eq!(report.messages.len(), 1);
    let message = report
        .messages
        .first()
        .ok_or("sample-limited report has no retained message")?;
    assert_eq!(
        (message.stream_range.start, message.stream_range.end),
        (0, 2)
    );
    assert!(report.partial);
    assert!(report.transitions.iter().any(|t| {
        t.state == StreamTransitionState::ResourceOmitted
            && t.stream_range.start == 2
            && t.stream_range.end == 4
    }));
    Ok(())
}

#[test]
fn finalized_tail_rejects_noncanonical_and_mismatched_digests() -> Result<(), Box<dyn Error>> {
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"partial", 1, 40)?;
    parser.finalize()?;
    let base = serde_json::to_value(parser)?;

    for digest in [
        "z".repeat(64),
        l2_workbench::sha256(b"different retained bytes"),
    ] {
        let mut cp = base.clone();
        set_record_field(
            &mut cp,
            "transitions",
            0,
            "evidence_sha256",
            serde_json::json!(digest),
        )?;
        assert_invalid_state(resume(cp)?.into_report());
    }
    Ok(())
}

#[test]
fn gappy_checkpoints_reject_tampered_gap_and_tail_boundaries() -> Result<(), Box<dyn Error>> {
    // Shifted first sequence gap start
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"a\n", 1, 40)?;
    push(&mut parser, 4, b"x", 2, 40)?;
    let mut cp = serde_json::to_value(parser)?;
    set_gap_start(&mut cp, 1)?;
    set_checkpoint_field(&mut cp, "total_input_bytes", serde_json::json!(2))?;
    assert_invalid_state(resume(cp)?.finalize());

    // Missing pre-gap unresolved tail and shifted pending unparsed tail
    let mut gappy = default_parser(nl())?;
    push(&mut gappy, 0, b"old", 1, 40)?;
    push(&mut gappy, 6, b"new", 2, 40)?;
    let base = serde_json::to_value(gappy)?;

    let mut missing_tail = base.clone();
    remove_pre_gap_tail(&mut missing_tail)?;
    assert_invalid_state(resume(missing_tail)?.finalize());

    let mut shifted_pending = base;
    let pending = shifted_pending
        .get_mut("pending_unparsed")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("checkpoint has no pending unparsed tail")?;
    pending.insert("start".to_owned(), serde_json::json!(7));
    pending.insert("bytes".to_owned(), serde_json::json!([b'n', b'e']));
    sub_retained_bytes(&mut shifted_pending, 1)?;
    assert_invalid_state(resume(shifted_pending)?.finalize());
    Ok(())
}
