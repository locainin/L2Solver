use super::common::{
    assert_invalid_state, checkpoint_record, checkpoint_record_mut, context, default_parser, fixed,
    nl, push, remove_checkpoint_fields, resume, set_checkpoint_field, set_record_field,
};
use l2_workbench::protocol::{
    MessageRole, ProtocolLimits, StreamMessageParser, StreamTransitionState,
};
use std::error::Error;

fn fixed_two_checkpoint() -> Result<serde_json::Value, Box<dyn Error>> {
    let mut parser = default_parser(fixed(2))?;
    push(&mut parser, 0, b"ab", 1, 40)?;
    Ok(serde_json::to_value(parser)?)
}

#[test]
fn parser_state_resumes_across_pages() -> Result<(), Box<dyn Error>> {
    let mut parser =
        StreamMessageParser::new(context(), true, false, nl(), ProtocolLimits::default())?;
    push(&mut parser, 0, b"first", 1, 40)?;
    let encoded = serde_json::to_vec(&parser)?;
    let mut resumed: StreamMessageParser = serde_json::from_slice(&encoded)?;
    push(&mut resumed, 5, b"\nsecond\n", 2, 54)?;
    resumed.finalize()?;
    let report = resumed.into_report()?;

    let payloads: Vec<_> = report.messages.iter().map(|m| m.bytes.as_slice()).collect();
    assert_eq!(payloads, [b"first\n".as_slice(), b"second\n".as_slice()]);
    assert!(
        report
            .messages
            .iter()
            .all(|m| m.generation_ambiguous && !m.sequence_ambiguous)
    );
    assert!(
        report
            .transitions
            .iter()
            .any(|t| t.state == StreamTransitionState::MessageBoundary)
    );
    Ok(())
}

#[test]
fn delimiter_cursor_and_legacy_checkpoints_resume() -> Result<(), Box<dyn Error>> {
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"first", 1, 40)?;
    let checkpoint = serde_json::to_value(parser)?;
    assert_eq!(
        checkpoint_record(&checkpoint, "candidates", 0)?.get("delimiter_scanned_to"),
        Some(&serde_json::json!(5))
    );
    let mut resumed = resume(checkpoint.clone())?;
    push(&mut resumed, 5, b"\nsecond\n", 2, 60)?;
    let payloads: Vec<_> = resumed
        .into_report()?
        .messages
        .into_iter()
        .map(|m| m.bytes)
        .collect();
    assert_eq!(payloads, [b"first\n".to_vec(), b"second\n".to_vec()]);

    // Legacy delimiter checkpoint without scanned cursor or version fields
    let mut legacy = checkpoint;
    remove_checkpoint_fields(&mut legacy, &["checkpoint_version", "pending_unparsed"])?;
    set_checkpoint_field(&mut legacy, "retained_bytes", serde_json::json!(5))?;
    checkpoint_record_mut(&mut legacy, "candidates", 0)?
        .as_object_mut()
        .ok_or("candidate is missing")?
        .remove("delimiter_scanned_to");
    let mut resumed = resume(legacy)?;
    push(&mut resumed, 5, b"\n", 2, 60)?;
    let report = resumed.into_report()?;
    assert_eq!(
        report.messages.first().map(|m| m.bytes.as_slice()),
        Some(&b"first\n"[..])
    );
    assert_eq!(report.messages.len(), 1);
    Ok(())
}

#[test]
fn legacy_no_counter_migrates_to_canonical_accounting() -> Result<(), Box<dyn Error>> {
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"head", 1, 40)?;
    let mut checkpoint = serde_json::to_value(parser)?;
    remove_checkpoint_fields(&mut checkpoint, &["checkpoint_version", "pending_unparsed"])?;
    set_checkpoint_field(&mut checkpoint, "retained_bytes", serde_json::json!(4))?;
    let mut resumed = resume(checkpoint)?;
    push(&mut resumed, 4, b"\n", 2, 50)?;
    let migrated = serde_json::to_value(resumed)?;

    assert_eq!(
        migrated.get("checkpoint_version"),
        Some(&serde_json::json!(1))
    );
    assert!(
        migrated
            .get("retained_bytes")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|bytes| bytes > 5)
    );
    Ok(())
}

#[test]
fn delimiter_checkpoint_rejects_already_scanned_and_unknown_version() -> Result<(), Box<dyn Error>>
{
    let mut parser = default_parser(nl())?;
    push(&mut parser, 0, b"first", 1, 40)?;
    let mut scanned = serde_json::to_value(parser)?;
    set_record_field(
        &mut scanned,
        "candidates",
        0,
        "buffer",
        serde_json::json!([102, 105, 114, 115, 116, 10]),
    )?;
    set_record_field(
        &mut scanned,
        "candidates",
        0,
        "delimiter_scanned_to",
        serde_json::json!(6),
    )?;
    for field in ["next_offset", "total_input_bytes", "retained_bytes"] {
        set_checkpoint_field(&mut scanned, field, serde_json::json!(6))?;
    }
    set_record_field(
        &mut scanned,
        "source_origins",
        0,
        "length",
        serde_json::json!(6),
    )?;
    assert_invalid_state(push(&mut resume(scanned)?, 6, b"next", 2, 60));

    let mut bad_version = serde_json::to_value(default_parser(nl())?)?;
    set_checkpoint_field(&mut bad_version, "checkpoint_version", serde_json::json!(3))?;
    assert_invalid_state(resume(bad_version)?.finalize());
    Ok(())
}

#[test]
fn resumed_parser_rejects_out_of_bounds_buffer_and_forged_validation() -> Result<(), Box<dyn Error>>
{
    let mut parser = default_parser(fixed(3))?;
    push(&mut parser, 0, b"ab", 1, 40)?;
    let mut checkpoint = serde_json::to_value(parser)?;
    set_record_field(
        &mut checkpoint,
        "candidates",
        0,
        "buffer_start",
        usize::MAX.into(),
    )?;

    let mut forged = checkpoint.clone();
    set_checkpoint_field(&mut forged, "needs_validation", false.into())?;
    assert!(serde_json::from_value::<StreamMessageParser>(forged).is_err());

    assert_invalid_state(push(&mut resume(checkpoint)?, 2, b"c", 2, 40));
    Ok(())
}

#[test]
fn rejects_tampered_metadata_and_duplicate_records() -> Result<(), Box<dyn Error>> {
    let base = fixed_two_checkpoint()?;
    let tampered_fields = [
        ("role", serde_json::to_value(MessageRole::Request)?),
        ("assumption", serde_json::json!("observed_protocol")),
        ("generation_ambiguous", serde_json::json!(true)),
        ("sequence_ambiguous", serde_json::json!(true)),
    ];
    for record_array in ["messages", "transitions"] {
        for (field, value) in &tampered_fields {
            let mut checkpoint = base.clone();
            set_record_field(&mut checkpoint, record_array, 0, field, value.clone())?;
            assert_invalid_state(push(&mut resume(checkpoint)?, 2, b"cd", 2, 40));
        }
    }

    // Duplicate message + transition with matching retained byte bump
    let mut dup_both = base.clone();
    let msg = checkpoint_record(&dup_both, "messages", 0)?.clone();
    let tr = checkpoint_record(&dup_both, "transitions", 0)?.clone();
    dup_both
        .get_mut("messages")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("messages are missing")?
        .push(msg);
    dup_both
        .get_mut("transitions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("transitions are missing")?
        .push(tr.clone());
    let retained = dup_both
        .get("retained_bytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or("retained bytes are missing")?;
    set_checkpoint_field(&mut dup_both, "retained_bytes", (retained + 2).into())?;
    assert_invalid_state(push(&mut resume(dup_both)?, 2, b"cd", 2, 40));

    // Duplicate message boundary transition alone
    let mut dup_transition = base;
    dup_transition
        .get_mut("transitions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("transitions are missing")?
        .push(tr);
    assert_invalid_state(push(&mut resume(dup_transition)?, 2, b"cd", 2, 40));
    Ok(())
}
