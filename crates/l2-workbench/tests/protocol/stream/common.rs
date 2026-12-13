use l2_workbench::protocol::{
    Direction, FramingKind, MessageContext, MessageOrigin, ProtocolError, ProtocolLimits,
    StreamMessageParser, StreamTransition,
};
use l2_workbench::reconstruction::Origin;
use std::error::Error;

pub(super) fn context() -> MessageContext {
    MessageContext {
        source: "sha256:source".to_owned(),
        scope: "scope-1".to_owned(),
        session: 9,
        direction: Direction::FirstToSecond,
    }
}

pub(super) fn nl() -> Vec<FramingKind> {
    vec![FramingKind::Delimiter { byte: b'\n' }]
}

pub(super) fn fixed(bytes: usize) -> Vec<FramingKind> {
    vec![FramingKind::FixedSize { bytes }]
}

pub(super) const fn origin(
    packet: u32,
    frame_offset: usize,
    offset: usize,
    length: usize,
) -> Origin {
    Origin {
        packet,
        frame_offset,
        offset,
        length,
    }
}

pub(super) fn new_parser(
    framings: Vec<FramingKind>,
    limits: ProtocolLimits,
) -> Result<StreamMessageParser, Box<dyn Error>> {
    Ok(StreamMessageParser::new(
        context(),
        false,
        false,
        framings,
        limits,
    )?)
}

pub(super) fn default_parser(
    framings: Vec<FramingKind>,
) -> Result<StreamMessageParser, Box<dyn Error>> {
    new_parser(framings, ProtocolLimits::default())
}

pub(super) fn push(
    parser: &mut StreamMessageParser,
    offset: usize,
    bytes: &[u8],
    packet: u32,
    frame_offset: usize,
) -> Result<(), ProtocolError> {
    parser.push_chunk(
        offset,
        bytes,
        &[origin(packet, frame_offset, offset, bytes.len())],
    )
}

pub(super) const fn transition_metadata_bytes(
    context: &MessageContext,
    origin_count: usize,
    digest_bytes: usize,
) -> usize {
    std::mem::size_of::<StreamTransition>()
        + origin_count * std::mem::size_of::<MessageOrigin>()
        + context.source.len()
        + context.scope.len()
        + "candidate_framing".len()
        + digest_bytes
}

pub(super) fn set_checkpoint_field(
    checkpoint: &mut serde_json::Value,
    field: &str,
    value: serde_json::Value,
) -> Result<(), Box<dyn Error>> {
    checkpoint
        .as_object_mut()
        .ok_or("checkpoint is not an object")?
        .insert(field.to_owned(), value);
    Ok(())
}

pub(super) fn remove_checkpoint_fields(
    checkpoint: &mut serde_json::Value,
    fields: &[&str],
) -> Result<(), Box<dyn Error>> {
    let object = checkpoint
        .as_object_mut()
        .ok_or("checkpoint is not an object")?;
    for field in fields {
        object.remove(*field);
    }
    Ok(())
}

pub(super) fn checkpoint_record<'a>(
    checkpoint: &'a serde_json::Value,
    records: &str,
    index: usize,
) -> Result<&'a serde_json::Value, Box<dyn Error>> {
    checkpoint
        .get(records)
        .and_then(serde_json::Value::as_array)
        .and_then(|items| items.get(index))
        .ok_or_else(|| format!("missing {records} record {index}").into())
}

pub(super) fn checkpoint_record_mut<'a>(
    checkpoint: &'a mut serde_json::Value,
    records: &str,
    index: usize,
) -> Result<&'a mut serde_json::Value, Box<dyn Error>> {
    checkpoint
        .get_mut(records)
        .and_then(serde_json::Value::as_array_mut)
        .and_then(|items| items.get_mut(index))
        .ok_or_else(|| format!("missing {records} record {index}").into())
}

pub(super) fn set_record_field(
    checkpoint: &mut serde_json::Value,
    records: &str,
    index: usize,
    field: &str,
    value: serde_json::Value,
) -> Result<(), Box<dyn Error>> {
    checkpoint_record_mut(checkpoint, records, index)?
        .as_object_mut()
        .ok_or("checkpoint record is missing")?
        .insert(field.to_owned(), value);
    Ok(())
}

pub(super) fn sub_retained_bytes(
    checkpoint: &mut serde_json::Value,
    amount: usize,
) -> Result<(), Box<dyn Error>> {
    let retained = checkpoint
        .get("retained_bytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or("checkpoint retained byte count is missing")?;
    let next = usize::try_from(retained)?
        .checked_sub(amount)
        .ok_or("retained byte count underflow")?;
    set_checkpoint_field(checkpoint, "retained_bytes", serde_json::json!(next))
}

pub(super) fn resume(checkpoint: serde_json::Value) -> Result<StreamMessageParser, Box<dyn Error>> {
    Ok(serde_json::from_value(checkpoint)?)
}

pub(super) fn assert_invalid_state<T>(result: Result<T, ProtocolError>) {
    assert!(matches!(
        result.err(),
        Some(ProtocolError::InvalidParserState)
    ));
}

pub(super) fn assert_too_large<T>(result: Result<T, ProtocolError>) {
    assert!(matches!(
        result.err(),
        Some(ProtocolError::TotalBytesTooLarge { .. })
    ));
}
