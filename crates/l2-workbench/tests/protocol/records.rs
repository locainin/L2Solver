mod assembly;
mod indexed;
mod parsing;

use crate::support::{TestResult, protocol::counted_schema};
use l2_workbench::protocol::{
    ByteField, HeaderParseTemplate, IntegerField, RecordAssemblyOutcome, RecordCount, RecordInput,
    RecordLengthMeaning, RecordLimits, RecordSchema, assemble_record_groups, parse_records,
};

const fn counted_payload_schema() -> RecordSchema {
    counted_schema(2, 4, 4)
}

const fn one_record_header_schema() -> RecordSchema {
    counted_schema(1, 1, 1)
}

const fn direct_schema(
    count: RecordCount,
    seq: IntegerField,
    length: IntegerField,
    data_offset: usize,
    length_meaning: RecordLengthMeaning,
    sequence_base: u64,
) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: seq,
        length,
        data_offset,
        length_meaning,
        sequence_base,
        terminal_sequence: None,
    }
}

fn schema_with_terminal_sequence(schema: &RecordSchema, terminal: u64) -> TestResult<RecordSchema> {
    let mut value = serde_json::to_value(schema)?;
    value
        .as_object_mut()
        .ok_or("record schema is not a JSON object")?
        .insert("terminal_sequence".to_owned(), serde_json::json!(terminal));
    Ok(serde_json::from_value(value)?)
}

fn counted_bytes(records: &[(&[u8], u32, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(records.len()).unwrap_or(u8::MAX)];
    for (id, seq, data) in records {
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
        bytes.extend_from_slice(data);
    }
    bytes
}

fn one_record_frame(id: u8, seq: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![1, id, seq, u8::try_from(payload.len())?];
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn template_for(bytes: &[u8], header_end: usize) -> TestResult<HeaderParseTemplate> {
    let limits = RecordLimits::default();
    let input = RecordInput::new(bytes);
    input
        .parse(&one_record_header_schema(), limits)?
        .header_only_template(&input, header_end, limits)?
        .ok_or_else(|| "canonical one-record report did not produce a header template".into())
}

fn parse_and_assemble(
    bytes: &[u8],
    schema: &RecordSchema,
    limits: RecordLimits,
) -> TestResult<RecordAssemblyOutcome> {
    Ok(assemble_record_groups(
        bytes,
        &parse_records(bytes, schema)?,
        limits,
    )?)
}
