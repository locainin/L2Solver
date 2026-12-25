use super::*;
use crate::workbench::recovery_executor::relational::regression_frame;
use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, RecordCount, RecordLengthMeaning,
};
use std::error::Error;

const fn schema() -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset: 1,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 3,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

fn context<'a>(
    frames: &'a [DecodedFrameOutput],
    inputs: &'a [RecordInput<'a>],
    indices: &'a [usize],
    limits: RecordSchemaProposalLimits,
    artifact_policy: ArtifactValidationPolicy,
) -> SchemaScreenContext<'a> {
    SchemaScreenContext {
        frames,
        inputs,
        frame_indices: indices,
        limits,
        parser_format: ArtifactValidationFormat::Png,
        artifact_policy,
        work_limit: 1024 * 1024,
        job: None,
        structural_admission: None,
        full_input_bytes: 0,
    }
}

fn png_chunk(kind: [u8; 4], data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut chunk = u32::try_from(data.len())?.to_be_bytes().to_vec();
    chunk.extend_from_slice(&kind);
    chunk.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&kind);
    hasher.update(data);
    chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
    Ok(chunk)
}

#[test]
fn omitted_artifact_validation_is_pending_parser_omission() -> Result<(), Box<dyn Error>> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(png_chunk(
        *b"IHDR",
        &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0],
    )?);
    png.extend(png_chunk(*b"IEND", &[])?);
    let mut policy = ArtifactValidationPolicy::default();
    policy.png_limits.max_chunks = 1;
    let context = context(&[], &[], &[], RecordSchemaProposalLimits::default(), policy);
    let mut used = 0;
    let inspection = inspect_candidate_bytes(&png, &context, &mut used)?;
    // A parser budget omission must stay pending instead of looking like a contradiction
    assert!(!inspection.exact_artifact_match);
    assert!(inspection.parser_omission);
    assert!(inspection.pending);
    Ok(())
}

#[test]
fn hypothesis_parsing_enforces_cumulative_record_budget() -> Result<(), Box<dyn Error>> {
    let frames = [
        regression_frame(1, vec![b'A', 0, 1, b'a']),
        regression_frame(2, vec![b'A', 1, 1, b'b']),
        regression_frame(3, vec![b'A', 2, 1, b'c']),
    ];
    let inputs = frames
        .iter()
        .map(|frame| RecordInput::new(&frame.bytes))
        .collect::<Vec<_>>();
    let indices = [0, 1, 2];
    let hypothesis = RecordSchemaHypothesis {
        schema: schema(),
        training_message_count: 3,
        held_out_message_count: 0,
        training_record_count: 3,
        held_out_record_count: 0,
    };
    let mut limits = RecordSchemaProposalLimits::default();
    limits.discovery.record_limits.max_records = 2;
    let tight = context(
        &frames,
        &inputs,
        &indices,
        limits,
        ArtifactValidationPolicy::default(),
    );
    let mut work = RecordWorkBudget::new(1024 * 1024);
    // Each frame fits alone, but three frames together exceed the shared record budget
    assert!(matches!(
        parse_hypothesis_frames(&tight, &hypothesis, &mut work, false)?,
        ParseOutcome::Omitted
    ));
    limits.discovery.record_limits.max_records = 3;
    let roomy = context(
        &frames,
        &inputs,
        &indices,
        limits,
        ArtifactValidationPolicy::default(),
    );
    let mut work = RecordWorkBudget::new(1024 * 1024);
    assert!(matches!(
        parse_hypothesis_frames(&roomy, &hypothesis, &mut work, false)?,
        ParseOutcome::Complete(reports) if reports.len() == 3
    ));
    Ok(())
}
