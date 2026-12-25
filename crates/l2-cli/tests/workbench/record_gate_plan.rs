use super::super::{SchemaOffsetScope, prepare_schema_limits};
use super::{AnalysisRequest, LearningMessages, analysis_details};
use crate::workbench::recovery_executor::relational::DecodedFrameOutput;
use crate::workbench::recovery_executor::relational::record_gate::GateStatus;
use l2_workbench::protocol::{
    ByteRange, Direction, MessageContext, RecordBoundaryCue, RecordDiscoveryValidationBasis,
    RecordSchemaAnalysisReport, RecordSchemaDiscoveryReport, RecordSchemaProposalLimits,
    RecordSchemaProposalReport, RecordSchemaProposalValidationBasis,
};
use serde_json::Value;
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn analysis_details_retain_omitted_views_and_training_boundary_cues() {
    let proposal = proposal();
    let discovery = empty_report();
    let analysis = RecordSchemaAnalysisReport {
        proposal,
        discovery: Some(discovery),
        work_bytes: None,
    };
    let messages = LearningMessages {
        training: vec![&[]],
        heldout: Vec::new(),
        training_indices: Vec::new(),
        heldout_indices: Vec::new(),
        all_training_indices: Vec::new(),
        all_heldout_indices: Vec::new(),
        training_data_offsets: Vec::new(),
        learning_bytes: 0,
        eligible_input_bytes: 0,
        full_input_bytes: 0,
        training_session_count: 2,
    };
    let request = AnalysisRequest {
        label: "test",
        family_details: None,
        frame_indices: None,
        messages: &messages,
        inputs: &[],
        limits: RecordSchemaProposalLimits::default(),
        work_limit: 128,
        analysis_work_limit: 128,
        observer_work_limit: 0,
        observer: None,
        omitted_learning_messages: 0,
        job: None,
    };
    let details = analysis_details(&analysis, &request, GateStatus::Pending, 0, 0);

    assert_eq!(details.get("omitted_record_views"), Some(&Value::from(7)));
    assert_eq!(
        details
            .get("repeated_boundary_cues")
            .and_then(Value::as_array)
            .and_then(|cues| cues.first())
            .and_then(|cue| cue.get("message_index")),
        Some(&Value::from(1))
    );
}

fn single_training_messages(
    frames: &[DecodedFrameOutput],
    training_data_offsets: Vec<usize>,
    all_training_indices: Vec<usize>,
) -> Result<LearningMessages<'_>, Box<dyn Error>> {
    let first = frames.first().ok_or("missing fixture frame")?;
    let selected = first.bytes.len();
    let full = frames.iter().map(|item| item.bytes.len()).sum();
    let eligible = if all_training_indices.len() == frames.len() {
        full
    } else {
        selected
    };
    Ok(LearningMessages {
        training: vec![first.bytes.as_slice()],
        heldout: Vec::new(),
        training_indices: vec![0],
        heldout_indices: Vec::new(),
        all_training_indices,
        all_heldout_indices: Vec::new(),
        training_data_offsets,
        learning_bytes: selected,
        eligible_input_bytes: eligible,
        full_input_bytes: full,
        training_session_count: 1,
    })
}

#[test]
fn prepare_schema_limits_respects_offsets_scopes_and_eligible_bytes() -> TestResult {
    let default_offset = RecordSchemaProposalLimits::default().max_field_offset;

    for (label, frames, offsets, scope, expected_offset) in [
        (
            "offset 16 admitted without other frame",
            vec![frame(1, Some(16)), frame(2, Some(3))],
            vec![16],
            SchemaOffsetScope::PreservedHeader,
            16,
        ),
        (
            "empty preserved prefix does not cap at zero",
            vec![frame(1, Some(0))],
            Vec::new(),
            SchemaOffsetScope::PreservedHeader,
            15,
        ),
        (
            "full input scope preserves default offset",
            vec![frame(1, Some(10))],
            vec![10],
            SchemaOffsetScope::CompleteInput,
            default_offset,
        ),
    ] {
        let messages = single_training_messages(&frames, offsets, vec![0])?;
        let limits = prepare_schema_limits(
            RecordSchemaProposalLimits::default(),
            &frames,
            &[0],
            &messages,
            scope,
        )?;
        assert_eq!(limits.max_field_offset, expected_offset, "{label}");
    }

    let frames = [frame(1, None), frame(2, None)];
    let eligible_bytes = frames.iter().map(|item| item.bytes.len()).sum::<usize>();
    let messages = single_training_messages(&frames, Vec::new(), vec![0, 1])?;
    let limits = prepare_schema_limits(
        RecordSchemaProposalLimits::default(),
        &frames,
        &[0],
        &messages,
        SchemaOffsetScope::PreservedHeader,
    )?;
    assert_eq!(
        limits.discovery.record_limits.max_input_bytes,
        eligible_bytes
    );
    assert_eq!(
        limits.discovery.record_limits.max_output_bytes,
        eligible_bytes
    );
    Ok(())
}

fn frame(session: u64, preserved_header_end: Option<usize>) -> DecodedFrameOutput {
    let bytes = vec![0; 17];
    DecodedFrameOutput {
        context: MessageContext {
            source: "source".to_owned(),
            scope: "all".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        },
        input_node_id: session,
        seed_sample: session,
        session_order: 0,
        transformed_output_sha256: l2_workbench::sha256(&bytes),
        direction_node_id: session,
        episode_node_id: session,
        stream_offset: 0,
        candidate_index: 0,
        parser_format: l2_workbench::artifact::ArtifactValidationFormat::Png,
        expected_session_orders: vec![0],
        payload_range: ByteRange { start: 0, end: 1 },
        preserved_header_end,
        bytes,
    }
}

fn proposal() -> RecordSchemaProposalReport {
    RecordSchemaProposalReport {
        validation_basis: RecordSchemaProposalValidationBasis::DiscoveryOnly,
        training_message_count: 1,
        held_out_message_count: 0,
        candidate_space: None,
        candidate_combinations: Some(0),
        examined_field_checks: 0,
        omitted_field_checks: 0,
        examined_pair_checks: 0,
        omitted_pair_checks: 0,
        examined_length_checks: 0,
        omitted_length_checks: 0,
        omitted_record_views: 7,
        repeated_boundary_cues: vec![RecordBoundaryCue {
            message_index: 1,
            range: l2_workbench::protocol::ByteRange { start: 3, end: 5 },
        }],
        omitted_schema_combinations: Some(0),
        work_limit_reached: false,
        search_exhaustive_within_plan: false,
        limitations: ["test", "test"],
    }
}

fn empty_report() -> RecordSchemaDiscoveryReport {
    crate::workbench::recovery_executor::test_support::empty_record_discovery_report(
        RecordDiscoveryValidationBasis::TrainingOnly,
    )
}
