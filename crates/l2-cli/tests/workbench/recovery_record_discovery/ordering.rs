//! A compact replacement must retain the original ordering of whole streams

use super::super::super::sampling_tests::frame;
use super::{Case, IndexedRun, RecordCohortOrigin, retain_runs};
use serde_json::json;

#[test]
fn decoded_stream_offsets_restart_without_splitting_an_earlier_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let mut case = Case::new();
    let input = case.add_bytes_node("decoding_output", &[0x91; 16], Vec::new(), json!({}))?;
    let eager = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({}),
    )?;
    let paged = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({}),
    )?;
    let mut members = Vec::new();
    for (receipt, count) in [(eager, 2), (paged, 1)] {
        for index in 0..count {
            let mut member = frame(1, index, 4);
            member.receipt_node_id = receipt;
            member.stream_offset = member.stream_range.start;
            members.push(member);
        }
    }
    let template = members.last().ok_or("missing learning frame")?.clone();
    let run = IndexedRun {
        input_node: input,
        receipt_node: paged,
        first_frame: 1,
        end_frame: 4,
        promoted: 0,
        frame_width: 4,
        selected: 3,
        unknown: 0,
        template,
        ordinals: Vec::new(),
    };
    let origin = RecordCohortOrigin::Transformed {
        ancestry_id: "derived-2".into(),
    };
    let result = retain_runs(&mut case, &members, &[run], None, &origin)?;
    assert_eq!(
        result
            .iter()
            .map(|item| (item.receipt_node_id, item.frame_index))
            .collect::<Vec<_>>(),
        [(eager, 0), (eager, 1), (paged, 0)]
    );
    Ok(())
}
