//! Exercise the file screener independently of capture and Case storage limits

use super::*;
use crate::workbench::recovery_executor::{Case, normal_policy, test_support::tiny_png};
use std::error::Error;

#[test]
fn page_boundaries_and_repeated_frames_keep_exact_ordinals() -> Result<(), Box<dyn Error>> {
    for frames in [1, 2, 31, 32, 33, 64, 65, 511] {
        screen_to_last_frame(frames)?;
    }
    Ok(())
}

#[test]
fn repeated_byte_search_limits_keep_every_gap() -> Result<(), Box<dyn Error>> {
    let mut policy = normal_policy(&Case::new())?;
    policy.transform_exploration.max_scan_work_bytes_per_input = 0;
    let mut probe = Probe::new(&policy, true, 0)?;
    let mut queue = super::super::FrameQueue::default();
    queue.push(serde_json::from_str("0")?, 1, 2, 1, 0, PAGE_BYTES)?;
    let part = queue.pending.pop_front().ok_or("missing partition")?;
    // Identical input is reusable only when its first search was conclusive
    let page = probe.screen(&[0x81; PAGE_BYTES], &part, 1)?;
    assert_eq!(page.inconclusive, PAGE_BYTES);
    assert_eq!(page.gaps, [0xff; PAGE_BYTES / 8]);
    assert_eq!(page.selected, Vec::<usize>::new());
    Ok(())
}

#[test]
#[ignore = "optimized frame screening qualification via scripts/test-extraction.sh --frame-scale"]
fn hundred_million_occurrences() -> Result<(), Box<dyn Error>> {
    screen_to_last_frame(100_000_000)
}

fn screen_to_last_frame(frames: usize) -> Result<(), Box<dyn Error>> {
    const WIDTH: usize = 128;
    let policy = normal_policy(&Case::new())?;
    let mut probe = Probe::new(&policy, false, 0)?;
    // Keep memory independent of stream length. Every page contains repeated
    // plain negatives except for one known image on the last page
    let mut queue = super::super::FrameQueue::default();
    queue.push(serde_json::from_str("0")?, 1, 2, WIDTH, 0, frames)?;
    let mut part = queue.pending.pop_front().ok_or("missing partition")?;
    let mut page = [0x41; PAGE_BYTES];
    let png = tiny_png()?;
    let mut promoted = Vec::new();
    while part.next < frames {
        let count = (frames - part.next).min(PAGE_BYTES / WIDTH);
        let bytes = page.get_mut(..count * WIDTH).ok_or("invalid page length")?;
        if part.next + count == frames {
            let offset = (count - 1) * WIDTH;
            bytes
                .get_mut(offset..offset + png.len())
                .ok_or("image too large")?
                .copy_from_slice(&png);
        }
        let result = probe.screen(bytes, &part, 0)?;
        assert_eq!(result.inconclusive, 0);
        assert_eq!(result.gaps.len(), 0);
        part.negatives += count - result.selected.len();
        promoted.extend(result.selected);
        part.next += count;
    }
    assert_eq!(promoted, [frames - 1]);
    assert_eq!(part.negatives, frames - 1);
    Ok(())
}

#[test]
fn nested_decoding_returns_the_entire_tree_to_ordinary_execution() -> Result<(), Box<dyn Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let input = STANDARD.encode(b"0123456789abcdef");
    let policy = normal_policy(&Case::new())?;
    let mut probe = Probe::new(&policy, true, usize::MAX)?;
    probe.trace = Some(FrameTrace::default());
    // Even a nested decode with no known file signature must retain its
    // original evidence tree if further recipe work is available
    assert!(probe.check_frame(input.as_bytes(), 4)?);
    Ok(())
}

#[test]
fn decoded_frame_transform_keeps_its_context_even_without_a_file() -> Result<(), Box<dyn Error>> {
    let policy = normal_policy(&Case::new())?;
    let mut probe = Probe::new(&policy, true, usize::MAX)?;
    probe.contextual = true;
    let bytes = b"808182838485868788898a8b8c8d8e8f";
    for materialized in [false, true] {
        probe.trace = materialized.then(FrameTrace::default);
        assert!(probe.check_frame(bytes, 4)?);
        assert!(!probe.check_frame(&[0x81; 16], 4)?);
    }
    Ok(())
}

#[test]
fn decoded_single_byte_outputs_are_terminal() -> Result<(), Box<dyn Error>> {
    let policy = normal_policy(&Case::new())?;
    let mut probe = Probe::new(&policy, true, usize::MAX)?;
    probe.contextual = true;
    probe.fixed_width = Some(2);
    probe.trace = Some(FrameTrace::default());
    // Hex decodes this region to one byte. It cannot contain a record's
    // disjoint identifier and sequence, even in a mixed cohort
    assert!(!probe.check_frame(b"81", 3)?);
    let trace = serde_json::to_value(probe.trace)?;
    assert_eq!(
        trace.pointer("/outputs/0/output_hex"),
        Some(&serde_json::json!("81"))
    );
    Ok(())
}

#[test]
fn contextual_page_retains_every_occurrence_and_blocked_reason() -> Result<(), Box<dyn Error>> {
    let policy = normal_policy(&Case::new())?;
    let mut queue = super::super::FrameQueue::default();
    queue.push(serde_json::from_str("0")?, 1, 2, 2, 3, 4)?;
    let part = queue.pending.pop_front().ok_or("missing partition")?;
    let mut probe = Probe::new(&policy, true, usize::MAX)?;
    probe.contextual = true;
    probe.fixed_width = Some(2);
    let bytes = b"818181\x81\x81";
    let page = probe.screen(bytes, &part, 3)?;
    assert_eq!(page.checked_frames, 3);
    assert_eq!(page.checked_bitmap, [0b111]);
    assert_eq!(page.inconclusive, 0);
    assert_eq!(page.selected.len(), 0);
    let checked = serde_json::to_value(page.checked)?;
    assert_eq!(
        checked.pointer("/recipes/0/steps/0/kind"),
        Some(&serde_json::json!("hex_decode"))
    );
    for (index, ordinal) in (3..6).enumerate() {
        let row = checked
            .pointer(&format!("/rows/{index}"))
            .ok_or("missing row")?;
        assert_eq!(row.get(0), Some(&serde_json::json!(ordinal)));
        assert_eq!(row.get(1), Some(&serde_json::json!(0)));
        assert_eq!(row.get(2), Some(&serde_json::json!("81")));
    }
    for reason in ["depth_limit", "candidate_limit", "proposal_limit"] {
        probe.block = Some(reason);
        let blocked = probe.screen(bytes, &part, 3)?;
        assert_eq!(blocked.reason, Some(reason));
        assert_eq!(blocked.blocked, [0b111]);
        assert_eq!(blocked.gaps, [0b111]);
        assert_eq!(blocked.checked_frames, 0);
        assert_eq!(blocked.inconclusive, 3);
    }
    Ok(())
}

#[test]
fn contextual_witnesses_require_one_recipe_and_two_endings() -> Result<(), Box<dyn Error>> {
    let recipe = l2_workbench::derivation::Recipe {
        steps: vec![l2_workbench::derivation::Operation::HexDecode {}],
        constraints: Vec::new(),
    };
    let mut witnesses = terminal::Witnesses::default();
    assert!(!witnesses.terminal(&recipe, None, &[0x81])?);
    assert!(!witnesses.terminal(&recipe, Some(6), &[20, 21, 22])?);
    assert!(!witnesses.terminal(&recipe, Some(6), &[31, 32, 22])?);
    assert!(!witnesses.terminal(&recipe, Some(6), &[20, 21, 23])?);
    assert!(witnesses.terminal(&recipe, Some(6), &[20, 21, 24])?);
    // Possible length prefixes, larger siblings and viable fixed partitions
    // preserve the full contextual transform and its record applications
    assert!(!witnesses.terminal(&recipe, Some(6), &[2, 20, 21])?);
    assert!(!witnesses.terminal(&recipe, Some(12), &[20, 21, 22])?);
    assert!(!witnesses.terminal(&recipe, Some(8), &[20, 21, 22, 23])?);
    Ok(())
}

#[test]
fn repeated_terminal_rows_share_one_bounded_recipe() -> Result<(), Box<dyn Error>> {
    let mut checked = CheckedRows::default();
    let recipe = l2_workbench::derivation::Recipe {
        steps: vec![l2_workbench::derivation::Operation::HexDecode {}],
        constraints: Vec::new(),
    };
    let mut trace = FrameTrace::default();
    for ordinal in 0..32_000 {
        trace.record(recipe.clone(), &[0x81], 2);
        assert!(checked.retain(ordinal, &mut trace)?);
    }
    let bytes = serde_json::to_vec(&checked)?;
    assert!(bytes.len() <= 2 * 1024 * 1024);
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        body.get("recipes")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        body.pointer("/rows/31999"),
        Some(&serde_json::json!([31999, 0, "81", 2]))
    );
    Ok(())
}

#[test]
fn workbench_keeps_direct_json_for_checked_pages() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    let mut case = Case::new();
    let bytes = b"81".repeat(1024);
    let input = case.add_bytes_node("decoding_output", &bytes, Vec::new(), json!({}))?;
    let receipt = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({}),
    )?;
    let policy = normal_policy(&case)?;
    let mut probe = Probe::new(&policy, true, usize::MAX)?;
    probe.contextual = true;
    probe.fixed_width = Some(2);
    let mut queue = super::super::FrameQueue::default();
    queue.push(serde_json::from_str("0")?, input, receipt, 2, 0, 1024)?;
    let part = queue.pending.pop_front().ok_or("missing partition")?;
    let page = probe.screen(&bytes, &part, 3)?;
    page.retain_dispositions(&mut case, &part, 1024, false)?;
    let node = case.nodes().last().ok_or("missing page")?;
    let blob = node
        .blob
        .as_deref()
        .and_then(|id| case.blob(id))
        .ok_or("missing direct trace")?;
    let body: serde_json::Value = serde_json::from_slice(&blob.bytes)?;
    assert_eq!(body.pointer("/rows/1023/2"), Some(&json!("81")));
    let mut exported = Case::new();
    exported.add_bytes_node("decoding_output", &bytes, Vec::new(), json!({}))?;
    exported.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({}),
    )?;
    page.retain_dispositions(&mut exported, &part, 1024, true)?;
    let checked = exported.nodes().last().ok_or("missing exported trace")?;
    assert_eq!(checked.kind, "framing_transform_page");
    assert_eq!(checked.details.get("input_node"), Some(&json!(input)));
    assert_eq!(checked.details.get("receipt_node"), Some(&json!(receipt)));
    assert_eq!(
        body,
        crate::workbench::recovery_executor::test_support::published_transform_trace(
            &exported, checked.id
        )?
    );
    Ok(())
}
