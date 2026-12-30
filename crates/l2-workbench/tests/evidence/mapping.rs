use super::{TestResult, byte_mapping, bytes_node, node, range};
use l2_workbench::evidence::{
    ByteMapping, Case, CheckedByteMappingCursor, EvidenceError::InvalidSourceRange,
    MAX_BLOB_TOTAL_BYTES, MAX_NODES, SourceRange, clip_byte_mappings as clip,
};
use serde_json::{Value, json};
use std::ops::Range;

fn mappings(case: &mut Case) -> TestResult<Vec<ByteMapping>> {
    let source = case.add_source("bytes.bin", "file", 4, &"1".repeat(64), None)?;
    Ok(vec![
        byte_mapping(0, &source, None, 0, 1),
        byte_mapping(1, &source, None, 3, 1),
    ])
}

fn shapes(items: &[ByteMapping]) -> Vec<(usize, SourceRange)> {
    items.iter().map(|m| (m.offset, m.range.clone())).collect()
}

fn assert_cursor_matches(
    items: &[ByteMapping],
    frames: impl IntoIterator<Item = Range<usize>>,
) -> TestResult {
    let mut cursor = CheckedByteMappingCursor::new(items)?.ok_or("expected monotonic cursor")?;
    for frame in frames {
        let actual = cursor
            .clip_range(frame.clone())?
            .ok_or("expected supported frame")?;
        assert_eq!(shapes(&actual), shapes(&clip(items, frame)?));
    }
    Ok(())
}

#[test]
fn clipping_and_overflow_checks_behave_as_specified() -> TestResult {
    let mut case = Case::new();
    let items = mappings(&mut case)?;
    let clipped = clip(&items, 1..2)?;
    let [single] = clipped.as_slice() else {
        return Err("expected one clipped mapping".into());
    };
    assert_eq!(
        (
            single.offset,
            single.range.offset,
            single.range.length,
            single.range.packet
        ),
        (0, 3, 1, None)
    );

    let both = clip(&items, 0..2)?;
    let [first, second] = both.as_slice() else {
        return Err("expected both clipped mappings".into());
    };
    assert_eq!(
        (first.offset, first.range.offset, first.range.length),
        (0, 0, 1)
    );
    assert_eq!(
        (second.offset, second.range.offset, second.range.length),
        (1, 3, 1)
    );
    assert!(clip(&items, 2..3)?.is_empty());

    assert!(matches!(
        clip(
            &items,
            Range {
                start: usize::MAX,
                end: 1
            }
        ),
        Err(InvalidSourceRange)
    ));
    let source = case.add_source("other.bin", "file", 10, &"4".repeat(64), None)?;
    for bad in [
        byte_mapping(usize::MAX, &source, None, 0, 1),
        byte_mapping(0, &source, None, u64::MAX, 1),
    ] {
        let slice = std::slice::from_ref(&bad);
        assert!(matches!(
            CheckedByteMappingCursor::new(slice),
            Err(InvalidSourceRange)
        ));
        assert!(matches!(clip(slice, 0..1), Err(InvalidSourceRange)));
    }
    Ok(())
}

#[test]
fn cursor_matches_clipper_and_falls_back_on_unsorted_or_overlapping_inputs() -> TestResult {
    let mut case = Case::new();
    let source = case.add_source("bytes.bin", "file", 1_000, &"1".repeat(64), None)?;
    let dense: Vec<_> = (0..900)
        .step_by(3)
        .map(|off| {
            Ok::<_, std::num::TryFromIntError>(byte_mapping(
                off,
                &source,
                Some(u64::try_from(off / 3 + 1)?),
                u64::try_from(off + 100)?,
                2,
            ))
        })
        .collect::<Result<_, _>>()?;
    assert_cursor_matches(&dense, (0..300).map(|s| s * 3..s * 3 + 3))?;

    let gapped = vec![
        byte_mapping(0, &source, Some(1), 20, 9),
        byte_mapping(12, &source, Some(2), 80, 3),
        byte_mapping(16, &source, Some(3), 180, 6),
    ];
    assert_cursor_matches(
        &gapped,
        [0..4, 4..7, 7..10, 10..13, 13..16, 16..18, 18..20, 20..22],
    )?;

    let unsorted = vec![
        byte_mapping(5, &source, None, 5, 2),
        byte_mapping(1, &source, None, 1, 2),
    ];
    assert!(CheckedByteMappingCursor::new(&unsorted)?.is_none());
    assert_eq!(
        clip(&unsorted, 0..8)?
            .iter()
            .map(|m| m.offset)
            .collect::<Vec<_>>(),
        [5, 1]
    );

    let overlapping = vec![
        byte_mapping(0, &source, None, 0, 8),
        byte_mapping(5, &source, None, 20, 3),
    ];
    assert!(CheckedByteMappingCursor::new(&overlapping)?.is_none());
    assert_eq!(
        shapes(&clip(&overlapping, 4..7)?),
        vec![
            (0, range(&source, None, 4, 3)),
            (1, range(&source, None, 20, 2))
        ]
    );
    Ok(())
}

#[test]
fn mapped_bytes_receipts_json_validation_and_quota_atomicity() -> TestResult {
    let mut case = Case::new();
    let mapping = mappings(&mut case)?;
    let id = case.add_mapped_bytes_node("recovered", b"AB", &mapping, json!({}))?;
    assert_eq!(case.nodes().len(), 2);
    assert_eq!(
        case.edges()?
            .first()
            .map(|e| (e.from, e.to, e.relation.as_str())),
        Some((id, id + 1, "mapped_by"))
    );
    let receipt = case
        .blobs()
        .iter()
        .find(|b| Some(&b.id) == case.nodes().get(1).and_then(|n| n.blob.as_ref()))
        .ok_or("missing receipt")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&receipt.bytes)?,
        serde_json::to_value(&mapping)?
    );
    case.validate()?;

    let sample = byte_mapping(4, &format!("sha256:{}", "a".repeat(64)), Some(3), 100, 2);
    let encoded = serde_json::to_vec(&sample)?;
    let decoded: ByteMapping = serde_json::from_slice(&encoded)?;
    assert_eq!((decoded.offset, decoded.range), (4, sample.range));
    for (field, value) in [("unexpected", json!(true)), ("offset", json!("4"))] {
        let mut doc: Value = serde_json::from_slice(&encoded)?;
        doc.as_object_mut()
            .ok_or("expected object")?
            .insert(field.to_owned(), value);
        assert!(serde_json::from_value::<ByteMapping>(doc).is_err());
    }

    let mut blob_case = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES)?;
    let mapping = mappings(&mut blob_case)?;
    bytes_node(
        &mut blob_case,
        "retained",
        &vec![0; MAX_BLOB_TOTAL_BYTES - 2],
        json!({}),
    )?;
    let before = blob_case.try_clone()?;
    assert!(
        blob_case
            .add_mapped_bytes_node("recovered", b"AB", &mapping, json!({}))
            .is_err()
    );
    assert_eq!(blob_case, before);
    blob_case.validate()?;

    let mut node_case = Case::new();
    let mapping = mappings(&mut node_case)?;
    for _ in 0..MAX_NODES - 1 {
        node(&mut node_case, "retained", json!({}))?;
    }
    let before = node_case.try_clone()?;
    assert!(
        node_case
            .add_mapped_bytes_node("recovered", b"AB", &mapping, json!({}))
            .is_err()
    );
    assert_eq!(node_case, before);
    Ok(())
}
