use super::common::{default_parser, nl, origin, push};
use l2_workbench::protocol::{ByteRange, FramingKind, MessageRole};
use std::error::Error;

#[test]
fn stream_parser_maps_messages_packets_and_unassigned_roles() -> Result<(), Box<dyn Error>> {
    let mut parser = default_parser(vec![
        FramingKind::Delimiter { byte: b'\n' },
        FramingKind::FixedSize { bytes: 3 },
    ])?;
    push(&mut parser, 0, b"ab", 4, 54)?;
    push(&mut parser, 2, b"\ncd\n", 7, 62)?;
    parser.finalize()?;
    let report = parser.into_report()?;

    let delimiter: Vec<_> = report
        .messages
        .iter()
        .filter(|m| m.framing == FramingKind::Delimiter { byte: b'\n' })
        .collect();
    let fixed: Vec<_> = report
        .messages
        .iter()
        .filter(|m| m.framing == FramingKind::FixedSize { bytes: 3 })
        .collect();
    assert_eq!((delimiter.len(), fixed.len()), (2, 2));
    let first = delimiter.first().ok_or("missing first delimiter frame")?;
    assert_eq!(first.bytes, b"ab\n");
    assert_eq!(first.stream_range, ByteRange { start: 0, end: 3 });
    let packets: Vec<_> = first.origins.iter().map(|o| o.packet).collect();
    assert_eq!(packets, [4, 7]);
    assert_eq!(
        fixed.first().map(|m| m.bytes.as_slice()),
        Some(&b"ab\n"[..])
    );
    assert!(report.messages.iter().all(|m| {
        m.role.is_none()
            && m.role != Some(MessageRole::Request)
            && !m.generation_ambiguous
            && m.assumption == "candidate_framing"
    }));
    assert!(report.transitions.iter().all(|t| {
        t.role.is_none()
            && t.context.source == "sha256:source"
            && t.assumption == "candidate_framing"
    }));
    Ok(())
}

#[test]
fn chunk_segmentation_preserves_boundaries_and_origins() -> Result<(), Box<dyn Error>> {
    let bytes = b"a\nb\nc\n";
    let src = [origin(6, 42, 0, bytes.len())];
    let mut coalesced = default_parser(nl())?;
    coalesced.push_chunk(0, bytes, &src)?;
    let coalesced = coalesced.into_report()?;

    let mut segmented = default_parser(nl())?;
    segmented.push_chunk(0, b"a", &src)?;
    segmented.push_chunk(1, b"\nb\n", &src)?;
    segmented.push_chunk(4, b"c\n", &src)?;
    let segmented = segmented.into_report()?;

    assert_eq!(segmented.messages, coalesced.messages);
    assert_eq!(segmented.transitions, coalesced.transitions);
    assert_eq!(segmented.input_bytes, coalesced.input_bytes);
    Ok(())
}
