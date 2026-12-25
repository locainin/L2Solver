use super::*;
use crate::protocol::Direction;
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn test_context() -> MessageContext {
    MessageContext {
        source: "b7-source".into(),
        scope: "b7-scope".into(),
        session: 1,
        direction: Direction::FirstToSecond,
    }
}

fn origin(offset: usize, length: usize) -> Origin {
    Origin {
        packet: 1,
        frame_offset: offset,
        offset,
        length,
    }
}

#[test]
fn tight_budget_candidate_termination_does_not_poison_parser() -> TestResult {
    // First chunk buffers 2000 bytes for a delimiter candidate that stops on the second chunk
    let framing = FramingKind::Delimiter { byte: b'\n' };
    let initial_limits = ProtocolLimits {
        max_message_bytes: 2_000,
        max_report_bytes: 1_000_000,
        ..ProtocolLimits::default()
    };
    let mut probe = StreamMessageParser::new(
        test_context(),
        false,
        false,
        vec![framing.clone()],
        initial_limits,
    )?;
    let first = vec![b'a'; 2_000];
    let second = b"b";
    probe.push_chunk(0, &first, &[origin(0, first.len())])?;
    let after_first_retained = probe.retained_bytes;
    probe.push_chunk(first.len(), second, &[origin(first.len(), second.len())])?;
    let source_storage = SourceOriginIndex::estimated_storage_bytes(probe.source_origins.len())
        .ok_or("source storage overflow")?;
    let exact_post_release_budget = probe.retained_bytes + source_storage;
    // Budget fits after releasing the 2000-byte buffer, but would fail before releasing it
    let tight_budget = exact_post_release_budget.max(after_first_retained + source_storage);
    assert!(
        tight_budget < after_first_retained + second.len() + 300 + source_storage,
        "tight budget should exercise pre-release overshoot"
    );

    let tight_limits = ProtocolLimits {
        max_message_bytes: 2_000,
        max_report_bytes: tight_budget,
        ..ProtocolLimits::default()
    };
    let mut parser =
        StreamMessageParser::new(test_context(), false, false, vec![framing], tight_limits)?;
    parser.push_chunk(0, &first, &[origin(0, first.len())])?;
    parser.push_chunk(first.len(), second, &[origin(first.len(), second.len())])?;
    assert!(!parser.needs_validation);
    let report = parser.into_report()?;
    assert!(
        report
            .transitions
            .iter()
            .any(|transition| transition.state == StreamTransitionState::ResourceOmitted)
    );
    Ok(())
}

#[test]
fn tight_budget_message_before_peer_termination_does_not_poison_parser() -> TestResult {
    // Candidate 0 emits a message while candidate 1 terminates and frees a large buffer
    let framings = vec![
        FramingKind::Delimiter { byte: b'\n' },
        FramingKind::Delimiter { byte: 0 },
    ];
    let chunk1 = vec![b'a'; 1_999];
    let chunk2 = b"\nab";

    let probe_limits = ProtocolLimits {
        max_message_bytes: 2_000,
        max_report_bytes: 1_000_000,
        ..ProtocolLimits::default()
    };
    let mut probe =
        StreamMessageParser::new(test_context(), false, false, framings.clone(), probe_limits)?;
    probe.push_chunk(0, &chunk1, &[origin(0, chunk1.len())])?;
    let after_chunk1 = probe.retained_bytes;
    probe.push_chunk(chunk1.len(), chunk2, &[origin(chunk1.len(), chunk2.len())])?;
    let source_storage = SourceOriginIndex::estimated_storage_bytes(probe.source_origins.len())
        .ok_or("source storage overflow")?;
    // Final retained bytes after chunk 2 is smaller than after_chunk1 because candidate 1 freed 1999 bytes
    let tight_budget = (probe.retained_bytes + source_storage).max(after_chunk1 + source_storage);
    assert!(
        probe.retained_bytes < after_chunk1,
        "net retained bytes should drop when candidate 1 releases its buffer"
    );

    let tight_limits = ProtocolLimits {
        max_message_bytes: 2_000,
        max_report_bytes: tight_budget,
        ..ProtocolLimits::default()
    };
    let mut parser =
        StreamMessageParser::new(test_context(), false, false, framings, tight_limits)?;
    parser.push_chunk(0, &chunk1, &[origin(0, chunk1.len())])?;
    parser.push_chunk(chunk1.len(), chunk2, &[origin(chunk1.len(), chunk2.len())])?;
    assert!(!parser.needs_validation);
    let report = parser.into_report()?;
    assert_eq!(report.messages.len(), 1);
    assert!(report.transitions.iter().any(|transition| {
        transition.framing_index == 1 && transition.state == StreamTransitionState::ResourceOmitted
    }));
    Ok(())
}
