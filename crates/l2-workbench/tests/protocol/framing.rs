use l2_workbench::protocol::{
    self, ByteOrder, FramingCandidate, FramingKind, FramingReport, LengthMeaning, MessageRole,
    MessageSample, ProtocolError, ProtocolLimits,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn lp(
    offset: usize,
    width: usize,
    byte_order: ByteOrder,
    meaning: LengthMeaning,
) -> FramingKind {
    FramingKind::LengthPrefix {
        offset,
        width,
        byte_order,
        meaning,
    }
}

fn samples<'a>(messages: &[&'a [u8]]) -> TestResult<Vec<MessageSample<'a>>> {
    messages
        .iter()
        .enumerate()
        .map(|(idx, bytes)| {
            Ok(MessageSample {
                sample: u64::try_from(idx.checked_add(1).ok_or("sample overflow")?)?,
                role: MessageRole::Unclassified,
                bytes,
                context: None,
            })
        })
        .collect()
}

fn find_candidate<'a>(
    report: &'a FramingReport,
    kind: &FramingKind,
) -> TestResult<&'a FramingCandidate> {
    report
        .candidates
        .iter()
        .find(|c| c.kind == *kind)
        .ok_or_else(|| format!("missing framing candidate {kind:?}").into())
}

#[test]
fn length_prefix_absent_fields_and_fixed_size_inference() -> TestResult {
    // 1. One-byte BE whole-message length prefix with holdout
    let msgs: [&[u8]; 5] = [
        &[4, 0x10, 0x11, 0x12],
        &[5, 0x20, 0x21, 0x22, 0x23],
        &[6, 0x30, 0x31, 0x32, 0x33, 0x34],
        &[7, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45],
        &[8, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56],
    ];
    let report = protocol::infer_framing(&samples(&msgs)?)?;
    let cand = find_candidate(
        &report,
        &lp(0, 1, ByteOrder::BigEndian, LengthMeaning::WholeMessage),
    )?;
    assert_eq!(
        (
            cand.discovery.supported,
            cand.holdout.supported,
            cand.holdout.counterexample_count
        ),
        (2, 3, 0)
    );
    assert_eq!(
        (
            report.discovery_samples.as_slice(),
            report.holdout_samples.as_slice()
        ),
        ([1, 2].as_slice(), [3, 4, 5].as_slice())
    );
    assert_ne!(report.limitations, [] as [&str; 0]);

    // 2. Nonzero-offset LE trailing bytes length prefix
    let mut le_msgs = Vec::new();
    for len in [8_usize, 9, 10, 11] {
        let mut msg = vec![0xa5; len];
        msg.get_mut(2..6)
            .ok_or("field range")?
            .copy_from_slice(&u32::try_from(len - 6)?.to_le_bytes());
        le_msgs.push(msg);
    }
    let refs: Vec<_> = le_msgs.iter().map(Vec::as_slice).collect();
    let le_rep = protocol::infer_framing(&samples(&refs)?)?;
    let cand = find_candidate(
        &le_rep,
        &lp(
            2,
            4,
            ByteOrder::LittleEndian,
            LengthMeaning::BytesAfterField,
        ),
    )?;
    assert_eq!(
        (
            cand.discovery.supported,
            cand.holdout.supported,
            cand.discovery.counterexample_count,
            cand.holdout.counterexample_count
        ),
        (2, 2, 0, 0)
    );

    // 3. Absent length fields are untestable
    let short = protocol::infer_framing(&samples(&[b"a", b"bc", b"def", b"ghij"])?)?;
    let cand = find_candidate(
        &short,
        &lp(2, 4, ByteOrder::BigEndian, LengthMeaning::WholeMessage),
    )?;
    assert_eq!(
        (
            cand.discovery.compared,
            cand.discovery.untestable_samples,
            cand.holdout.compared,
            cand.holdout.untestable_samples
        ),
        (0, 2, 0, 2)
    );

    // 4. Fixed-size candidate retained alongside competitors
    let fixed = protocol::infer_framing(&samples(&[b"abcd", b"efgh", b"ijkl", b"mnop"])?)?;
    let cand = find_candidate(&fixed, &FramingKind::FixedSize { bytes: 4 })?;
    assert_eq!((cand.discovery.supported, cand.holdout.supported), (2, 2));
    Ok(())
}

#[test]
fn delimiter_mismatches_budgets_configured_offsets_and_previews() -> TestResult {
    // 1. Delimiter holdout mismatch
    let dl_rep = protocol::infer_framing(&samples(&[b"A\n", b"BC\n", b"D\n", b"EF!"])?)?;
    let cand = find_candidate(&dl_rep, &FramingKind::Delimiter { byte: b'\n' })?;
    let ce = cand
        .holdout
        .counterexamples
        .first()
        .ok_or("counterexample")?;
    assert_eq!(
        (
            cand.discovery.supported,
            cand.holdout.supported,
            cand.holdout.counterexample_count,
            ce.sample
        ),
        (2, 1, 1, 4)
    );

    // 2. Candidate budget reports omissions
    let bud = protocol::infer_framing_with_limits(
        &samples(&[b"A\n", b"B\n", b"C\n", b"D\n"])?,
        ProtocolLimits {
            max_candidates: 1,
            ..ProtocolLimits::default()
        },
    )?;
    assert_eq!(bud.candidates.len(), 1);
    assert!(bud.omitted_candidates > 0);

    // 3. Configured prefix offset beyond default domain
    let mut offset_msgs = Vec::new();
    for len in 32_usize..36 {
        let mut msg = vec![0xa5; len];
        *msg.get_mut(20).ok_or("prefix byte")? = u8::try_from(len)?;
        offset_msgs.push(msg);
    }
    let refs: Vec<_> = offset_msgs.iter().map(Vec::as_slice).collect();
    let off_rep = protocol::infer_framing_with_limits(
        &samples(&refs)?,
        ProtocolLimits {
            max_prefix_offset: 20,
            ..ProtocolLimits::default()
        },
    )?;
    let cand = find_candidate(
        &off_rep,
        &lp(20, 1, ByteOrder::BigEndian, LengthMeaning::WholeMessage),
    )?;
    assert_eq!((cand.discovery.supported, cand.holdout.supported), (2, 2));

    // 4. Counterexample preview caps retained examples without altering count
    let preview_msgs: Vec<_> = (0..20)
        .map(|_| b"frame\n".as_slice())
        .chain((0..20).map(|_| b"tail!".as_slice()))
        .collect();
    let prev_rep = protocol::infer_framing(&samples(&preview_msgs)?)?;
    let cand = find_candidate(&prev_rep, &FramingKind::Delimiter { byte: b'\n' })?;
    assert_eq!(
        (
            cand.holdout.counterexample_count,
            cand.holdout.counterexamples.len(),
            cand.holdout.omitted_counterexamples
        ),
        (20, 16, 4)
    );
    Ok(())
}

#[test]
fn framing_input_validation_and_error_reporting() -> TestResult {
    assert!(matches!(
        protocol::infer_framing(&samples(&[b"same"])?),
        Err(ProtocolError::InsufficientSamples { .. })
    ));

    let large = vec![0_u8; protocol::MAX_MESSAGE_BYTES + 1];
    assert!(matches!(
        protocol::infer_framing(&samples(&[large.as_slice(), b"a", b"b", b"c"])?),
        Err(ProtocolError::MessageTooLarge { .. })
    ));

    let error = protocol::infer_framing(&[])
        .err()
        .ok_or("an empty sample set should be rejected")?;
    let std_err: &dyn Error = &error;
    assert_ne!(error.to_string(), "");
    assert!(std_err.source().is_none());
    Ok(())
}
