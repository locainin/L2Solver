use super::*;

pub(super) const PAYLOAD_BYTES: usize = 16;
pub(super) const FRAME_BYTES: usize = 26;
pub(super) const ALTERNATE_FRAME_BYTES: usize = 22;
pub(super) const TWO_BYTE_FRAME_BYTES: usize = 27;

pub(super) struct MixedRun {
    pub(super) case: Case,
    pub(super) sessions: Vec<UnframedSession>,
    pub(super) archives: Vec<Vec<u8>>,
    pub(super) outcome: RecoveryExecutionOutcome,
}

pub(super) struct MixedFixture {
    pub(super) case: Case,
    pub(super) sessions: Vec<UnframedSession>,
    pub(super) archives: Vec<Vec<u8>>,
    pub(super) plan: RecoveryPlan,
    pub(super) policy: RecoveryExecutionPolicy,
}

pub(super) fn first_difference<T: Eq>(left: &[T], right: &[T]) -> Option<usize> {
    left.iter()
        .zip(right)
        .position(|(a, b)| a != b)
        .or_else(|| (left.len() != right.len()).then_some(left.len().min(right.len())))
}

pub(super) fn value_difference<'a>(
    left: &'a Value,
    right: &'a Value,
    path: &str,
) -> Option<(String, &'a Value, &'a Value)> {
    if left == right {
        return None;
    }
    match (left, right) {
        (Value::Object(a), Value::Object(b)) if a.len() == b.len() && a.keys().eq(b.keys()) => {
            a.iter().find_map(|(key, value)| {
                b.get(key)
                    .and_then(|other| value_difference(value, other, &format!("{path}/{key}")))
            })
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => a
            .iter()
            .zip(b)
            .enumerate()
            .find_map(|(index, (x, y))| value_difference(x, y, &format!("{path}/{index}"))),
        _ => Some((path.to_owned(), left, right)),
    }
}

pub(super) fn value_summary(value: &Value) -> String {
    match value {
        Value::Object(values) => format!("object with {} keys", values.len()),
        Value::Array(values) => format!("array with {} items", values.len()),
        Value::String(value) => value.chars().take(80).collect(),
        _ => value.to_string(),
    }
}

pub(super) fn assert_exact_case_equality(actual: &Case, expected: &Case) -> TestResult<()> {
    if let Some(index) = first_difference(actual.blobs(), expected.blobs()) {
        let describe = |case: &Case| {
            case.blobs()
                .get(index)
                .map(|blob| (blob.id.clone(), blob.bytes.len()))
        };
        return Err(format!(
            "blob {index} differs: actual={:?}, expected={:?}",
            describe(actual),
            describe(expected)
        )
        .into());
    }
    if let Some(index) = first_difference(actual.nodes(), expected.nodes()) {
        if let (Some(left), Some(right)) = (actual.nodes().get(index), expected.nodes().get(index))
            && let Some((path, left, right)) =
                value_difference(&left.details, &right.details, "details")
        {
            return Err(format!(
                "node {index} differs at {path}: actual={}, expected={}",
                value_summary(left),
                value_summary(right)
            )
            .into());
        }
        let describe = |case: &Case| {
            case.nodes()
                .get(index)
                .map(|node| (node.id, node.kind.clone(), node.blob.clone()))
        };
        return Err(format!(
            "node {index} differs: actual={:?}, expected={:?}",
            describe(actual),
            describe(expected)
        )
        .into());
    }
    let actual_edges = actual.edges()?;
    let expected_edges = expected.edges()?;
    if let Some(index) = first_difference(&actual_edges, &expected_edges) {
        return Err(format!(
            "edge {index} differs: actual={:?}, expected={:?}",
            actual_edges.get(index),
            expected_edges.get(index)
        )
        .into());
    }
    let mut left = tempfile::tempfile()?;
    let mut right = tempfile::tempfile()?;
    actual.write_json(&mut left)?;
    expected.write_json(&mut right)?;
    let length = left.metadata()?.len();
    if length != right.metadata()?.len() {
        return Err("serialized cases have different lengths".into());
    }
    left.seek(SeekFrom::Start(0))?;
    right.seek(SeekFrom::Start(0))?;
    let mut left_buffer = [0_u8; 16 * 1024];
    let mut right_buffer = [0_u8; 16 * 1024];
    let mut offset = 0_u64;
    while offset < length {
        let count = usize::try_from((length - offset).min(left_buffer.len() as u64))?;
        let left_chunk = left_buffer
            .get_mut(..count)
            .ok_or("left chunk is missing")?;
        let right_chunk = right_buffer
            .get_mut(..count)
            .ok_or("right chunk is missing")?;
        left.read_exact(left_chunk)?;
        right.read_exact(right_chunk)?;
        if left_chunk != right_chunk {
            return Err(format!("serialized cases differ at or after byte {offset}").into());
        }
        offset += u64::try_from(count)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum HeldoutChange {
    None,
    UnknownControl,
    CorruptData,
    InvalidArtifacts,
    VariableControls,
    AlternateLayout,
    StructuredControls,
    TwoByteSelector,
    ManyFamilies,
}

pub(super) fn aligned_archive(contents: &[u8]) -> TestResult<Vec<u8>> {
    super::super::super::test_support::aligned_stored_zip(
        b"payload.bin",
        contents,
        b'~',
        PAYLOAD_BYTES,
    )
}

pub(super) fn mixed_messages(archive: &[u8], session: u8) -> TestResult<Vec<Vec<u8>>> {
    let mut messages = Vec::new();
    for (sequence, payload) in archive.as_chunks::<PAYLOAD_BYTES>().0.iter().enumerate() {
        let mut data = vec![0x51];
        data.extend(record(
            &[session + 4, session + 13, session + 29],
            u16::try_from(sequence)?,
            payload,
        ));
        assert_eq!(data.len(), FRAME_BYTES);

        // Control messages occupy the same frame width but do not use the data layout
        let mut control = vec![0xa6];
        for offset in 0..FRAME_BYTES - 1 {
            let byte = usize::from(session) * 37 + sequence * 19 + offset * 23 + 11;
            control.push(u8::try_from(byte % 251)?);
        }
        messages.push(data);
        messages.push(control);
    }
    Ok(messages)
}

pub(super) fn alternate_messages(archive: &[u8], session: u8) -> TestResult<Vec<Vec<u8>>> {
    let mut messages = Vec::new();
    for (sequence, payload) in archive.as_chunks::<PAYLOAD_BYTES>().0.iter().enumerate() {
        let mut data = vec![session + 20, session + 40, 0x39, u8::try_from(sequence)?];
        data.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
        data.extend_from_slice(payload);
        assert_eq!(data.len(), ALTERNATE_FRAME_BYTES);
        let mut control = Vec::new();
        for offset in 0..ALTERNATE_FRAME_BYTES {
            let value = usize::from(session) * 13 + sequence * 17 + offset * 29;
            control.push(u8::try_from(value % 251)?);
        }
        *control.get_mut(2).ok_or("control type is missing")? = 0xc5;
        messages.push(data);
        messages.push(control);
    }
    Ok(messages)
}

pub(super) fn two_byte_messages(
    archive: &[u8],
    session: u8,
    extra_control: bool,
) -> TestResult<Vec<Vec<u8>>> {
    let mut messages = Vec::new();
    for (sequence, payload) in archive.as_chunks::<PAYLOAD_BYTES>().0.iter().enumerate() {
        let mut data = vec![0x10, 0x20];
        data.extend(record(
            &[session + 4, session + 13, session + 29],
            u16::try_from(sequence)?,
            payload,
        ));
        assert_eq!(data.len(), TWO_BYTE_FRAME_BYTES);
        messages.push(data);
        let selectors = [[0x10, 0x30], [0x11, 0x20], [0x11, 0x30], [0x12, 0x20]];
        for selector in selectors.into_iter().take(3 + usize::from(extra_control)) {
            let mut control = selector.to_vec();
            for offset in 0..TWO_BYTE_FRAME_BYTES - selector.len() {
                let byte = usize::from(session) * 37 + sequence * 19 + offset * 23 + 11;
                control.push(u8::try_from(byte % 251)?);
            }
            messages.push(control);
        }
    }
    Ok(messages)
}

pub(super) fn mixed_fixture(change: HeldoutChange) -> TestResult<MixedFixture> {
    let two_byte = matches!(
        change,
        HeldoutChange::TwoByteSelector | HeldoutChange::ManyFamilies
    );
    let extra_control = matches!(change, HeldoutChange::ManyFamilies);
    let mut archives = [
        b"first observed message family".as_slice(),
        b"second observed message family".as_slice(),
        b"a changed independent session".as_slice(),
        b"another changed independent session".as_slice(),
    ]
    .into_iter()
    .map(aligned_archive)
    .collect::<TestResult<Vec<_>>>()?;
    if matches!(change, HeldoutChange::InvalidArtifacts) {
        // Keep the record layout while replacing every archive with ordinary bytes
        for (index, archive) in archives.iter_mut().enumerate() {
            for (offset, byte) in archive.iter_mut().enumerate() {
                *byte = b'A' + u8::try_from((index + offset) % 23)?;
            }
        }
    }
    let mut messages = archives
        .iter()
        .enumerate()
        .map(|(index, archive)| {
            let session = u8::try_from(index)?;
            if matches!(change, HeldoutChange::AlternateLayout) {
                alternate_messages(archive, session)
            } else if two_byte {
                two_byte_messages(archive, session, extra_control)
            } else {
                mixed_messages(archive, session)
            }
        })
        .collect::<TestResult<Vec<_>>>()?;
    apply_fixture_changes(change, &mut messages)?;
    let mut case = Case::new();
    let source = capture(&mut case, "independent mixed message families")?;
    let sessions = add_unframed_sessions(&mut case, &source, vec![("mixed", messages)])?;
    let mut policy = normal_policy(&case)?;
    // The learning sample includes each layout in both training sessions
    policy.record_schema_proposal_limits.discovery.max_messages = if two_byte { 32 } else { 16 };
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize {
            bytes: if matches!(change, HeldoutChange::AlternateLayout) {
                ALTERNATE_FRAME_BYTES
            } else if two_byte {
                TWO_BYTE_FRAME_BYTES
            } else {
                FRAME_BYTES
            },
        }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    Ok(MixedFixture {
        case,
        sessions,
        archives,
        plan,
        policy,
    })
}

pub(super) fn apply_fixture_changes(
    change: HeldoutChange,
    messages: &mut [Vec<Vec<u8>>],
) -> TestResult<()> {
    if matches!(change, HeldoutChange::VariableControls) {
        // Control selectors vary while every data frame keeps the same message type
        for session in messages.iter_mut() {
            for control in session.iter_mut().skip(1).step_by(2) {
                let value = *control.get(1).ok_or("control value is missing")? | 0x80;
                *control.first_mut().ok_or("control selector is missing")? = value;
            }
        }
    }
    if matches!(change, HeldoutChange::StructuredControls) {
        // Control frames use a valid record layout but a separate object identifier
        for (session_index, session) in messages.iter_mut().enumerate() {
            let session_id = u8::try_from(session_index)?;
            for (sequence, control) in session.iter_mut().skip(1).step_by(2).enumerate() {
                let mut replacement = vec![0xa6];
                replacement.extend(record(
                    &[session_id + 64, session_id + 73, session_id + 89],
                    u16::try_from(sequence)?,
                    &[b'~'; PAYLOAD_BYTES],
                ));
                *control = replacement;
            }
        }
    }
    let heldout = messages.get_mut(2).ok_or("held-out session is missing")?;
    match change {
        HeldoutChange::None
        | HeldoutChange::InvalidArtifacts
        | HeldoutChange::VariableControls
        | HeldoutChange::AlternateLayout
        | HeldoutChange::StructuredControls
        | HeldoutChange::TwoByteSelector
        | HeldoutChange::ManyFamilies => {}
        HeldoutChange::UnknownControl => {
            let control = heldout
                .last_mut()
                .ok_or("held-out control frame is missing")?;
            *control.first_mut().ok_or("control selector is missing")? = 0xee;
        }
        HeldoutChange::CorruptData => {
            let data_index = heldout
                .len()
                .checked_sub(2)
                .ok_or("held-out data is missing")?;
            let data = heldout
                .get_mut(data_index)
                .ok_or("held-out data frame is missing")?;
            // The payload is still present, but the selected record's length is contradictory
            *data.get_mut(9).ok_or("data length is missing")? = 15;
        }
    }
    Ok(())
}

pub(super) fn execute_mixed_sessions(change: HeldoutChange) -> TestResult<MixedRun> {
    let MixedFixture {
        mut case,
        sessions,
        archives,
        plan,
        policy,
    } = mixed_fixture(change)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    Ok(MixedRun {
        case,
        sessions,
        archives,
        outcome,
    })
}

pub(super) fn sampled_data_messages(sessions: &[UnframedSession]) -> Vec<&[u8]> {
    sessions
        .iter()
        .flat_map(|session| session.messages.iter().take(4).step_by(2))
        .map(Vec::as_slice)
        .collect()
}

pub(super) fn assert_training_family_separation(fixture: &MixedFixture) -> TestResult<()> {
    use l2_workbench::protocol::{
        Direction, MessageContext, MessageFamilyLimits, MessageRole, MessageSample,
        discover_message_families,
    };

    let mut family_samples = Vec::new();
    let sessions = fixture
        .sessions
        .get(..2)
        .ok_or("training sessions are missing")?;
    for (session_index, session) in sessions.iter().enumerate() {
        for (index, bytes) in session.messages.iter().take(4).enumerate() {
            family_samples.push(MessageSample {
                sample: u64::try_from(session_index * 4 + index + 1)?,
                role: MessageRole::Unclassified,
                bytes,
                context: Some(MessageContext {
                    source: "training source".into(),
                    scope: "training scope".into(),
                    session: u64::try_from(session_index + 1)?,
                    direction: Direction::FirstToSecond,
                }),
            });
        }
    }
    let training_ids = family_samples
        .iter()
        .map(|sample| sample.sample)
        .collect::<Vec<_>>();
    let family_report = discover_message_families(
        &family_samples,
        &training_ids,
        MessageFamilyLimits {
            max_selectors: 8,
            max_families_per_selector: 4,
            ..MessageFamilyLimits::default()
        },
    )?;
    assert!(
        family_report.selectors.iter().any(|selector| {
            selector
                .families
                .iter()
                .any(|family| family.training_samples == [1, 3, 5, 7])
                && selector
                    .families
                    .iter()
                    .any(|family| family.training_samples == [2, 4, 6, 8])
        }),
        "existing training-only family discovery did not separate the layouts: selectors={:?}, coverage={:?}",
        family_report.selectors,
        family_report.observation_coverage
    );
    Ok(())
}

pub(super) fn assert_data_family_has_strict_schema(change: HeldoutChange) -> TestResult<()> {
    use l2_workbench::protocol::{
        RecordAssemblyInput, analyze_record_schemas, assemble_record_groups_from_inputs,
        parse_records_with_limits,
    };

    let fixture = mixed_fixture(change)?;
    assert_training_family_separation(&fixture)?;
    let training = sampled_data_messages(
        fixture
            .sessions
            .get(..2)
            .ok_or("training sessions are missing")?,
    );
    let heldout = sampled_data_messages(
        fixture
            .sessions
            .get(2..)
            .ok_or("held-out sessions are missing")?,
    );
    let limits = fixture.policy.record_schema_proposal_limits;
    let report = analyze_record_schemas(&training, &heldout, limits)?;
    let Some(discovery) = report.discovery.as_ref() else {
        return Err("data-only proposal found no schema discovery space".into());
    };
    let recovers_all = discovery.surviving.iter().any(|hypothesis| {
        fixture
            .sessions
            .iter()
            .zip(&fixture.archives)
            .all(|(session, archive)| {
                let frames = session.messages.iter().step_by(2).collect::<Vec<_>>();
                let Ok(parsed) = frames
                    .iter()
                    .map(|frame| {
                        parse_records_with_limits(
                            frame,
                            &hypothesis.schema,
                            limits.discovery.record_limits,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()
                else {
                    return false;
                };
                let inputs = frames
                    .iter()
                    .zip(&parsed)
                    .map(|(frame, parsed)| RecordAssemblyInput::new(frame, parsed))
                    .collect::<Vec<_>>();
                assemble_record_groups_from_inputs(&inputs, limits.discovery.record_limits)
                    .is_ok_and(|assembly| {
                        assembly
                            .groups()
                            .iter()
                            .any(|group| group.candidate_bytes() == archive.as_slice())
                    })
            })
    });
    assert!(
        recovers_all,
        "data-only discovery did not retain a schema that assembles all sessions: examined={}; survivors={}",
        discovery.examined_combinations,
        discovery.surviving.len()
    );
    Ok(())
}
