use super::*;

pub(super) const REPORT_KIND: &str = "recovery_record_discovery_report";
pub(super) type TestResult<T> = Result<T, Box<dyn Error>>;
pub(super) type AcceptedFrameMember = (u64, u64, u64, u64, u64, String);

pub(super) struct MaterializedSession {
    pub(super) episode_node: u64,
    pub(super) frame_nodes: Vec<u64>,
    pub(super) receipt_nodes: Vec<u64>,
}

pub(super) struct SessionContext {
    pub(super) episode_node: u64,
    pub(super) direction_node: u64,
}

pub(super) struct MaterializedRun {
    pub(super) frame_nodes: Vec<u64>,
    pub(super) receipt_node: u64,
}

pub(super) struct UnframedSession {
    pub(super) scope: String,
    pub(super) episode_node: u64,
    pub(super) run_node: u64,
    pub(super) messages: Vec<Vec<u8>>,
}

pub(super) struct SyntheticArtifact {
    pub(super) session_index: usize,
    pub(super) direction_index: usize,
    pub(super) identifier: [u8; 2],
    pub(super) bytes: Vec<u8>,
}

pub(super) struct SyntheticRun {
    pub(super) session_index: usize,
    pub(super) direction_index: usize,
    pub(super) node_id: u64,
}

pub(super) struct RawDirectionalFixture {
    pub(super) case: Case,
    pub(super) plaintext: Vec<u8>,
    pub(super) run_nodes: Vec<u64>,
}

pub struct SessionRelativeFixture {
    pub(crate) case: Case,
    pub(crate) plaintext: Vec<u8>,
    pub(in super::super) episode_nodes: Vec<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct MaterializationOptions<'a> {
    pub(super) framing: &'a FramingKind,
    pub(super) selection_basis: FramingSelectionBasis,
}

pub(super) struct InvalidFrameExamples {
    pub(super) missing_receipt: u64,
    pub(super) missing_selection_basis: u64,
    pub(super) malformed_selection_basis: u64,
}

pub(super) struct PrimaryFixture {
    pub(super) case: Case,
    pub(super) source_id: String,
    pub(super) ambiguous_source_id: String,
    pub(super) training_episode: u64,
    pub(super) held_out_episode: u64,
    pub(super) frame_nodes: Vec<u64>,
    pub(super) receipt_nodes: Vec<u64>,
    pub(super) omitted_frame: u64,
    pub(super) missing_basis_frame: u64,
    pub(super) malformed_basis_frame: u64,
}

pub(super) fn record(identifier: &[u8], sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(identifier.len() + 6 + payload.len());
    bytes.extend_from_slice(identifier);
    bytes.extend_from_slice(&sequence.to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(payload);
    bytes
}

pub(super) fn synthetic_protocol_record(
    identifier: [u8; 2],
    sequence: u16,
    payload: &[u8],
) -> TestResult<Vec<u8>> {
    let mut body = vec![0xd7];
    body.extend_from_slice(&identifier);
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(&u16::try_from(payload.len())?.to_le_bytes());
    body.extend_from_slice(payload);
    let mut wire = Vec::with_capacity(body.len() + 2);
    wire.extend_from_slice(&u16::try_from(body.len())?.to_be_bytes());
    wire.extend_from_slice(&body);
    Ok(wire)
}

pub(super) fn synthetic_png(pixel: [u8; 3]) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::NoCompression);
    encoder.set_filter(png::Filter::NoFilter);
    encoder.write_header()?.write_image_data(&pixel)?;
    Ok(bytes)
}

pub(super) fn synthetic_schema() -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 3,
            width: 2,
        },
        sequence: IntegerField {
            offset: 5,
            width: 2,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 7,
            width: 2,
            byte_order: ByteOrder::LittleEndian,
        },
        data_offset: 9,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

pub(super) fn add_synthetic_direction(
    case: &mut Case,
    episode_node: u64,
    direction_index: usize,
    byte_length: usize,
) -> TestResult<u64> {
    let e0 = json!({"address":"endpoint-a","port":1000});
    let e1 = json!({"address":"endpoint-b","port":2000});
    let (src, dst) = if direction_index == 0 {
        (e0, e1)
    } else {
        (e1, e0)
    };
    let direction = case.add_node(
        "tcp_direction",
        None,
        Vec::new(),
        json!({
            "source":src,"destination":dst,"start_known":true,"end_observed":true,
            "sequence_ambiguous":false,"coverage":tcp_coverage(byte_length)
        }),
    )?;
    add_edge(
        case,
        episode_node,
        direction,
        "contains",
        EvidenceStatus::Observed,
        "Synthetic direction belongs to this episode",
    )?;
    Ok(direction)
}

pub(super) fn add_synthetic_protocol_fixture(
    case: &mut Case,
) -> TestResult<(Vec<SyntheticArtifact>, Vec<SyntheticRun>)> {
    const IDENTIFIERS: [[u8; 2]; 2] = [[0x3c, 0x81], [0xa6, 0x12]];
    const SEQUENCES: [u16; 3] = [0, 1, 256];
    const CHUNK_ENDS: [usize; 4] = [0, 17, 35, usize::MAX];

    let source = capture(case, "unrelated-length-prefixed-png-records")?;
    let mut artifacts = Vec::new();
    let mut runs = Vec::new();
    for session_index in 0..2 {
        let first_packet = 10_u64
            .checked_add(
                u64::try_from(session_index)?
                    .checked_mul(10)
                    .ok_or("packet overflow")?,
            )
            .ok_or("packet overflow")?;
        let episode_node = case.add_node(
            "tcp_episode",
            None,
            Vec::new(),
            episode_details("synthetic-independent-protocol", first_packet),
        )?;
        for direction_index in 0..2 {
            let mut session_artifacts = Vec::new();
            for (identifier_index, identifier) in IDENTIFIERS.into_iter().enumerate() {
                let marker =
                    u8::try_from(16 + session_index * 4 + direction_index * 2 + identifier_index)?;
                session_artifacts.push(SyntheticArtifact {
                    session_index,
                    direction_index,
                    identifier,
                    bytes: synthetic_png([marker, marker + 1, marker + 2])?,
                });
            }
            let image_length = session_artifacts
                .first()
                .ok_or("synthetic artifact is missing")?
                .bytes
                .len();
            assert!(
                session_artifacts
                    .iter()
                    .all(|artifact| artifact.bytes.len() == image_length)
            );

            let mut wire = Vec::new();
            for ((start, end), sequence) in CHUNK_ENDS
                .into_iter()
                .zip(CHUNK_ENDS.into_iter().skip(1))
                .zip(SEQUENCES)
            {
                for artifact in &session_artifacts {
                    let end = end.min(artifact.bytes.len());
                    let payload = artifact
                        .bytes
                        .get(start..end)
                        .ok_or("synthetic PNG chunk range is invalid")?;
                    wire.extend_from_slice(&synthetic_protocol_record(
                        artifact.identifier,
                        sequence,
                        payload,
                    )?);
                }
            }

            let direction_node =
                add_synthetic_direction(case, episode_node, direction_index, wire.len())?;
            let packet = first_packet
                .checked_add(u64::try_from(direction_index)?)
                .ok_or("packet overflow")?;
            let run_node = add_tcp_run_in_context(case, &source, direction_node, packet, &wire)?;
            artifacts.extend(session_artifacts);
            runs.push(SyntheticRun {
                session_index,
                direction_index,
                node_id: run_node,
            });
        }
    }
    Ok((artifacts, runs))
}

pub(super) fn typed_survivor_schemas(
    sessions: &[Vec<Vec<u8>>],
    limits: l2_workbench::protocol::RecordSchemaProposalLimits,
) -> TestResult<(Vec<l2_workbench::protocol::RecordSchema>, usize)> {
    let training_messages = sessions
        .first()
        .ok_or("typed discovery fixture has no training session")?
        .iter()
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    let held_out_messages = sessions
        .get(1)
        .ok_or("typed discovery fixture has no held-out session")?
        .iter()
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    let analysis = l2_workbench::protocol::analyze_record_schemas(
        &training_messages,
        &held_out_messages,
        limits,
    )?;
    let discovery = analysis
        .discovery
        .ok_or("typed discovery fixture has no candidate field relations")?;
    let schemas = discovery
        .surviving
        .iter()
        .map(|hypothesis| hypothesis.schema.clone())
        .collect::<Vec<_>>();
    Ok((schemas, discovery.falsifications.len()))
}

pub(super) fn add_materialized_session(
    case: &mut Case,
    source: &str,
    scope_name: &str,
    first_packet: u64,
    direction_index: usize,
    messages: &[Vec<u8>],
    framing: &FramingKind,
) -> TestResult<MaterializedSession> {
    add_materialized_session_with_options(
        case,
        source,
        scope_name,
        first_packet,
        direction_index,
        messages,
        MaterializationOptions {
            framing,
            selection_basis: FramingSelectionBasis::CallerSupplied {},
        },
    )
}

pub(super) fn add_materialized_session_with_options(
    case: &mut Case,
    source: &str,
    scope_name: &str,
    first_packet: u64,
    direction_index: usize,
    messages: &[Vec<u8>],
    options: MaterializationOptions<'_>,
) -> TestResult<MaterializedSession> {
    let context = add_session_context(
        case,
        scope_name,
        first_packet,
        direction_index,
        messages.iter().map(Vec::len).sum(),
    )?;
    let mut session = MaterializedSession {
        episode_node: context.episode_node,
        frame_nodes: Vec::new(),
        receipt_nodes: Vec::new(),
    };
    let mut stream_offset = 0_usize;
    for message in messages {
        let run = add_materialized_run(
            case,
            source,
            context.direction_node,
            first_packet,
            stream_offset,
            message,
            options,
        )?;
        session.frame_nodes.extend(run.frame_nodes);
        session.receipt_nodes.push(run.receipt_node);
        stream_offset = stream_offset
            .checked_add(message.len())
            .ok_or("stream offset overflow")?;
    }
    Ok(session)
}

pub(super) fn add_session_context(
    case: &mut Case,
    scope_name: &str,
    first_packet: u64,
    direction_index: usize,
    byte_length: usize,
) -> TestResult<SessionContext> {
    let episode = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        episode_details(scope_name, first_packet),
    )?;
    let direction = add_synthetic_direction(case, episode, direction_index, byte_length)?;
    Ok(SessionContext {
        episode_node: episode,
        direction_node: direction,
    })
}

pub(super) fn add_tcp_run_in_context(
    case: &mut Case,
    source: &str,
    direction_node: u64,
    packet: u64,
    bytes: &[u8],
) -> TestResult<u64> {
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        bytes,
        &[ByteMapping {
            offset: 0,
            range: SourceRange { source: source.to_owned(), packet: Some(packet), offset: packet * 10_000, length: u64::try_from(bytes.len())? },
        }],
        json!({"offset":0,"length":bytes.len(),"start_known":true,"end_observed":true,"generation_ambiguous":false}),
    )?;
    add_edge(
        case,
        direction_node,
        run,
        "contains",
        EvidenceStatus::Observed,
        "Synthetic run belongs to this direction",
    )?;
    Ok(run)
}

pub(super) fn add_unframed_sessions(
    case: &mut Case,
    source: &str,
    conversations: Vec<(&str, Vec<Vec<Vec<u8>>>)>,
) -> TestResult<Vec<UnframedSession>> {
    let mut sessions = Vec::new();
    for (conversation_index, (scope, conversation_sessions)) in
        conversations.into_iter().enumerate()
    {
        for (session_index, messages) in conversation_sessions.into_iter().enumerate() {
            let packet_offset = conversation_index
                .checked_mul(20)
                .and_then(|offset| offset.checked_add(session_index.checked_mul(10)?))
                .ok_or("synthetic packet number overflow")?;
            let packet = 10_u64
                .checked_add(u64::try_from(packet_offset)?)
                .ok_or("synthetic packet number overflow")?;
            let byte_length = messages
                .iter()
                .try_fold(0_usize, |total, message| total.checked_add(message.len()))
                .ok_or("synthetic session byte length overflow")?;
            let context = add_session_context(case, scope, packet, 0, byte_length)?;
            let run_node = add_tcp_run_in_context(
                case,
                source,
                context.direction_node,
                packet,
                &messages.concat(),
            )?;
            sessions.push(UnframedSession {
                scope: scope.to_owned(),
                episode_node: context.episode_node,
                run_node,
                messages,
            });
        }
    }
    Ok(sessions)
}

pub(super) fn add_materialized_run(
    case: &mut Case,
    source: &str,
    direction_node: u64,
    first_packet: u64,
    stream_offset: usize,
    message: &[u8],
    options: MaterializationOptions<'_>,
) -> TestResult<MaterializedRun> {
    let source_offset = first_packet
        .checked_mul(10_000)
        .and_then(|offset| offset.checked_add(u64::try_from(stream_offset).ok()?))
        .ok_or("source offset overflow")?;
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        message,
        &[ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source.to_owned(),
                packet: Some(first_packet),
                offset: source_offset,
                length: u64::try_from(message.len())?,
            },
        }],
        json!({
            "offset":stream_offset,
            "length":message.len(),
            "start_known":true,
            "end_observed":true,
            "generation_ambiguous":false
        }),
    )?;
    case.add_edge(Edge {
        from: direction_node,
        to: run,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Synthetic run belongs to this direction".to_owned(),
    })?;
    let outcome = super::super::super::framing_materialize::apply_with_basis(
        case,
        run,
        options.framing,
        options.selection_basis,
    )?;
    Ok(MaterializedRun {
        frame_nodes: outcome.frame_nodes,
        receipt_node: outcome.receipt_node,
    })
}
