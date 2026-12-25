use super::packets::value_node;
use crate::{
    application::{
        ParseContext, ParseReport, ParseStatus,
        ftp::FtpItem,
        http::{HttpMessage, HttpRequestMethod, HttpStart, decode_http},
    },
    evidence::{Edge, EvidenceStatus, MAX_NODE_RANGES, SourceRange},
    investigation::{
        applications,
        graph::{Context, MappedRange, clip},
    },
    reconstruction::{ByteRun, Endpoint, Origin, ReconstructionReport, Stream},
};
use l2_audit::ForensicScope;
use serde_json::json;
use std::{collections::BTreeMap, error::Error};

pub(in crate::investigation) struct SessionNodes<'a> {
    pub session_index: usize,
    pub control_episode: u32,
    pub id: u64,
    pub scope: ForensicScope,
    pub generation_ambiguous: bool,
    pub directions: [DirectionNodes<'a>; 2],
}

pub(in crate::investigation) struct DirectionNodes<'a> {
    pub id: u64,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub start_known: bool,
    pub end_observed: bool,
    pub sequence_ambiguous: bool,
    pub runs: Vec<RunNodes<'a>>,
}

pub(in crate::investigation) struct RunNodes<'a> {
    pub id: u64,
    pub blob: String,
    pub offset: usize,
    pub bytes: &'a [u8],
    pub start_known: bool,
    pub end_observed: bool,
    pub origins: Vec<Origin>,
    pub mappings: Vec<MappedRange>,
    pub ftp: ParseReport<FtpItem>,
}

pub(in crate::investigation) fn reconstruction<'a>(
    context: &mut Context<'_>,
    report: &'a ReconstructionReport,
) -> Result<Vec<SessionNodes<'a>>, Box<dyn Error>> {
    let datagrams = datagrams(context, report)?;
    let sessions = tcp_sessions(context, report, &datagrams)?;
    udp_messages(context, report, &datagrams)?;
    Ok(sessions)
}

fn datagrams(
    context: &mut Context<'_>,
    report: &ReconstructionReport,
) -> Result<Vec<u64>, Box<dyn Error>> {
    let mut nodes = Vec::with_capacity(report.datagrams.len());
    for datagram in &report.datagrams {
        let mappings = context.mappings(&datagram.origins)?;
        let (ranges, available_ranges, omitted_ranges) =
            bounded_fragment_ranges(mappings.into_iter().map(|mapping| mapping.range).collect())?;
        if omitted_ranges != 0 {
            context.incomplete = true;
            context.case.add_limitation(&format!(
                "A fragment candidate exceeded the per-node evidence source range budget of {MAX_NODE_RANGES}; {omitted_ranges} source ranges were omitted from the candidate"
            ))?;
        }
        let id = context.case.add_node("fragment_candidate", None, ranges, json!({
            "scope": datagram.scope, "family": datagram.family, "source": datagram.source, "destination": datagram.destination,
            "identification": datagram.identification, "protocols": datagram.protocols, "final_lengths": datagram.final_lengths,
            "provenance": {
                "fragment_count": datagram.origins.len(),
                "source_ranges_available": available_ranges,
                "source_ranges_retained": available_ranges - omitted_ranges,
                "source_ranges_omitted": omitted_ranges,
                "source_range_limit": MAX_NODE_RANGES,
            },
            "unique_coverage": datagram.complete, "identity_ambiguous": datagram.identity_ambiguous,
            "metadata_consistent": datagram.metadata_consistent,
            "coverage": datagram.coverage.as_ref().map(|range| json!({"length":range.length,"missing":range.missing_bytes,"conflicting":range.conflicting_bytes,"omitted":range.omitted_bytes,"omitted_observations":range.omitted_observations})),
        }))?;
        context.packet_edges(
            datagram.origins.iter().map(|origin| origin.packet),
            id,
            EvidenceStatus::Hypothesis,
        )?;
        nodes.push(id);
    }
    Ok(nodes)
}

fn bounded_fragment_ranges(
    mut ranges: Vec<SourceRange>,
) -> Result<(Vec<SourceRange>, usize, usize), Box<dyn Error>> {
    // A merged range keeps the exact source union when one packet contains adjacent observations
    ranges.sort_by(|left, right| {
        left.source
            .cmp(&right.source)
            .then_with(|| left.packet.cmp(&right.packet))
            .then_with(|| left.offset.cmp(&right.offset))
            .then_with(|| left.length.cmp(&right.length))
    });
    let mut canonical: Vec<SourceRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(previous) = canonical.last_mut()
            && previous.packet.is_some()
            && previous.source == range.source
            && previous.packet == range.packet
        {
            let previous_end = previous
                .offset
                .checked_add(previous.length)
                .ok_or("fragment source range overflow")?;
            let range_end = range
                .offset
                .checked_add(range.length)
                .ok_or("fragment source range overflow")?;
            if range.offset <= previous_end {
                previous.length = previous_end.max(range_end) - previous.offset;
                continue;
            }
        }
        canonical.push(range);
    }

    let available = canonical.len();
    let omitted = available.saturating_sub(MAX_NODE_RANGES);
    canonical.truncate(MAX_NODE_RANGES);
    Ok((canonical, available, omitted))
}

fn tcp_sessions<'a>(
    context: &mut Context<'_>,
    report: &'a ReconstructionReport,
    datagrams: &[u64],
) -> Result<Vec<SessionNodes<'a>>, Box<dyn Error>> {
    let mut session_nodes = Vec::with_capacity(report.sessions.len());
    let mut incomplete = BTreeMap::<_, Vec<u32>>::new();
    for header in &report.incomplete_header_records {
        incomplete
            .entry((&header.scope, &header.endpoints))
            .or_default()
            .push(header.packet);
    }
    for (session_index, session) in report.sessions.iter().enumerate() {
        let control_episode = u32::try_from(session_index)?;
        let id = context.case.add_node("tcp_episode", None, Vec::new(), json!({
            "scope": session.scope, "endpoints": session.endpoints, "first_packet": session.first_packet,
            "initiator": session.initiator,
            "generation_ambiguous": session.generation_ambiguous, "reset_packets": session.reset_packets,
            "handshake_status": session.handshake.status,
        }))?;
        let checks = value_node(
            context,
            "tcp_handshake_checks",
            json!(&session.handshake),
            &[],
        )?;
        context.case.add_edge(Edge {
            from: id, to: checks, relation: "tested_by".to_owned(), status: EvidenceStatus::Observed,
            reason: "Capture-order sequence and acknowledgement checks describe observed packets, without proving delivery or peer acceptance".to_owned(),
        })?;
        context.packet_edges(
            session
                .directions
                .iter()
                .flat_map(|stream| stream.packets.iter().copied()),
            id,
            EvidenceStatus::Hypothesis,
        )?;
        if let Some(packets) = incomplete.get(&(&session.scope, &session.endpoints)) {
            context.packet_edges(packets.iter().copied(), id, EvidenceStatus::Unresolved)?;
        }
        for candidate in session
            .directions
            .iter()
            .flat_map(|stream| &stream.fragment_candidates)
        {
            fragment_edge(context, datagrams, *candidate, id)?;
        }
        let [first, second] = &session.directions;
        let (first_methods, second_http) = request_methods(second, session.generation_ambiguous);
        let (second_methods, first_http) = request_methods(first, session.generation_ambiguous);
        let first_nodes = add_stream(
            context,
            id,
            first,
            session.generation_ambiguous,
            &first_methods,
            first_http,
        )?;
        let second_nodes = add_stream(
            context,
            id,
            second,
            session.generation_ambiguous,
            &second_methods,
            second_http,
        )?;
        session_nodes.push(SessionNodes {
            session_index,
            control_episode,
            id,
            scope: session.scope.clone(),
            generation_ambiguous: session.generation_ambiguous,
            directions: [first_nodes, second_nodes],
        });
    }
    Ok(session_nodes)
}

fn udp_messages(
    context: &mut Context<'_>,
    report: &ReconstructionReport,
    datagrams: &[u64],
) -> Result<(), Box<dyn Error>> {
    for message in &report.udp {
        let from_fragments = message.fragment_candidate.is_some();
        let mappings = context.mappings(&message.origins)?;
        let id = context.case.add_mapped_bytes_node("udp_payload", &message.bytes, &mappings, json!({
            "scope": message.scope, "source": message.source, "destination": message.destination,
            "available_at_record": message.packet, "from_fragments": from_fragments,
            "identity_ambiguous": from_fragments,
        }))?;
        context.packet_edges(
            message.origins.iter().map(|origin| origin.packet),
            id,
            if from_fragments {
                EvidenceStatus::Hypothesis
            } else {
                EvidenceStatus::Observed
            },
        )?;
        if let Some(candidate) = message.fragment_candidate {
            fragment_edge(context, datagrams, candidate, id)?;
        }
        if !message.trailing_bytes.is_empty() {
            let mappings = context.mappings(&message.trailing_origins)?;
            let trailing = context.case.add_mapped_bytes_node("udp_trailing_bytes", &message.trailing_bytes, &mappings, json!({
                "scope": message.scope, "source": message.source, "destination": message.destination,
                "available_at_record": message.packet, "from_fragments": from_fragments,
                "identity_ambiguous": from_fragments,
                "interpretation": "Bytes inside the IP payload after the declared UDP length; purpose is unresolved",
            }))?;
            context.packet_edges(
                message.trailing_origins.iter().map(|origin| origin.packet),
                trailing,
                if from_fragments {
                    EvidenceStatus::Hypothesis
                } else {
                    EvidenceStatus::Observed
                },
            )?;
            if let Some(candidate) = message.fragment_candidate {
                fragment_edge(context, datagrams, candidate, trailing)?;
            }
        }
    }
    Ok(())
}

fn fragment_edge(
    context: &mut Context<'_>,
    datagrams: &[u64],
    candidate: usize,
    id: u64,
) -> Result<(), Box<dyn Error>> {
    let from = *datagrams
        .get(candidate)
        .ok_or("missing fragment provenance candidate")?;
    context.edge(from, id, "derived_from", EvidenceStatus::Hypothesis,
        "This fragment candidate supplies transport header fields and bytes; datagram generation and receiver policy remain unresolved")
}

fn request_methods(
    stream: &Stream,
    generation_ambiguous: bool,
) -> (
    Vec<Option<HttpRequestMethod>>,
    Option<ParseReport<HttpMessage>>,
) {
    if generation_ambiguous || !stream.start_known || stream.sequence_ambiguous {
        return (Vec::new(), None);
    }
    let Some(coverage) = &stream.coverage else {
        return (Vec::new(), None);
    };
    if !coverage.unique() {
        return (Vec::new(), None);
    }
    let Some(run) = stream.iter_runs().next().filter(|run| run.offset == 0) else {
        return (Vec::new(), None);
    };
    let parsed = decode_http(
        run.bytes,
        ParseContext {
            start_known: true,
            end_observed: stream.end_observed,
        },
    );
    let methods = parsed
        .findings
        .iter()
        .map(|message| {
            if message.status != ParseStatus::Complete {
                return None;
            }
            let HttpStart::Request { method, .. } = message.start else {
                return None;
            };
            method.slice(run.bytes).map(|method| match method {
                b"HEAD" => HttpRequestMethod::Head,
                b"CONNECT" => HttpRequestMethod::Connect,
                _ => HttpRequestMethod::Other,
            })
        })
        .collect();
    (methods, Some(parsed))
}

fn add_stream<'a>(
    context: &mut Context<'_>,
    session: u64,
    stream: &'a Stream,
    generation_ambiguous: bool,
    methods: &[Option<HttpRequestMethod>],
    mut predecoded_http: Option<ParseReport<HttpMessage>>,
) -> Result<DirectionNodes<'a>, Box<dyn Error>> {
    let id = context.case.add_node("tcp_direction", None, Vec::new(), json!({
        "source": stream.source, "destination": stream.destination, "start_sequence": stream.start_sequence,
        "start_known": stream.start_known, "end_observed": stream.end_observed, "sequence_ambiguous": stream.sequence_ambiguous,
        "outside_segments": stream.outside_segments,
        "coverage": stream.coverage.as_ref().map(|range| json!({"length":range.length,"observed":range.observed_bytes,"missing":range.missing_bytes,"conflicting":range.conflicting_bytes,"omitted":range.omitted_bytes,"omitted_observations":range.omitted_observations})),
    }))?;
    context.edge(
        session,
        id,
        "contains",
        EvidenceStatus::Hypothesis,
        "Direction belongs to this capture-order TCP episode candidate",
    )?;
    let mappings = context.mappings(&stream.origins)?;
    let mut runs = Vec::new();
    for run in stream.iter_runs() {
        let cached_http = if run.offset == 0 && methods.is_empty() {
            predecoded_http.take()
        } else {
            None
        };
        runs.push(add_run(
            context,
            id,
            stream,
            &run,
            generation_ambiguous,
            methods,
            cached_http,
            &mappings,
        )?);
    }
    Ok(DirectionNodes {
        id,
        source: stream.source.clone(),
        destination: stream.destination.clone(),
        start_known: stream.start_known,
        end_observed: stream.end_observed,
        sequence_ambiguous: stream.sequence_ambiguous,
        runs,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal TCP run helper passes predecoded HTTP report alongside stream metadata"
)]
fn add_run<'a>(
    context: &mut Context<'_>,
    direction: u64,
    stream: &'a Stream,
    run: &ByteRun<'a>,
    generation_ambiguous: bool,
    methods: &[Option<HttpRequestMethod>],
    predecoded_http: Option<ParseReport<HttpMessage>>,
    stream_mappings: &[MappedRange],
) -> Result<RunNodes<'a>, Box<dyn Error>> {
    let mapped = clip(stream_mappings, run.offset, run.bytes.len())?;
    let start_known = stream.start_known
        && run.offset == 0
        && !stream.sequence_ambiguous
        && !generation_ambiguous;
    let end_observed = stream.end_observed
        && stream
            .coverage
            .as_ref()
            .is_some_and(|coverage| run.offset + run.bytes.len() == coverage.length)
        && !stream.sequence_ambiguous
        && !generation_ambiguous;
    let run_id = context.case.add_mapped_bytes_node(
        "tcp_byte_run",
        run.bytes,
        &mapped,
        json!({
            "offset": run.offset, "length": run.bytes.len(), "start_known": start_known,
            "end_observed": end_observed, "generation_ambiguous": generation_ambiguous,
        }),
    )?;
    context.edge(
        direction,
        run_id,
        "contains",
        EvidenceStatus::Observed,
        "Contiguous positions have one retained value and no relevant quota omission",
    )?;
    // Reuse predecoded HTTP only when ParseContext matches request_methods's parameters
    let reusable_http = if start_known && end_observed == stream.end_observed {
        predecoded_http
    } else {
        None
    };
    let ftp = applications::add(
        context,
        run_id,
        run.bytes,
        &mapped,
        ParseContext {
            start_known,
            end_observed,
        },
        if start_known { methods } else { &[] },
        reusable_http,
    )?;
    let blob = context
        .case
        .node(run_id)
        .and_then(|node| node.blob.clone())
        .ok_or("TCP byte run has no retained blob")?;
    Ok(RunNodes {
        id: run_id,
        blob,
        offset: run.offset,
        bytes: run.bytes,
        start_known,
        end_observed,
        origins: clipped_origins(&stream.origins, run.offset, run.bytes.len())?,
        mappings: mapped,
        ftp,
    })
}

fn clipped_origins(
    origins: &[Origin],
    offset: usize,
    length: usize,
) -> Result<Vec<Origin>, Box<dyn Error>> {
    let end = offset.checked_add(length).ok_or("TCP run range overflow")?;
    let mut clipped = Vec::new();
    for origin in origins {
        let origin_end = origin
            .offset
            .checked_add(origin.length)
            .ok_or("TCP origin range overflow")?;
        let first = origin.offset.max(offset);
        let last = origin_end.min(end);
        if first >= last {
            continue;
        }
        clipped.push(Origin {
            packet: origin.packet,
            frame_offset: origin
                .frame_offset
                .checked_add(first - origin.offset)
                .ok_or("TCP source frame range overflow")?,
            offset: first - offset,
            length: last - first,
        });
    }
    Ok(clipped)
}
