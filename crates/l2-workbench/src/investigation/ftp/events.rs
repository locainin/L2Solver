use crate::{
    application::{
        ByteRange,
        ftp::{
            FtpCommandAction, FtpControlEvent, FtpItem,
            association::{FtpControlEventKind, MAX_CONTROL_EVENTS},
        },
    },
    evidence::EvidenceStatus,
    investigation::{
        graph::{Context, MappedRange},
        network::{DirectionNodes, RunNodes, SessionNodes},
    },
    reconstruction::Origin,
};
use serde_json::json;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BinaryHeap},
    error::Error,
};

pub(super) struct PreparedEvents<'a> {
    pub(super) bindings: Vec<EventBinding<'a>>,
    pub(super) events: Vec<FtpControlEvent>,
    pub(super) transfer_binding_indices: Vec<usize>,
    pub(super) omitted_events: usize,
    pub(super) unlocated_events: usize,
}

pub(super) struct EventBinding<'a> {
    pub(super) event: FtpControlEvent,
    pub(super) item: &'a FtpItem,
    pub(super) line_origins: Vec<Origin>,
    pub(super) argument_origins: Option<Vec<Origin>>,
    pub(super) session_index: usize,
    pub(super) direction_index: usize,
    pub(super) run_index: usize,
    pub(super) control_node: u64,
    pub(super) order: EventOrder,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct EventOrder {
    pub(super) packet: u32,
    pub(super) stream_offset: usize,
    pub(super) session_index: usize,
    pub(super) direction_index: usize,
    pub(super) run_index: usize,
}

impl PartialEq for EventBinding<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.order == other.order
    }
}

impl Eq for EventBinding<'_> {}

impl PartialOrd for EventBinding<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EventBinding<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order.cmp(&other.order)
    }
}

#[derive(Clone, Copy)]
struct Availability {
    end: usize,
    packet: u32,
    origin_index: usize,
}

struct SupportedRange {
    packet: u32,
    origins: Vec<Origin>,
}

pub(super) fn prepare_events<'a>(
    context: &mut Context<'_>,
    sessions: &'a [SessionNodes<'a>],
) -> Result<PreparedEvents<'a>, Box<dyn Error>> {
    let (mut bindings, omitted_events, unlocated_events) = collect_events(sessions)?;
    let mut events = Vec::with_capacity(bindings.len());
    let mut transfer_binding_indices = Vec::new();
    for (index, binding) in bindings.iter_mut().enumerate() {
        let session = session_nodes(sessions, binding.session_index)?;
        let direction = direction_nodes(session, binding.direction_index)?;
        let run = run_nodes(direction, binding.run_index)?;
        binding.control_node = add_control_candidate(context, session, direction, run, binding)?;
        if matches!(binding.event.kind, FtpControlEventKind::Transfer { .. }) {
            transfer_binding_indices.push(index);
        }
        events.push(binding.event.clone());
    }
    if omitted_events != 0 || unlocated_events != 0 {
        context.incomplete = true;
        context.case.add_limitation(
            "Some supported FTP control events could not be retained or tied to an earliest capture prefix",
        )?;
    }
    Ok(PreparedEvents {
        bindings,
        events,
        transfer_binding_indices,
        omitted_events,
        unlocated_events,
    })
}

fn collect_events<'a>(
    sessions: &'a [SessionNodes<'a>],
) -> Result<(Vec<EventBinding<'a>>, usize, usize), Box<dyn Error>> {
    // Allocate lazily so captures without FTP findings do not reserve ~1 MiB upfront
    let mut earliest = BinaryHeap::new();
    let mut supported_events = 0_usize;
    let mut unlocated_events = 0_usize;

    for session in sessions {
        for (direction_index, direction) in session.directions.iter().enumerate() {
            for (run_index, run) in direction.runs.iter().enumerate() {
                if run.ftp.findings.is_empty() {
                    continue;
                }
                let availability = availability_index(&run.origins, run.bytes.len())?;
                for item in &run.ftp.findings {
                    let Some(mut event) = FtpControlEvent::from_item(
                        session.scope.clone(),
                        0,
                        run.offset,
                        session.control_episode,
                        direction.source.clone(),
                        direction.destination.clone(),
                        item,
                    ) else {
                        continue;
                    };
                    supported_events = supported_events.saturating_add(1);
                    let Some(line_support) =
                        supported_origins(&run.origins, &availability, item.range)?
                    else {
                        unlocated_events = unlocated_events.saturating_add(1);
                        continue;
                    };
                    let argument_origins = transfer_argument(item)
                        .map(|range| supported_origins(&run.origins, &availability, range))
                        .transpose()?
                        .flatten()
                        .map(|support| support.origins);
                    event.packet = line_support.packet;
                    let order = EventOrder {
                        packet: line_support.packet,
                        stream_offset: event.range.offset,
                        session_index: session.session_index,
                        direction_index,
                        run_index,
                    };
                    let binding = EventBinding {
                        event,
                        item,
                        line_origins: line_support.origins,
                        argument_origins,
                        session_index: session.session_index,
                        direction_index,
                        run_index,
                        control_node: 0,
                        order,
                    };
                    if earliest.len() < MAX_CONTROL_EVENTS {
                        earliest.push(binding);
                    } else if earliest.peek().is_some_and(|latest| binding < *latest) {
                        earliest.pop();
                        earliest.push(binding);
                    }
                }
            }
        }
    }

    let omitted = supported_events
        .saturating_sub(earliest.len())
        .saturating_sub(unlocated_events);
    let mut bindings = earliest.into_vec();
    bindings.sort_by_key(|binding| binding.order);
    Ok((bindings, omitted, unlocated_events))
}

fn availability_index(
    origins: &[Origin],
    run_length: usize,
) -> Result<BTreeMap<usize, Availability>, Box<dyn Error>> {
    let mut ordered = Vec::with_capacity(origins.len());
    for (origin_index, origin) in origins.iter().enumerate() {
        let end = origin
            .offset
            .checked_add(origin.length)
            .ok_or("FTP provenance range overflow")?;
        if end > run_length {
            return Err("FTP provenance exceeds its contiguous TCP run".into());
        }
        if origin.length != 0 {
            ordered.push((origin.packet, origin.offset, end, origin_index));
        }
    }
    ordered.sort_unstable();

    let mut earliest: BTreeMap<usize, Availability> = BTreeMap::new();
    for (packet, start, end, origin_index) in ordered {
        let mut cursor = start;
        while cursor < end {
            if let Some((_, covered)) = earliest.range(..=cursor).next_back()
                && covered.end > cursor
            {
                cursor = covered.end.min(end);
                continue;
            }
            if let Some((&next_start, _)) = earliest.range(cursor..).next() {
                let gap_end = next_start.min(end);
                if gap_end > cursor {
                    earliest.insert(
                        cursor,
                        Availability {
                            end: gap_end,
                            packet,
                            origin_index,
                        },
                    );
                    cursor = gap_end;
                }
            } else {
                earliest.insert(
                    cursor,
                    Availability {
                        end,
                        packet,
                        origin_index,
                    },
                );
                break;
            }
        }
    }
    Ok(earliest)
}

fn supported_origins(
    origins: &[Origin],
    availability: &BTreeMap<usize, Availability>,
    target: ByteRange,
) -> Result<Option<SupportedRange>, Box<dyn Error>> {
    if target.length == 0 {
        return Ok(None);
    }
    let end = target
        .offset
        .checked_add(target.length)
        .ok_or("FTP line range overflow")?;
    let mut cursor = target.offset;
    let mut latest_packet = 0;
    let mut supported = Vec::new();

    while cursor < end {
        let Some((start, available)) = availability
            .range(..=cursor)
            .next_back()
            .filter(|(_, span)| span.end > cursor)
        else {
            return Ok(None);
        };
        let first = (*start).max(target.offset);
        let last = available.end.min(end);
        let origin = origins
            .get(available.origin_index)
            .ok_or("FTP availability index references a missing origin")?;
        supported.push(Origin {
            packet: available.packet,
            frame_offset: origin
                .frame_offset
                .checked_add(first - origin.offset)
                .ok_or("FTP source frame offset overflow")?,
            offset: first - target.offset,
            length: last - first,
        });
        latest_packet = latest_packet.max(available.packet);
        cursor = last;
    }
    Ok(Some(SupportedRange {
        packet: latest_packet,
        origins: supported,
    }))
}

fn add_control_candidate(
    context: &mut Context<'_>,
    session: &SessionNodes<'_>,
    direction: &DirectionNodes<'_>,
    run: &RunNodes<'_>,
    binding: &EventBinding<'_>,
) -> Result<u64, Box<dyn Error>> {
    let mappings = context.mappings(&binding.line_origins)?;
    let line_bytes = binding
        .item
        .range
        .slice(run.bytes)
        .ok_or("FTP control line exceeds its TCP run")?;
    let id = context.case.add_node(
        "ftp_control_candidate",
        Some(&run.blob),
        source_ranges(&mappings),
        json!({
            "event": binding.event,
            "line": binding.item,
            "tcp_episode_node": session.id,
            "tcp_direction_node": direction.id,
            "tcp_byte_run_node": run.id,
            "run_range": binding.item.range,
            "stream_range": ByteRange::new(run.offset.checked_add(binding.item.range.offset).ok_or("FTP stream offset overflow")?, binding.item.range.length),
            "available_at_record": binding.event.packet,
            "raw_line_length": line_bytes.len(),
            "interpretation": "A bounded FTP control-line candidate with earliest retained record-prefix provenance",
        }),
    )?;
    context.edge(
        run.id,
        id,
        "derived_from",
        EvidenceStatus::ConstraintSatisfied,
        "The control-line range is selected from this exact retained TCP byte-run blob",
    )?;
    Ok(id)
}

pub(super) fn transfer_argument(item: &FtpItem) -> Option<ByteRange> {
    let crate::application::ftp::FtpKind::Command(command) = &item.kind else {
        return None;
    };
    matches!(
        command.action,
        FtpCommandAction::Retrieve | FtpCommandAction::Store
    )
    .then_some(command.argument_range?)
}

pub(super) fn source_ranges(mappings: &[MappedRange]) -> Vec<crate::evidence::SourceRange> {
    mappings
        .iter()
        .map(|mapping| mapping.range.clone())
        .collect()
}

pub(super) fn find_session<'b, 'a>(
    sessions: &'b [SessionNodes<'a>],
    index: usize,
) -> Option<&'b SessionNodes<'a>> {
    sessions
        .get(index)
        .filter(|session| session.session_index == index)
        .or_else(|| {
            sessions
                .iter()
                .find(|session| session.session_index == index)
        })
}

pub(super) fn session_nodes<'b, 'a>(
    sessions: &'b [SessionNodes<'a>],
    index: usize,
) -> Result<&'b SessionNodes<'a>, Box<dyn Error>> {
    find_session(sessions, index)
        .ok_or_else(|| "FTP association references an omitted TCP episode".into())
}

pub(super) fn direction_nodes<'b, 'a>(
    session: &'b SessionNodes<'a>,
    index: usize,
) -> Result<&'b DirectionNodes<'a>, Box<dyn Error>> {
    session
        .directions
        .get(index)
        .ok_or_else(|| "FTP control direction is absent".into())
}

pub(super) fn run_nodes<'b, 'a>(
    direction: &'b DirectionNodes<'a>,
    index: usize,
) -> Result<&'b RunNodes<'a>, Box<dyn Error>> {
    direction
        .runs
        .get(index)
        .ok_or_else(|| "FTP control run is absent".into())
}
