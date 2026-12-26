use super::model::TracePacketRange;
use crate::{
    evidence::{Case, Node, SourceRange},
    reconstruction::{Origin, ReconstructionReport},
};
use std::collections::{HashMap, hash_map::Entry};

pub(super) struct Candidate {
    pub(super) ranges: Vec<TracePacketRange>,
    pub(super) provenance_complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PacketSource {
    source: String,
    source_offset: u64,
    captured_length: usize,
}

impl PacketSource {
    fn packet_range(
        &self,
        origin: &Origin,
        relative: usize,
        length: usize,
    ) -> Option<TracePacketRange> {
        let frame_offset = origin.frame_offset.checked_add(relative)?;
        let frame_end = frame_offset.checked_add(length)?;
        if frame_end > self.captured_length {
            return None;
        }
        let source_offset = self
            .source_offset
            .checked_add(u64::try_from(frame_offset).ok()?)?;
        Some(TracePacketRange {
            source: self.source.clone(),
            packet: u64::from(origin.packet),
            offset: source_offset,
            length: u64::try_from(length).ok()?,
        })
    }
}

pub(super) fn packet_map_covers_reconstruction(
    packet_ranges: &HashMap<u32, PacketSource>,
    reconstruction: &ReconstructionReport,
) -> bool {
    let Some(last_record) = u32::try_from(reconstruction.frames).ok() else {
        return false;
    };
    usize::try_from(reconstruction.frames).ok() == Some(packet_ranges.len())
        && packet_ranges
            .keys()
            .all(|packet| (1..=last_record).contains(packet))
}

pub(super) fn provenance_candidate(
    origins: &[Origin],
    start: usize,
    end: usize,
    packet_ranges: &HashMap<u32, PacketSource>,
) -> Candidate {
    let mut ranges = Vec::new();
    let mut covered = Vec::new();
    for origin in origins {
        append_origin_intersection(origin, start, end, packet_ranges, &mut ranges, &mut covered);
    }
    let provenance_complete = covers_interval(&mut covered, start, end);
    Candidate {
        ranges,
        provenance_complete,
    }
}

fn append_origin_intersection(
    origin: &Origin,
    match_start: usize,
    match_end: usize,
    packet_ranges: &HashMap<u32, PacketSource>,
    ranges: &mut Vec<TracePacketRange>,
    covered: &mut Vec<(usize, usize)>,
) {
    let Some(origin_end) = origin.offset.checked_add(origin.length) else {
        return;
    };
    let start = origin.offset.max(match_start);
    let end = origin_end.min(match_end);
    if start >= end {
        return;
    }
    let relative = start.saturating_sub(origin.offset);
    let Some(source) = packet_ranges.get(&origin.packet) else {
        return;
    };
    let Some(range) = source.packet_range(origin, relative, end - start) else {
        return;
    };
    ranges.push(range);
    covered.push((start, end));
}

fn covers_interval(ranges: &mut [(usize, usize)], start: usize, end: usize) -> bool {
    ranges.sort_unstable();
    let mut cursor = start;
    for &(range_start, range_end) in ranges.iter() {
        if range_start > cursor {
            return false;
        }
        cursor = cursor.max(range_end);
        if cursor >= end {
            return true;
        }
    }
    false
}

pub(super) fn packet_source_map(case: &Case, capture_scope: &str) -> HashMap<u32, PacketSource> {
    let mut candidates = HashMap::new();
    for node in case.nodes().iter().filter(|node| node.kind == "packet") {
        for range in &node.ranges {
            let Some((packet, source)) = packet_source(node, range) else {
                continue;
            };
            if capture_scope == source.source {
                retain_packet_source(&mut candidates, packet, source);
            }
        }
    }
    candidates
        .into_iter()
        .filter_map(|(packet, source)| source.map(|value| (packet, value)))
        .collect()
}

fn retain_packet_source(
    candidates: &mut HashMap<u32, Option<PacketSource>>,
    packet: u32,
    source: PacketSource,
) {
    match candidates.entry(packet) {
        Entry::Vacant(entry) => {
            entry.insert(Some(source));
        }
        Entry::Occupied(mut entry) => {
            if entry
                .get()
                .as_ref()
                .is_some_and(|current| current == &source)
            {
                return;
            }
            entry.insert(None);
        }
    }
}

fn packet_source(node: &Node, range: &SourceRange) -> Option<(u32, PacketSource)> {
    let packet = u32::try_from(node.details.get("record")?.as_u64()?).ok()?;
    let captured_length = usize::try_from(node.details.get("captured_length")?.as_u64()?).ok()?;
    let captured_length_u64 = u64::try_from(captured_length).ok()?;
    if range.packet != Some(u64::from(packet)) || range.length < captured_length_u64 {
        return None;
    }
    Some((
        packet,
        PacketSource {
            source: range.source.clone(),
            source_offset: range.offset,
            captured_length,
        },
    ))
}
