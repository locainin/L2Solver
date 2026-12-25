//! Ordered published evidence section decoders for sources, blobs, nodes, edges, and limitations

use super::stream::{CanonicalWriter, RecordReader, comma, invalid, json};
use crate::evidence::{
    Edge, MAX_LIMITATION_BYTES, MAX_NODE_DETAILS_BYTES, MAX_NODE_KIND_BYTES, MAX_NODE_RANGES,
    MAX_REASON_BYTES, MAX_RELATION_BYTES, MAX_TOTAL_DETAILS_BYTES, MAX_TOTAL_SOURCE_RANGES, Node,
    Source, SourceRange,
    case::{validate_content_id, validate_label, validate_text},
    published::{
        format::{
            BlobReference, Details, Header, INDEX_VERSION, LEGACY_VERSION, Record, VERSION,
            expand_compact_details,
        },
        runs::{MIN_EDGE_RUN, advance},
    },
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, Write},
    rc::Rc,
};

pub(super) struct Blobs {
    // Map each blob ID to (index, byte_length) for O(1) lookup and reference marking
    entries: HashMap<Rc<str>, (usize, usize)>,
    pub(super) ordered: Vec<Rc<str>>,
    referenced: Vec<bool>,
    pub(super) referenced_count: usize,
}

impl Blobs {
    fn mark_referenced(&mut self, index: usize) {
        if let Some(slot) = self.referenced.get_mut(index)
            && !*slot
        {
            *slot = true;
            self.referenced_count += 1;
        }
    }

    fn resolve_reference(
        &mut self,
        reference: Option<BlobReference>,
        version: u32,
    ) -> io::Result<Option<String>> {
        match reference {
            None => Ok(None),
            Some(BlobReference::Id(id)) => {
                let &(index, _) = self
                    .entries
                    .get(id.as_str())
                    .ok_or_else(|| invalid("missing node blob"))?;
                self.mark_referenced(index);
                Ok(Some(id))
            }
            Some(BlobReference::Index(index)) if version >= INDEX_VERSION => {
                let resolved = self
                    .ordered
                    .get(index)
                    .ok_or_else(|| invalid("missing node blob reference"))?
                    .to_string();
                self.mark_referenced(index);
                Ok(Some(resolved))
            }
            Some(BlobReference::Index(_)) => {
                Err(invalid("node blob reference requires version five"))
            }
        }
    }
}

pub(super) fn read_sources<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    canonical: &mut CanonicalWriter<'_, W>,
    count: usize,
) -> io::Result<Vec<Source>> {
    let mut sources = Vec::with_capacity(count);
    let mut source_ids = HashSet::new();
    for index in 0..count {
        let Record::Source(source) = reader.required()? else {
            return Err(invalid("expected source record"));
        };
        validate_content_id(&source.id).map_err(io::Error::other)?;
        validate_label(&source.label).map_err(io::Error::other)?;
        validate_text(&source.kind, 64, "source kind").map_err(io::Error::other)?;
        let mut names = HashSet::new();
        names.insert(source.label.as_str());
        for alias in &source.aliases {
            validate_label(alias).map_err(io::Error::other)?;
            if !names.insert(alias.as_str()) {
                return Err(invalid("duplicate evidence source alias"));
            }
        }
        if !source_ids.insert(source.id.clone()) {
            return Err(invalid("duplicate evidence source"));
        }
        comma(canonical, index)?;
        json(canonical, &source)?;
        sources.push(source);
    }
    Ok(sources)
}

pub(super) fn read_blobs<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    canonical: &mut CanonicalWriter<'_, W>,
    header: &Header,
    sources: &[Source],
) -> io::Result<Blobs> {
    let mut blobs = Blobs {
        entries: HashMap::new(),
        ordered: Vec::new(),
        referenced: Vec::new(),
        referenced_count: 0,
    };
    blobs
        .entries
        .try_reserve(header.counts.blobs)
        .map_err(io::Error::other)?;
    blobs
        .ordered
        .try_reserve_exact(header.counts.blobs)
        .map_err(io::Error::other)?;
    blobs
        .referenced
        .try_reserve_exact(header.counts.blobs)
        .map_err(io::Error::other)?;
    let mut total_blob_bytes = 0_usize;
    for index in 0..header.counts.blobs {
        let Record::Blob(blob) = reader.required()? else {
            return Err(invalid("expected blob record"));
        };
        validate_content_id(&blob.id).map_err(io::Error::other)?;
        if header.version == LEGACY_VERSION && blob.schema_payload.is_some() {
            return Err(invalid("version three cannot contain schema payloads"));
        }
        total_blob_bytes = total_blob_bytes
            .checked_add(blob.byte_length)
            .ok_or_else(|| invalid("evidence blob byte total overflow"))?;
        if header
            .metadata
            .blob_byte_limit
            .is_some_and(|maximum| total_blob_bytes > maximum)
        {
            return Err(invalid("evidence blobs exceed declared blob byte limit"));
        }
        let id = Rc::<str>::from(blob.id.as_str());
        if blobs
            .entries
            .insert(Rc::clone(&id), (index, blob.byte_length))
            .is_some()
        {
            return Err(invalid("duplicate evidence blob"));
        }
        // Share the validated ID between ordered and keyed lookups
        blobs.ordered.push(id);
        blobs.referenced.push(false);
        comma(canonical, index)?;
        json(canonical, &blob)?;
    }
    for source in sources {
        if let Some(id) = &source.blob {
            let &(index, size) = blobs
                .entries
                .get(id.as_str())
                .ok_or_else(|| invalid("missing source blob"))?;
            if id != &source.id || u64::try_from(size).ok() != Some(source.length) {
                return Err(invalid("source blob identity or size differs"));
            }
            blobs.mark_referenced(index);
        }
    }
    Ok(blobs)
}

pub(super) fn read_nodes<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    canonical: &mut CanonicalWriter<'_, W>,
    header: &Header,
    sources: &[Source],
    blobs: &mut Blobs,
) -> io::Result<()> {
    let mut total_ranges = 0_usize;
    let mut total_details = 0_usize;
    for index in 0..header.counts.nodes {
        let Record::Node(record) = reader.required()? else {
            return Err(invalid("expected node record"));
        };
        if u64::try_from(index).ok().and_then(|n| n.checked_add(1)) != Some(record.0) {
            return Err(invalid("noncanonical evidence node ID"));
        }
        let blob = blobs.resolve_reference(record.2, header.version)?;
        total_ranges = total_ranges
            .checked_add(record.3.len())
            .ok_or_else(|| invalid("range count overflow"))?;
        if record.3.len() > MAX_NODE_RANGES || total_ranges > MAX_TOTAL_SOURCE_RANGES {
            return Err(invalid("evidence source range limit exceeded"));
        }
        let mut ranges = Vec::with_capacity(record.3.len());
        for (source_index, packet, offset, length) in record.3 {
            let source = sources
                .get(source_index)
                .ok_or_else(|| invalid("missing evidence source reference"))?;
            if length == 0
                || packet == Some(0)
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > source.length)
            {
                return Err(invalid("invalid evidence source range"));
            }
            ranges.push(SourceRange {
                source: source.id.clone(),
                packet,
                offset,
                length,
            });
        }
        // The normalized wrapper has field tags in addition to the original details
        if record.4.get().len() > MAX_NODE_DETAILS_BYTES * 16 {
            return Err(invalid("evidence node details exceed their limit"));
        }
        let (details, detail_bytes) = if header.version == LEGACY_VERSION {
            let details: Details =
                serde_json::from_str(record.4.get()).map_err(io::Error::other)?;
            details.expand(&header.strings.0)?
        } else {
            expand_compact_details(
                &record.4,
                &header.strings.0,
                blob.as_deref(),
                header.version,
            )?
        };
        total_details = total_details
            .checked_add(detail_bytes)
            .ok_or_else(|| invalid("evidence detail count overflow"))?;
        if total_details > MAX_TOTAL_DETAILS_BYTES {
            return Err(invalid("evidence Case details exceed their limit"));
        }
        let node = Node {
            id: record.0,
            kind: record.1.resolve(&header.strings.0)?,
            blob,
            ranges,
            details,
        };
        validate_text(&node.kind, MAX_NODE_KIND_BYTES, "node kind").map_err(io::Error::other)?;
        comma(canonical, index)?;
        json(canonical, &node)?;
    }
    Ok(())
}

pub(super) fn read_edges<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    canonical: &mut CanonicalWriter<'_, W>,
    header: &Header,
) -> io::Result<()> {
    let max_node = u64::try_from(header.counts.nodes).map_err(io::Error::other)?;
    let mut index = 0;
    while index < header.counts.edges {
        let (mut edge, from_step, to_step, length) = match reader.required()? {
            Record::Edge(record) => (
                Edge {
                    from: record.0,
                    to: record.1,
                    relation: record.2.resolve(&header.strings.0)?,
                    status: record.3,
                    reason: record.4.resolve(&header.strings.0)?,
                },
                0,
                0,
                1,
            ),
            Record::EdgeRun(record) => {
                if header.version != VERSION {
                    return Err(invalid("edge run requires version six"));
                }
                if record.4 < MIN_EDGE_RUN
                    || !(-1..=1).contains(&record.2)
                    || !(-1..=1).contains(&record.3)
                {
                    return Err(invalid("invalid evidence edge run"));
                }
                if record.4 > header.counts.edges - index {
                    return Err(invalid("edge run exceeds declared edge count"));
                }
                (
                    Edge {
                        from: record.0,
                        to: record.1,
                        relation: record.5.resolve(&header.strings.0)?,
                        status: record.6,
                        reason: record.7.resolve(&header.strings.0)?,
                    },
                    record.2,
                    record.3,
                    record.4,
                )
            }
            _ => return Err(invalid("expected edge record")),
        };
        if edge.from == 0 || edge.to == 0 || edge.from > max_node || edge.to > max_node {
            return Err(invalid("missing edge endpoint"));
        }
        // Validate the last endpoint before expanding any run into canonical output
        let distance = u64::try_from(length - 1).map_err(io::Error::other)?;
        let last_from = advance(edge.from, from_step, distance)
            .ok_or_else(|| invalid("invalid evidence edge run endpoint"))?;
        let last_to = advance(edge.to, to_step, distance)
            .ok_or_else(|| invalid("invalid evidence edge run endpoint"))?;
        if last_from == 0 || last_to == 0 || last_from > max_node || last_to > max_node {
            return Err(invalid("invalid evidence edge run endpoint"));
        }
        validate_text(&edge.relation, MAX_RELATION_BYTES, "edge relation")
            .map_err(io::Error::other)?;
        validate_text(&edge.reason, MAX_REASON_BYTES, "edge reason").map_err(io::Error::other)?;
        for offset in 0..length {
            comma(canonical, index)?;
            json(canonical, &edge)?;
            index += 1;
            if offset + 1 < length {
                edge.from = advance(edge.from, from_step, 1)
                    .ok_or_else(|| invalid("invalid evidence edge run endpoint"))?;
                edge.to = advance(edge.to, to_step, 1)
                    .ok_or_else(|| invalid("invalid evidence edge run endpoint"))?;
            }
        }
    }
    Ok(())
}

pub(super) fn read_limitations<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    canonical: &mut CanonicalWriter<'_, W>,
    count: usize,
) -> io::Result<()> {
    for index in 0..count {
        let Record::Limitation(value) = reader.required()? else {
            return Err(invalid("expected limitation record"));
        };
        validate_text(&value, MAX_LIMITATION_BYTES, "limitation").map_err(io::Error::other)?;
        comma(canonical, index)?;
        json(canonical, &value)?;
    }
    Ok(())
}
