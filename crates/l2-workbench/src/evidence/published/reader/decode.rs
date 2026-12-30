//! Top-level published evidence decoding, header validation, and legacy pass-through

use super::{
    PublishedEvent, Visitor,
    sections::{read_blobs, read_edges, read_limitations, read_nodes, read_sources},
    stream::{CanonicalWriter, RecordReader, invalid, json},
};
use crate::{
    evidence::{
        MAX_BLOBS, MAX_EDGES, MAX_LIMITATIONS, MAX_LOGICAL_EDGES, MAX_NODES, MAX_SOURCES,
        SCHEMA_VERSION,
        published::{
            PublishedEvidenceLimits,
            canonical::PLACEHOLDER,
            format::{
                COMPACT_VERSION, Counts, GROUPED_VERSION, Header, INDEX_VERSION, LEGACY_VERSION,
                RUN_VERSION, Record, VERSION,
            },
        },
    },
    serialization::BoundedWriter,
};
use std::io::{self, BufRead, Read, Write};

/// Decode supported published records to canonical version-two JSON Lines
///
/// Versions three through eight check record order, references, ranges, declared counts, and Case IDs
/// Version two is parsed as a stream and copied without changing its bytes. A caller that
/// persists the output should publish it only after this function succeeds
///
/// # Errors
/// Returns an error for unsupported versions, malformed records, exceeded limits, invalid
/// references, inconsistent identities, or failed input or output
pub fn decode_published_evidence<R: BufRead, W: Write>(
    version: u32,
    input: R,
    output: W,
    limits: PublishedEvidenceLimits,
) -> io::Result<()> {
    if version == 2 {
        validate_limits(limits)?;
        return decode_legacy(input, output, limits.maximum_stream_bytes);
    }
    decode_normalized(input, output, limits, version, &mut |_| Ok(()))
}

/// Visit normalized records (versions three through eight) without buffering a Case
///
/// Treat events as provisional until the complete stream succeeds. The callback can
/// stop decoding immediately by returning an error
///
/// # Errors
/// Returns an error for unsupported versions, malformed graphs, exceeded limits,
/// failed input, or a callback failure
pub fn visit_published_evidence<R: BufRead>(
    version: u32,
    input: R,
    limits: PublishedEvidenceLimits,
    mut visit: impl FnMut(PublishedEvent<'_>) -> io::Result<()>,
) -> io::Result<()> {
    decode_normalized(input, io::sink(), limits, version, &mut visit)
}

fn validate_limits(limits: PublishedEvidenceLimits) -> io::Result<()> {
    if limits.maximum_stream_bytes == 0 || limits.maximum_record_bytes == 0 {
        return Err(io::Error::other("evidence limits must be nonzero"));
    }
    Ok(())
}

fn decode_legacy<R: BufRead, W: Write>(input: R, output: W, maximum: u64) -> io::Result<()> {
    let mut tee = Tee {
        input,
        output: BoundedWriter::new(io::BufWriter::new(output), maximum),
    };
    let records =
        serde_json::Deserializer::from_reader(&mut tee).into_iter::<serde::de::IgnoredAny>();
    for record in records {
        record.map_err(io::Error::other)?;
    }
    tee.output.flush()?;
    Ok(())
}

struct Tee<R, W> {
    input: R,
    output: BoundedWriter<W>,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(bytes)?;
        let read = bytes
            .get(..n)
            .ok_or_else(|| invalid("invalid legacy read length"))?;
        self.output.write_all(read)?;
        Ok(n)
    }
}

fn decode_normalized<R: BufRead, W: Write>(
    input: R,
    output: W,
    limits: PublishedEvidenceLimits,
    version: u32,
    visit: &mut Visitor<'_>,
) -> io::Result<()> {
    validate_limits(limits)?;
    if !matches!(
        version,
        LEGACY_VERSION | COMPACT_VERSION | INDEX_VERSION | RUN_VERSION | GROUPED_VERSION | VERSION
    ) {
        return Err(io::Error::other("unsupported published evidence version"));
    }
    let mut records = RecordReader::new(input, limits);
    let mut output = BoundedWriter::new(output, limits.maximum_stream_bytes);
    let mut previous_ordinal = 0;
    while let Some(record) = records.next()? {
        let Record::Header(header) = record else {
            return Err(invalid("expected evidence header"));
        };
        if header.ordinal <= previous_ordinal {
            return Err(invalid("evidence Case ordinals are not increasing"));
        }
        previous_ordinal = header.ordinal;
        read_case(&mut records, &mut output, &header, version, visit)?;
    }
    Ok(())
}

fn read_case<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    output: &mut BoundedWriter<W>,
    header: &Header,
    version: u32,
    visit: &mut Visitor<'_>,
) -> io::Result<()> {
    validate_header(header, version, reader.remaining())?;
    visit(PublishedEvent::Header {
        ordinal: header.ordinal,
        case_id: &header.case_id,
        scope: header.scope.get(),
        node_count: header.counts.nodes,
    })?;
    let mut canonical = CanonicalWriter::new(output, header.ordinal);
    canonical.write_all(b"{\"case_id\":\"")?;
    canonical.write_id(&header.case_id)?;
    canonical.write_all(b"\",\"scope\":")?;
    json(&mut canonical, &header.scope)?;
    canonical.write_all(b",\"metadata\":")?;
    json(&mut canonical, &header.metadata)?;
    canonical.write_all(b",\"sources\":[")?;
    // Ordered sections prevent a reference from arriving before its source table
    let sources = read_sources(reader, &mut canonical, header.counts.sources, visit)?;
    canonical.write_all(b"],\"blobs\":[")?;
    let mut blobs = read_blobs(reader, &mut canonical, header, &sources, visit)?;
    canonical.write_all(b"],\"nodes\":[")?;
    read_nodes(reader, &mut canonical, header, &sources, &mut blobs, visit)?;
    if blobs.has_orphan()? {
        return Err(invalid("orphan evidence blob"));
    }
    drop(blobs);
    canonical.write_all(b"],\"edges\":[")?;
    read_edges(reader, &mut canonical, header, visit)?;
    canonical.write_all(b"],\"limitations\":[")?;
    read_limitations(reader, &mut canonical, header.counts.limitations, visit)?;
    if !matches!(reader.required()?, Record::End) {
        return Err(invalid("expected end of evidence Case"));
    }
    canonical.write_all(b"]}\n")?;
    // The canonical digest covers the complete graph, including limitations and receipts
    if format!(
        "case-{}",
        l2_core::hex::encode_hex(&canonical.finalize_digest())
    ) != header.case_id
    {
        return Err(invalid("evidence Case identity does not match its graph"));
    }
    visit(PublishedEvent::End)
}

fn validate_header(header: &Header, version: u32, remaining: u64) -> io::Result<()> {
    let Counts {
        sources,
        blobs,
        nodes,
        edges,
        limitations,
    } = header.counts;
    // Grouped v7 raised only the logical edge bound. Its other limits are
    // identical to earlier in-memory formats
    let legacy_edges = if version == GROUPED_VERSION {
        MAX_LOGICAL_EDGES
    } else {
        MAX_EDGES
    };
    let exceeds_legacy = blobs > MAX_BLOBS
        || nodes > MAX_NODES
        || limitations > MAX_LIMITATIONS
        || edges > legacy_edges;
    if header.version != version
        || header.metadata.schema_version != SCHEMA_VERSION
        || header.metadata.blob_byte_limit == Some(0)
        || header.ordinal == 0
        || sources > MAX_SOURCES
        // Each distinct blob must have a source or a node. Each row consumes at
        // least one byte. Reject impossible claims before exposing a header event
        || blobs > nodes.saturating_add(sources)
        || nodes.saturating_add(blobs) as u64 > remaining
        // Paged sections allocate per record and charge the expanded stream
        // The earlier formats also promise an in-memory Case representation
        || (version <= GROUPED_VERSION && exceeds_legacy)
        || header.case_id.len() != PLACEHOLDER.len()
        || !header.case_id.strip_prefix("case-").is_some_and(|digest| {
            digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(invalid("invalid evidence header"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_zero_blob_limit_and_orphan_blobs() {
        let valid_id = format!("sha256:{}", "a".repeat(64));
        let case_id = format!("case-{}", "0".repeat(64));
        let limits = PublishedEvidenceLimits::new(1024 * 1024, 64 * 1024);

        // blob_byte_limit == 0 must be rejected
        let zero_limit = format!(
            "{{\"record\":\"header\",\"value\":{{\"version\":6,\"ordinal\":1,\"case_id\":\"{case_id}\",\"scope\":{{\"kind\":\"run\"}},\"metadata\":{{\"schema_version\":{SCHEMA_VERSION},\"collection_complete\":true,\"blob_byte_limit\":0}},\"strings\":[],\"counts\":{{\"sources\":0,\"blobs\":0,\"nodes\":0,\"edges\":0,\"limitations\":0}}}}}}\n{{\"record\":\"end\"}}\n"
        );
        assert!(decode_published_evidence(6, Cursor::new(zero_limit), Vec::new(), limits).is_err());

        // Blob exceeding blob_byte_limit must be rejected
        let over_limit = format!(
            "{{\"record\":\"header\",\"value\":{{\"version\":6,\"ordinal\":1,\"case_id\":\"{case_id}\",\"scope\":{{\"kind\":\"run\"}},\"metadata\":{{\"schema_version\":{SCHEMA_VERSION},\"collection_complete\":true,\"blob_byte_limit\":4}},\"strings\":[],\"counts\":{{\"sources\":0,\"blobs\":1,\"nodes\":0,\"edges\":0,\"limitations\":0}}}}}}\n{{\"record\":\"blob\",\"value\":{{\"id\":\"{valid_id}\",\"byte_length\":8,\"representation\":\"omitted\"}}}}\n{{\"record\":\"end\"}}\n"
        );
        assert!(decode_published_evidence(6, Cursor::new(over_limit), Vec::new(), limits).is_err());

        // Unreferenced (orphan) blob must be rejected
        let orphan = format!(
            "{{\"record\":\"header\",\"value\":{{\"version\":6,\"ordinal\":1,\"case_id\":\"{case_id}\",\"scope\":{{\"kind\":\"run\"}},\"metadata\":{{\"schema_version\":{SCHEMA_VERSION},\"collection_complete\":true,\"blob_byte_limit\":16}},\"strings\":[],\"counts\":{{\"sources\":0,\"blobs\":1,\"nodes\":0,\"edges\":0,\"limitations\":0}}}}}}\n{{\"record\":\"blob\",\"value\":{{\"id\":\"{valid_id}\",\"byte_length\":4,\"representation\":\"omitted\"}}}}\n{{\"record\":\"end\"}}\n"
        );
        assert!(decode_published_evidence(6, Cursor::new(orphan), Vec::new(), limits).is_err());
    }
}
