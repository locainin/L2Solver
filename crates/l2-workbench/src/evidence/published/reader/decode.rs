//! Top-level published evidence decoding, header validation, and legacy pass-through

use super::{
    sections::{read_blobs, read_edges, read_limitations, read_nodes, read_sources},
    stream::{CanonicalWriter, RecordReader, invalid, json},
};
use crate::{
    evidence::{
        MAX_BLOBS, MAX_EDGES, MAX_LIMITATIONS, MAX_NODES, MAX_SOURCES, SCHEMA_VERSION,
        published::{
            PublishedEvidenceLimits,
            canonical::PLACEHOLDER,
            format::{
                COMPACT_VERSION, Counts, Header, INDEX_VERSION, LEGACY_VERSION, Record, VERSION,
            },
        },
    },
    serialization::BoundedWriter,
};
use std::io::{self, BufRead, Read, Write};

/// Decode supported published records to canonical version-two JSON Lines
///
/// Versions three through six check record order, references, ranges, declared counts, and Case IDs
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
    if limits.maximum_stream_bytes == 0 || limits.maximum_record_bytes == 0 {
        return Err(io::Error::other("evidence limits must be nonzero"));
    }
    match version {
        2 => decode_legacy(input, output, limits.maximum_stream_bytes),
        LEGACY_VERSION | COMPACT_VERSION | INDEX_VERSION | VERSION => {
            decode_normalized(input, output, limits, version)
        }
        _ => Err(io::Error::other("unsupported published evidence version")),
    }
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
) -> io::Result<()> {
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
        read_case(&mut records, &mut output, &header, version)?;
    }
    Ok(())
}

fn read_case<R: BufRead, W: Write>(
    reader: &mut RecordReader<R>,
    output: &mut BoundedWriter<W>,
    header: &Header,
    version: u32,
) -> io::Result<()> {
    validate_header(header, version)?;
    let mut canonical = CanonicalWriter::new(output, header.ordinal);
    canonical.write_all(b"{\"case_id\":\"")?;
    canonical.write_id(&header.case_id)?;
    canonical.write_all(b"\",\"scope\":")?;
    json(&mut canonical, &header.scope)?;
    canonical.write_all(b",\"metadata\":")?;
    json(&mut canonical, &header.metadata)?;
    canonical.write_all(b",\"sources\":[")?;
    // Ordered sections prevent a reference from arriving before its source table
    let sources = read_sources(reader, &mut canonical, header.counts.sources)?;
    canonical.write_all(b"],\"blobs\":[")?;
    let mut blobs = read_blobs(reader, &mut canonical, header, &sources)?;
    canonical.write_all(b"],\"nodes\":[")?;
    read_nodes(reader, &mut canonical, header, &sources, &mut blobs)?;
    if blobs.referenced_count != blobs.ordered.len() {
        return Err(invalid("orphan evidence blob"));
    }
    canonical.write_all(b"],\"edges\":[")?;
    read_edges(reader, &mut canonical, header)?;
    canonical.write_all(b"],\"limitations\":[")?;
    read_limitations(reader, &mut canonical, header.counts.limitations)?;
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
    Ok(())
}

fn validate_header(header: &Header, version: u32) -> io::Result<()> {
    let Counts {
        sources,
        blobs,
        nodes,
        edges,
        limitations,
    } = header.counts;
    if header.version != version
        || header.metadata.schema_version != SCHEMA_VERSION
        || header.metadata.blob_byte_limit == Some(0)
        || header.ordinal == 0
        || sources > MAX_SOURCES
        || blobs > MAX_BLOBS
        || nodes > MAX_NODES
        || edges > MAX_EDGES
        || limitations > MAX_LIMITATIONS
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
