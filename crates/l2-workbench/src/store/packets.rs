use super::{Packet, Result, Source, Store, context::Context, invalid, paths};
use crate::evidence::SourceRange;
use l2_capture::{CaptureLocator, CapturedFrame};
use rusqlite::{Connection, Row, params};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs::File, io, path::Path};

const CONTEXT_CACHE_ENTRIES: usize = 4096;
pub(super) const FRAME_ROW_COLUMNS: &str = "s.sha256,p.number,p.offset,p.length,p.flow,p.original_length,p.ticks,p.framing_offset,p.format,p.context,p.sha256";

pub(super) fn locator_columns(frame: &CapturedFrame) -> Result<(u64, u64, u32)> {
    match frame
        .metadata()
        .locator()
        .ok_or_else(|| invalid("capture packet locator is missing"))?
    {
        CaptureLocator::ClassicPcap {
            record_offset,
            data_offset,
        } => Ok((data_offset, record_offset, 0)),
        CaptureLocator::PcapNg {
            block_offset,
            data_offset,
            block_type,
        } => Ok((data_offset, block_offset, block_type)),
    }
}

pub(super) struct FrameRow {
    pub(super) packet: Packet,
    original_length: u32,
    ticks: Option<Vec<u8>>,
    framing_offset: u64,
    format: u32,
    context_id: i64,
    digest: Vec<u8>,
}

#[derive(Default)]
pub(super) struct ContextCache {
    last: Option<(i64, Context)>,
    entries: HashMap<i64, Context>,
}

impl ContextCache {
    pub(super) fn get(&mut self, connection: &Connection, id: i64) -> Result<&Context> {
        if self.last.as_ref().is_none_or(|(last_id, _)| *last_id != id) {
            if !self.entries.contains_key(&id) {
                let raw: String = connection
                    .prepare_cached("SELECT value FROM contexts WHERE id=?1")?
                    .query_row([id], |row| row.get(0))?;
                let parsed: Context = serde_json::from_str(&raw)?;
                if self.entries.len() == CONTEXT_CACHE_ENTRIES {
                    self.entries.clear();
                }
                self.entries.insert(id, parsed);
            }
            let context = self
                .entries
                .get(&id)
                .ok_or_else(|| invalid("indexed packet context is missing"))?;
            self.last = Some((id, context.clone()));
        }
        self.last
            .as_ref()
            .map(|(_, cached)| cached)
            .ok_or_else(|| invalid("indexed packet context is missing"))
    }
}

pub(super) struct FrameReader {
    file: File,
    file_len: u64,
}

impl FrameReader {
    pub(super) fn open(directory: &Path, source: &str) -> Result<Self> {
        let file = source_file(directory, source)?;
        let file_len = file.metadata().map_or(0, |metadata| metadata.len());
        Ok(Self { file, file_len })
    }

    pub(super) fn read_frame(
        &mut self,
        connection: &Connection,
        contexts: &mut ContextCache,
        row: &FrameRow,
    ) -> Result<CapturedFrame> {
        let end = row
            .packet
            .range
            .offset
            .checked_add(row.packet.range.length)
            .filter(|_| row.packet.range.length <= u64::from(l2_pcap::MAX_FRAME_LENGTH))
            .ok_or_else(|| invalid("indexed frame range exceeds its retained source"))?;
        // Zero-length reads do not fail with UnexpectedEof when the file is truncated
        if row.packet.range.length == 0 || end > self.file_len {
            self.file_len = self.file.metadata().map_or(0, |metadata| metadata.len());
            if end > self.file_len {
                return Err(invalid("indexed frame range exceeds its retained source"));
            }
        }
        let locator = match row.format {
            0 => CaptureLocator::ClassicPcap {
                record_offset: row.framing_offset,
                data_offset: row.packet.range.offset,
            },
            2 | 3 | 6 => CaptureLocator::PcapNg {
                block_offset: row.framing_offset,
                data_offset: row.packet.range.offset,
                block_type: row.format,
            },
            _ => return Err(invalid("unsupported indexed packet framing")),
        };
        let context = contexts.get(connection, row.context_id)?;
        let metadata = context.metadata(row.original_length, row.ticks.as_deref(), locator)?;
        let bytes = self.read_bytes_at(row.packet.range.offset, row.packet.range.length, end)?;
        // Each export is bound to the exact packet bytes retained during source acquisition
        if Sha256::digest(&bytes).as_slice() != row.digest.as_slice() {
            return Err(invalid(
                "retained packet bytes changed after source acquisition",
            ));
        }
        Ok(CapturedFrame::new(bytes, metadata)?)
    }

    fn read_bytes_at(&mut self, offset: u64, length: u64, end: u64) -> Result<Vec<u8>> {
        let mut bytes = vec![0; usize::try_from(length)?];
        #[cfg(unix)]
        let read_result = {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(&mut bytes, offset)
        };
        #[cfg(not(unix))]
        let read_result = {
            use std::io::{Read, Seek, SeekFrom};
            self.file
                .seek(SeekFrom::Start(offset))
                .and_then(|_| self.file.read_exact(&mut bytes))
        };
        match read_result {
            Ok(()) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                self.file_len = self.file.metadata().map_or(0, |metadata| metadata.len());
                if end > self.file_len {
                    Err(invalid("indexed frame range exceeds its retained source"))
                } else {
                    Err(error.into())
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}

pub(super) fn packet_row(row: &Row<'_>) -> rusqlite::Result<Packet> {
    let source_id: String = row.get(0)?;
    let number: u32 = row.get(1)?;
    Ok(Packet {
        source_id: source_id.clone(),
        number,
        range: SourceRange {
            source: source_id,
            packet: Some(u64::from(number)),
            offset: row.get(2)?,
            length: row.get(3)?,
        },
        flow: row.get(4)?,
    })
}

pub(super) fn frame_row(row: &Row<'_>) -> rusqlite::Result<FrameRow> {
    Ok(FrameRow {
        packet: packet_row(row)?,
        original_length: row.get(5)?,
        ticks: row.get(6)?,
        framing_offset: row.get(7)?,
        format: row.get(8)?,
        context_id: row.get(9)?,
        digest: row.get(10)?,
    })
}

pub(super) fn source_file(directory: &Path, source: &str) -> Result<File> {
    let digest = source
        .strip_prefix("sha256:")
        .filter(|digest| crate::hashing::is_sha256_digest(digest))
        .ok_or_else(|| invalid("invalid indexed source hash"))?;
    paths::regular(&directory.join(format!("{digest}.pcap")))
}

// Both lookups return the same source columns before any flow-specific fields
pub(super) fn source_row(row: &Row<'_>) -> Result<Source> {
    Ok(Source {
        source_id: row.get(0)?,
        label: row.get(1)?,
        bytes: row.get(2)?,
        packets: row.get(3)?,
        collection_summary: crate::capture_collection::from_json(&row.get::<_, String>(4)?)?,
    })
}

impl Store {
    pub(super) fn retained_source(&self, source_id: &str) -> Result<Source> {
        let mut statement = self.connection.prepare_cached(
            "SELECT sha256,label,bytes,packets,collection_summary FROM sources WHERE sha256=?1",
        )?;
        let mut rows = statement.query([source_id])?;
        source_row(
            rows.next()?
                .ok_or_else(|| invalid("indexed source was not found"))?,
        )
    }

    /// Locate one flow's original source, total packet count, and source-local packet count
    ///
    /// # Errors
    /// Returns an error for a missing tuple or malformed stored source metadata
    pub(super) fn flow_source(&self, flow: i64) -> Result<(Source, u64, u64)> {
        let mut statement = self.connection.prepare_cached(
            "SELECT s.sha256,s.label,s.bytes,s.packets,s.collection_summary,
                    COUNT(p.number),
                    COALESCE(SUM(p.source=f.source),0)
             FROM flows f
             JOIN sources s ON s.id=f.source
             LEFT JOIN packets p ON p.flow=f.id
             WHERE f.id=?1
             GROUP BY f.id",
        )?;
        let mut rows = statement.query([flow])?;
        let row = rows
            .next()?
            .ok_or_else(|| invalid(format!("indexed flow {flow} was not found")))?;
        Ok((source_row(row)?, row.get(5)?, row.get(6)?))
    }

    /// Look up one original source record without scanning unrelated packets
    ///
    /// # Errors
    /// Returns an error for a missing record or malformed stored fields
    pub fn packet(&self, source: &str, number: u32) -> Result<Packet> {
        Ok(self.connection.prepare_cached("SELECT s.sha256,p.number,p.offset,p.length,p.flow FROM packets p JOIN sources s ON s.id=p.source WHERE s.sha256=?1 AND p.number=?2")?.query_row(params![source,number], packet_row)?)
    }

    /// Read exactly one retained packet, preserving its capture metadata and locator
    ///
    /// # Errors
    /// Rejects missing packets, invalid ranges, and unavailable source files
    pub fn frame(&self, source: &str, number: u32) -> Result<CapturedFrame> {
        let row = self
            .connection
            .prepare_cached(&format!(
                "SELECT {FRAME_ROW_COLUMNS} FROM packets p JOIN sources s ON s.id=p.source WHERE s.sha256=CAST(?1 AS TEXT) AND p.number=CAST(?2 AS INTEGER)"
            ))?
            .query_row(params![source, number], frame_row)?;
        let mut reader = FrameReader::open(&self.sources.path(), source)?;
        let mut contexts = ContextCache::default();
        reader.read_frame(&self.connection, &mut contexts, &row)
    }

    /// Stream every original packet reference for one bidirectional tuple
    ///
    /// # Errors
    /// Returns storage or visitor errors
    pub fn visit_flow_packets(
        &self,
        flow: i64,
        mut visitor: impl FnMut(Packet) -> Result<()>,
    ) -> Result<()> {
        let mut statement = self.connection.prepare_cached("SELECT s.sha256,p.number,p.offset,p.length,p.flow FROM packets p JOIN sources s ON s.id=p.source WHERE p.flow=?1 ORDER BY p.number")?;
        let mut rows = statement.query([flow])?;
        while let Some(row) = rows.next()? {
            visitor(packet_row(row)?)?;
        }
        Ok(())
    }

    /// Stream checked original frames for one flow through a single retained-source handle
    ///
    /// # Errors
    /// Rejects changed source bytes and returns storage or visitor errors
    pub fn visit_flow_frames(
        &self,
        flow: i64,
        mut visitor: impl FnMut(Packet, CapturedFrame) -> Result<()>,
    ) -> Result<()> {
        let (source, _, _) = self.flow_source(flow)?;
        let mut reader = FrameReader::open(&self.sources.path(), &source.source_id)?;
        let mut contexts = ContextCache::default();
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {FRAME_ROW_COLUMNS} FROM packets p JOIN sources s ON s.id=p.source WHERE p.flow=?1 ORDER BY p.number"
        ))?;
        let mut rows = statement.query([flow])?;
        while let Some(row) = rows.next()? {
            let row = frame_row(row)?;
            if row.packet.source_id != source.source_id {
                return Err(invalid("indexed flow crosses retained capture sources"));
            }
            let frame = reader.read_frame(&self.connection, &mut contexts, &row)?;
            visitor(row.packet, frame)?;
        }
        Ok(())
    }
}

impl Store {
    /// Stream checked original frames while holding only one retained source handle
    ///
    /// # Errors
    /// Returns storage, changed-evidence or visitor errors
    pub fn visit_frames(
        &self,
        mut visitor: impl FnMut(Packet, CapturedFrame) -> Result<()>,
    ) -> Result<()> {
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {FRAME_ROW_COLUMNS} FROM packets p JOIN sources s ON s.id=p.source ORDER BY p.source,p.number"
        ))?;
        let mut rows = statement.query([])?;
        let mut current: Option<(String, FrameReader)> = None;
        let mut contexts = ContextCache::default();
        while let Some(row) = rows.next()? {
            let row = frame_row(row)?;
            if current
                .as_ref()
                .is_none_or(|(source, _)| source != &row.packet.source_id)
            {
                current = Some((
                    row.packet.source_id.clone(),
                    FrameReader::open(&self.sources.path(), &row.packet.source_id)?,
                ));
            }
            let reader = &mut current
                .as_mut()
                .ok_or_else(|| invalid("retained source is unavailable"))?
                .1;
            let frame = reader.read_frame(&self.connection, &mut contexts, &row)?;
            visitor(row.packet, frame)?;
        }
        Ok(())
    }
}
