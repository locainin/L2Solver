use super::{
    IngestReceipt, Result, Store,
    context::Context,
    dns,
    flows::{self, Transport},
    invalid, packets,
    paths::Directory,
    schema, scopes, shared,
    workspace::Workspace,
};
use l2_audit::ForensicScope;
use l2_capture::{CapturedFrame, EvidenceSourceId};
use l2_core::FrameField;
use l2_discovery::{ip_packet_from_payload, link::decode_network_frame};
use l2_pcap::{CaptureLimits, CaptureSource};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, BufReader, Read, Write},
};

pub(super) struct CopyReader<'a, R> {
    pub inner: R,
    pub file: &'a mut dyn Write,
    pub hash: &'a mut Sha256,
    pub bytes: &'a mut u64,
}

impl<R: Read> Read for CopyReader<'_, R> {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(destination)?;
        let bytes = destination
            .get(..read)
            .ok_or_else(|| io::Error::other("reader returned an invalid length"))?;
        self.file.write_all(bytes)?;
        self.hash.update(bytes);
        *self.bytes = self
            .bytes
            .checked_add(u64::try_from(read).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("capture byte count overflow"))?;
        Ok(read)
    }
}

impl Store {
    /// Copy and index one capture in one pass, rolling back every uncommitted row
    ///
    /// # Errors
    /// Rejects malformed captures, duplicate sources, invalid labels, captures above the
    /// available workspace limit, and I/O failures
    ///
    /// Failures after publication can leave an orphan or an uncertain commit outcome
    /// Reopening supports verification or reindexing into a fresh directory; retrying an
    /// orphan is supported only on this still-open store
    pub fn ingest(&mut self, label: &str, reader: impl Read) -> Result<IngestReceipt> {
        self.ingest_with_source_sync(label, reader, Directory::sync)
    }

    fn ingest_with_source_sync(
        &mut self,
        label: &str,
        reader: impl Read,
        sync_source_directory: impl FnOnce(&Directory) -> Result<()>,
    ) -> Result<IngestReceipt> {
        self.ingest_with_limit_and_source_sync(
            label,
            reader,
            l2_pcap::ABSOLUTE_MAX_INPUT_BYTES,
            sync_source_directory,
        )
    }

    /// Copy and index a capture without retaining more than the given logical bytes
    ///
    /// # Errors
    /// Rejects input above the limit as well as every error returned by `ingest`
    pub fn ingest_with_limit(
        &mut self,
        label: &str,
        reader: impl Read,
        maximum: u64,
    ) -> Result<IngestReceipt> {
        self.ingest_with_limit_and_source_sync(label, reader, maximum, Directory::sync)
    }

    fn ingest_with_limit_and_source_sync(
        &mut self,
        label: &str,
        reader: impl Read,
        maximum: u64,
        sync_source_directory: impl FnOnce(&Directory) -> Result<()>,
    ) -> Result<IngestReceipt> {
        self.ingest_with_workspace_limit(label, reader, maximum, sync_source_directory, None)
    }

    fn ingest_with_workspace_limit(
        &mut self,
        label: &str,
        reader: impl Read,
        maximum: u64,
        sync_source_directory: impl FnOnce(&Directory) -> Result<()>,
        ceiling: Option<u64>,
    ) -> Result<IngestReceipt> {
        if label.is_empty() || label.len() > 256 || label.chars().any(char::is_control) {
            return Err(invalid("invalid capture source label"));
        }
        // Keep the database and retained evidence rooted at their opened directories
        check_storage_locations(&self.directory, &self.sources)?;
        // Free space already reflects retained files. Only an absolute ceiling
        // needs their logical lengths, including sparse files and orphans
        let remaining = match ceiling {
            Some(limit) => limit
                .checked_sub(self.sources.file_bytes()?)
                .ok_or_else(|| invalid("capture workspace byte limit exceeded"))?,
            None => u64::MAX,
        };
        let available = self
            .directory
            .available_bytes()?
            .min(self.sources.available_bytes()?);
        let mut retained = tempfile::NamedTempFile::new_in(self.sources.path())?;
        // Lock the existing page count before reserving its rollback journal
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let workspace = Workspace::new(&transaction, available, remaining)?;
        transaction.execute("INSERT INTO sources(label) VALUES(?1)", [label])?;
        let source = transaction.last_insert_rowid();
        let mut hash = Sha256::new();
        let mut bytes = 0_u64;
        let mut packets = 0_u64;
        let mut supported = 0_u64;
        let collection_summary = {
            let mut writer = workspace.writer(&transaction, retained.as_file_mut(), maximum)?;
            let summary = {
                let copying = CopyReader {
                    inner: reader,
                    file: &mut writer,
                    hash: &mut hash,
                    bytes: &mut bytes,
                };
                let mut capture = CaptureSource::with_limits(
                    BufReader::with_capacity(1024 * 1024, copying),
                    CaptureLimits::STREAMING,
                )?;
                let mut index = PacketWriter::new(&transaction, source)?;
                while let Some(frame) = capture.next_packet()? {
                    packets += 1;
                    supported += u64::from(index.retain(u32::try_from(packets)?, &frame)?);
                }
                capture.collection_summary()
            };
            // A final hole needs an explicit length before the source is synced
            writer.finish()?;
            summary
        };
        let source_id = EvidenceSourceId::from_bytes(hash.finalize().into()).to_string();
        check_duplicate_source(&transaction, &source_id)?;
        transaction.execute(
            "UPDATE sources SET sha256=?1,bytes=?2,packets=?3,unsupported=?4,collection_summary=?5 WHERE id=?6",
            params![source_id, bytes, packets, packets - supported, crate::capture_collection::to_json(collection_summary)?, source],
        )?;
        retained.as_file().sync_all()?;
        check_storage_locations(&self.directory, &self.sources)?;
        publish_source(retained, &self.sources, &source_id, bytes)?;
        sync_source_directory(&self.sources)?;
        check_storage_locations(&self.directory, &self.sources)?;
        transaction.commit()?;
        Ok(IngestReceipt {
            source_id,
            bytes,
            packets,
            transport_packets: supported,
            unsupported_transport_packets: packets - supported,
            collection_summary,
        })
    }
}

fn publish_source(
    retained: tempfile::NamedTempFile,
    sources: &Directory,
    source_id: &str,
    bytes: u64,
) -> Result<()> {
    let digest = source_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("canonical source identity lacks its SHA-256 prefix"))?;
    let path = sources.path().join(format!("{digest}.pcap"));
    // Reuse an orphan only when its regular-file contents match this complete source
    match retained.persist_noclobber(&path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            drop(error.file);
            verify_existing_source(sources, source_id, bytes)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn check_duplicate_source(connection: &Connection, source_id: &str) -> Result<()> {
    // Keep the storage schema out of the public duplicate-source error
    let duplicate: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sources WHERE sha256=?1)",
        [source_id],
        |row| row.get(0),
    )?;
    if duplicate {
        return Err(invalid("duplicate capture source content"));
    }
    Ok(())
}

fn verify_existing_source(sources: &Directory, source_id: &str, expected_bytes: u64) -> Result<()> {
    let mut file = packets::source_file(&sources.path(), source_id)?;
    if file.metadata()?.len() != expected_bytes {
        return Err(invalid("occupied source path has a different length"));
    }

    let mut hash = crate::serialization::Sha256Writer::new();
    let bytes = io::copy(&mut file, &mut hash)?;
    let actual_source_id = EvidenceSourceId::from_bytes(hash.finalize()).to_string();
    if bytes != expected_bytes || actual_source_id != source_id {
        return Err(invalid(
            "occupied source path does not match incoming source",
        ));
    }
    // Matching bytes may have been written by another process and still need a durability barrier
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/store/ingest_internal.rs"]
mod internal_tests;

fn check_storage_locations(directory: &Directory, sources: &Directory) -> Result<()> {
    directory.check_location()?;
    // Source evidence has its own held directory and can move independently
    sources.check_location()
}

// Statements and ID caches belong to this transaction and cannot survive rollback
struct PacketWriter<'a> {
    connection: &'a Connection,
    source: i64,
    insert: rusqlite::Statement<'a>,
    facts: shared::FactWriter<'a>,
    flows: flows::FlowWriter<'a>,
    context_ids: schema::IdLookup<'a>,
    contexts: HashMap<Context, i64>,
    scopes: scopes::Cache,
}

impl<'a> PacketWriter<'a> {
    fn new(connection: &'a Connection, source: i64) -> Result<Self> {
        let insert = connection.prepare(
            "INSERT INTO packets(source,number,offset,length,original_length,context,ticks,
                                 framing_offset,format,flow,payload_length,direction,sha256)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        )?;
        Ok(Self {
            connection,
            source,
            insert,
            facts: shared::FactWriter::new(connection)?,
            flows: flows::FlowWriter::new(connection)?,
            context_ids: schema::IdLookup::new(
                connection,
                "INSERT INTO contexts(value) VALUES(?1) ON CONFLICT(value) DO NOTHING",
                "SELECT id FROM contexts WHERE value=?1",
            )?,
            contexts: HashMap::new(),
            scopes: scopes::Cache::default(),
        })
    }

    fn retain(&mut self, number: u32, frame: &CapturedFrame) -> Result<bool> {
        let context = self.retain_context(frame)?;
        let (offset, framing, format) = packets::locator_columns(frame)?;
        let (transport, facts) = decode_packet(frame, offset, self.connection, &mut self.scopes)?;
        let flow = transport
            .as_ref()
            .map(|transport| self.flows.retain(transport.flow_key(self.source)))
            .transpose()?;
        let ticks = frame
            .metadata()
            .timestamp()
            .map(|time| time.ticks().to_be_bytes());
        let direction = transport.as_ref().map_or(0, Transport::direction);
        let digest: [u8; 32] = Sha256::digest(frame.bytes()).into();
        self.insert.execute((
            self.source,
            number,
            offset,
            frame.bytes().len(),
            frame.metadata().original_len(),
            context,
            ticks,
            framing,
            format,
            flow,
            transport
                .as_ref()
                .map_or(0, |transport| transport.payload.len()),
            direction,
            digest,
        ))?;
        self.facts
            .observe_packet(self.source, number, frame, offset, &digest, facts)?;
        if let Some(transport) = transport.as_ref() {
            dns::observe(
                self.connection,
                &mut self.facts,
                self.source,
                number,
                transport,
            )?;
        }
        Ok(flow.is_some())
    }

    fn retain_context(&mut self, frame: &CapturedFrame) -> Result<i64> {
        let context = Context::from_metadata(frame.metadata());
        // Direction and interface can alternate on every record in a PCAPNG stream
        if let Some(id) = self.contexts.get(&context) {
            return Ok(*id);
        }
        let value = serde_json::to_string(&context)?;
        let id = self.context_ids.resolve([&value])?;
        if self.contexts.len() == super::context::CACHE_ENTRIES {
            self.contexts.clear();
        }
        self.contexts.insert(context, id);
        Ok(id)
    }
}

pub(super) fn decode_packet<'a>(
    frame: &'a CapturedFrame,
    offset: u64,
    connection: &Connection,
    scope_cache: &mut scopes::Cache,
) -> Result<(Option<Transport<'a>>, shared::PacketFacts)> {
    let Some(decoded) = decode_network_frame(frame.metadata().link_type(), frame.bytes()) else {
        return Ok((None, shared::PacketFacts::empty()));
    };
    let scope = scope_cache.retain(
        connection,
        &ForensicScope::from_network_frame(frame.metadata(), &decoded),
    )?;
    // Cooked protocol fields are usable only when their hardware layout is understood
    let Some(FrameField::EtherType(protocol)) = decoded.field() else {
        return Ok((
            None,
            shared::PacketFacts {
                scope: Some(scope),
                addresses: None,
            },
        ));
    };
    let Some(ip) = ip_packet_from_payload(protocol, decoded.payload()) else {
        return decode_truncated_tcp(
            frame,
            offset,
            scope,
            protocol,
            decoded.payload_offset(),
            decoded.payload(),
        );
    };
    let addresses = Some([ip.source, ip.destination]);
    let facts = shared::PacketFacts {
        scope: Some(scope),
        addresses,
    };
    let transport = ip
        .transport
        .map(|transport| -> Result<Transport<'a>> {
            Ok(Transport {
                scope,
                protocol: ip.protocol,
                source: ip.source,
                destination: ip.destination,
                ports: transport.ports,
                payload: transport.payload,
                payload_offset: offset
                    + u64::try_from(decoded.payload_offset() + transport.payload_offset)?,
            })
        })
        .transpose()?;
    Ok((transport, facts))
}

fn decode_truncated_tcp<'a>(
    frame: &'a CapturedFrame,
    offset: u64,
    scope: i64,
    protocol: u16,
    network_offset: usize,
    payload: &'a [u8],
) -> Result<(Option<Transport<'a>>, shared::PacketFacts)> {
    let parsed = if let Some((ip, transport, _)) =
        l2_discovery::tcp_prefix_from_payload(protocol, payload)
    {
        Some((
            ip.source,
            ip.destination,
            ip.protocol,
            transport.ports,
            transport.payload,
            network_offset + transport.payload_offset,
        ))
    } else {
        l2_discovery::truncated_tcp_tuple_from_payload(protocol, payload).map(|(ip, ports)| {
            (
                ip.source,
                ip.destination,
                ip.protocol,
                ports,
                &[][..],
                frame.bytes().len(),
            )
        })
    };
    let Some((source, destination, protocol, ports, payload, payload_offset)) = parsed else {
        return Ok((
            None,
            shared::PacketFacts {
                scope: Some(scope),
                addresses: None,
            },
        ));
    };
    Ok((
        Some(Transport {
            scope,
            protocol,
            source,
            destination,
            ports,
            payload,
            payload_offset: offset + u64::try_from(payload_offset)?,
        }),
        shared::PacketFacts {
            scope: Some(scope),
            addresses: Some([source, destination]),
        },
    ))
}
