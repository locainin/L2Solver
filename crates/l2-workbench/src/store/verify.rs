use super::{
    Result, Store,
    context::Context,
    dns, flows,
    ingest::{self, CopyReader},
    invalid, packets, schema, scopes, shared,
};
use l2_capture::{CapturedFrame, EvidenceSourceId};
use l2_pcap::{CaptureLimits, CaptureSource};
use rusqlite::{Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, BufReader},
};

struct CachedFlow {
    source: i64,
    scope: i64,
    protocol: u8,
    a: Vec<u8>,
    ap: u16,
    b: Vec<u8>,
    bp: u16,
}

#[derive(Default)]
struct FlowCache {
    entries: HashMap<i64, CachedFlow>,
}

impl FlowCache {
    fn matches(
        &mut self,
        connection: &Connection,
        flow_id: i64,
        source: i64,
        transport: &flows::Transport<'_>,
    ) -> Result<bool> {
        if !self.entries.contains_key(&flow_id) {
            let fetched = connection
                .prepare_cached("SELECT source,scope,protocol,a,ap,b,bp FROM flows WHERE id=?1")?
                .query_row([flow_id], |row| {
                    Ok(CachedFlow {
                        source: row.get(0)?,
                        scope: row.get(1)?,
                        protocol: row.get(2)?,
                        a: row.get(3)?,
                        ap: row.get(4)?,
                        b: row.get(5)?,
                        bp: row.get(6)?,
                    })
                })
                .optional()?;
            let Some(entry) = fetched else {
                return Ok(false);
            };
            if self.entries.len() == flows::CACHE_ENTRIES {
                self.entries.clear();
            }
            self.entries.insert(flow_id, entry);
        }
        let Some(entry) = self.entries.get(&flow_id) else {
            return Ok(false);
        };
        let [(a_addr, a_port), (b_addr, b_port)] = transport.ordered_addresses();
        Ok(entry.source == source
            && entry.scope == transport.scope
            && entry.protocol == transport.protocol
            && entry.a.as_slice() == flows::address_slice(&a_addr)
            && entry.ap == a_port
            && entry.b.as_slice() == flows::address_slice(&b_addr)
            && entry.bp == b_port)
    }
}

pub(super) fn contents(store: &Store) -> Result<()> {
    let temporary = tempfile::NamedTempFile::new()?;
    let mut expected = Connection::open(temporary.path())?;
    schema::create_verify_scratch(&expected)?;
    let transaction = expected.transaction()?;
    let mut scope_cache = scopes::Cache::default();
    let mut context_cache = packets::ContextCache::default();
    let mut flow_cache = FlowCache::default();
    store.visit_sources(|source| {
        verify_source(
            store,
            &source,
            &transaction,
            &mut scope_cache,
            &mut context_cache,
            &mut flow_cache,
        )
    })?;
    transaction.commit()?;
    verify_flow_inventory(store)?;
    store.connection.execute(
        "ATTACH DATABASE ?1 AS verify_expected",
        [temporary
            .path()
            .to_str()
            .ok_or_else(|| invalid("temporary verification path is not UTF-8"))?],
    )?;
    let comparison = compare_facts(store);
    // Detach even after a failed comparison so a later verification can retry cleanly
    let detached = store
        .connection
        .execute_batch("DETACH DATABASE verify_expected");
    comparison?;
    detached?;
    Ok(())
}

fn compare_facts(store: &Store) -> Result<()> {
    for (table, columns) in [
        // Scope IDs are rebuilt in original source and packet order, including non-IP frames
        ("scopes", "id,value"),
        (
            "shared_facts",
            "kind,fact_key,source,packet,scope,offset,length",
        ),
        ("dns_pending", "key,source,packet"),
        ("dns_exchanges", "source,response,request,status,questions"),
        (
            "dns_addresses",
            "source,scope,response,request,requester,address,offset,length,status,owner",
        ),
    ] {
        // Each projection includes the scratch table's primary key. If every distinct
        // expected row is present, equal counts rule out both extra and duplicate rows
        let query = format!(
            "SELECT (SELECT COUNT(*) FROM verify_expected.{table}) != (SELECT COUNT(*) FROM main.{table})
             OR EXISTS(SELECT {columns} FROM verify_expected.{table} EXCEPT SELECT {columns} FROM main.{table})"
        );
        let differs: bool = store.connection.query_row(&query, [], |row| row.get(0))?;
        if differs {
            return Err(invalid(format!(
                "indexed {table} facts disagree with original capture"
            )));
        }
    }
    Ok(())
}

fn verify_source(
    store: &Store,
    source: &super::Source,
    expected: &Connection,
    scope_cache: &mut scopes::Cache,
    context_cache: &mut packets::ContextCache,
    flow_cache: &mut FlowCache,
) -> Result<()> {
    let source_number: i64 = store.connection.query_row(
        "SELECT id FROM sources WHERE sha256=?1",
        [&source.source_id],
        |row| row.get(0),
    )?;
    let file = packets::source_file(&store.sources.path(), &source.source_id)?;
    if file.metadata()?.len() != source.bytes {
        return Err(invalid("retained source length changed"));
    }
    let mut packet_statement = store.connection.prepare_cached(
        "SELECT p.number,p.offset,p.length,p.original_length,p.ticks,p.framing_offset,p.format,p.context,p.flow,p.payload_length,p.direction,p.sha256 FROM packets p WHERE p.source=?1 ORDER BY p.number",
    )?;
    let mut packet_rows = packet_statement.query([source_number])?;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut count = 0_u64;
    let mut sink = io::sink();
    let collection_summary = {
        let reader = CopyReader {
            inner: file,
            file: &mut sink,
            hash: &mut hash,
            bytes: &mut bytes,
        };
        let mut capture = CaptureSource::with_limits(
            BufReader::with_capacity(1024 * 1024, reader),
            CaptureLimits::STREAMING,
        )?;
        while let Some(frame) = capture.next_packet()? {
            count += 1;
            let number = u32::try_from(count)?;
            let locator = packets::locator_columns(&frame)?;
            let (transport, facts) =
                ingest::decode_packet(&frame, locator.0, expected, scope_cache)?;
            let row = packet_rows
                .next()?
                .ok_or_else(|| invalid("indexed packet missing"))?;
            let digest = verify_packet_row(
                store,
                row,
                source_number,
                number,
                locator,
                &frame,
                transport.as_ref(),
                context_cache,
                flow_cache,
            )?;
            shared::observe_packet(
                expected,
                source_number,
                number,
                &frame,
                locator.0,
                &digest,
                facts,
            )?;
            if let Some(transport) = transport {
                dns::observe(expected, source_number, number, &transport)?;
            }
        }
        capture.collection_summary()
    };
    if packet_rows.next()?.is_some() {
        return Err(invalid("indexed source record count disagrees"));
    }
    drop(packet_rows);
    drop(packet_statement);
    if count != source.packets
        || bytes != source.bytes
        || EvidenceSourceId::from_bytes(hash.finalize().into()).to_string() != source.source_id
        || collection_summary != source.collection_summary
    {
        return Err(invalid(
            "retained source identity, record count, or collection summary changed",
        ));
    }
    verify_packet_inventory(store, source_number, count)?;
    Ok(())
}

fn verify_packet_inventory(store: &Store, source: i64, expected: u64) -> Result<()> {
    let (indexed, unsupported): (u64, u64) = store.connection.query_row(
        "SELECT COUNT(*),COALESCE(SUM(flow IS NULL),0) FROM packets WHERE source=?1",
        [source],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if indexed != expected {
        return Err(invalid("indexed source record count disagrees"));
    }
    let stored: u64 = store.connection.query_row(
        "SELECT unsupported FROM sources WHERE id=?1",
        [source],
        |row| row.get(0),
    )?;
    if unsupported != stored {
        return Err(invalid("indexed unsupported packet count disagrees"));
    }
    Ok(())
}

fn verify_flow_inventory(store: &Store) -> Result<()> {
    let orphaned: u64 = store.connection.query_row(
        "SELECT COUNT(*) FROM flows f WHERE NOT EXISTS(SELECT 1 FROM packets p WHERE p.flow=f.id)",
        [],
        |row| row.get(0),
    )?;
    if orphaned != 0 {
        return Err(invalid("indexed flow has no supported packet"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "streaming packet verification borrows row, caches, and decoded metadata without allocating a wrapper"
)]
fn verify_packet_row(
    store: &Store,
    row: &Row<'_>,
    source: i64,
    number: u32,
    (offset, framing, format): (u64, u64, u32),
    frame: &CapturedFrame,
    transport: Option<&flows::Transport<'_>>,
    context_cache: &mut packets::ContextCache,
    flow_cache: &mut FlowCache,
) -> Result<[u8; 32]> {
    if row.get::<_, u32>(0)? != number {
        return Err(invalid("indexed packet missing"));
    }
    let context_id: i64 = row.get(7)?;
    let context = context_cache.get(&store.connection, context_id)?;
    let digest: [u8; 32] = Sha256::digest(frame.bytes()).into();
    let ticks: Option<Vec<u8>> = row.get(4)?;
    let expected_ticks = frame
        .metadata()
        .timestamp()
        .map(|timestamp| timestamp.ticks().to_be_bytes());
    if row.get::<_, u64>(1)? != offset
        || row.get::<_, usize>(2)? != frame.bytes().len()
        || row.get::<_, u32>(3)? != frame.metadata().original_len()
        || ticks.as_deref() != expected_ticks.as_ref().map(<[u8; 8]>::as_slice)
        || row.get::<_, u64>(5)? != framing
        || row.get::<_, u32>(6)? != format
        || *context != Context::from_metadata(frame.metadata())
        || digest.as_slice() != row.get::<_, Vec<u8>>(11)?.as_slice()
    {
        return Err(invalid(
            "indexed packet metadata disagrees with original capture",
        ));
    }
    let flow: Option<i64> = row.get(8)?;
    if transport.is_some() != flow.is_some() {
        return Err(invalid("indexed transport support disagrees"));
    }
    if let (Some(transport), Some(flow)) = (transport, flow) {
        let matches = flow_cache.matches(&store.connection, flow, source, transport)?;
        if !matches
            || row.get::<_, usize>(9)? != transport.payload.len()
            || row.get::<_, u8>(10)? != transport.direction()
        {
            return Err(invalid("indexed flow disagrees with original packet"));
        }
    }
    Ok(digest)
}
