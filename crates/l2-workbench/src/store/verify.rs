use super::{
    Result, Store,
    context::Context,
    dns, flows,
    ingest::{self, CopyReader},
    invalid, packets, schema, scopes, shared,
};
use l2_capture::{CapturedFrame, EvidenceSourceId};
use l2_pcap::{CaptureLimits, CaptureSource};
use rusqlite::{Connection, OptionalExtension, Row, Statement};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, BufReader},
};

// Keep the bounded lookups for one replay together across all retained sources
struct ReplayCaches<'a> {
    lookup: Statement<'a>,
    scopes: scopes::Cache<'a>,
    contexts: packets::ContextCache,
    flows: HashMap<i64, flows::FlowKey>,
}

impl ReplayCaches<'_> {
    fn matches_flow(&mut self, id: i64, key: flows::FlowKey) -> Result<bool> {
        if let Some(cached) = self.flows.get(&id) {
            return Ok(*cached == key);
        }
        // Only retain the reconstructed key after checking every stored field in place
        let matches = self
            .lookup
            .query_row([id], |row| key.matches_row(row))
            .optional()?
            .unwrap_or(false);
        if matches {
            flows::make_room(&mut self.flows);
            self.flows.insert(id, key);
        }
        Ok(matches)
    }
}

pub(super) fn contents(store: &Store) -> Result<()> {
    let temporary = tempfile::NamedTempFile::new()?;
    let mut expected = Connection::open(temporary.path())?;
    schema::create_verify_scratch(&expected)?;
    let transaction = expected.transaction()?;
    let mut caches = ReplayCaches {
        lookup: store
            .connection
            .prepare("SELECT source,scope,protocol,a,ap,b,bp FROM flows WHERE id=?1")?,
        scopes: scopes::Cache::new(&transaction)?,
        contexts: packets::ContextCache::default(),
        flows: HashMap::new(),
    };
    store.visit_sources(|source| verify_source(store, &source, &transaction, &mut caches))?;
    drop(caches);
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
    caches: &mut ReplayCaches<'_>,
) -> Result<()> {
    let (source_number, stored_unsupported): (i64, u64) = store.connection.query_row(
        "SELECT id,unsupported FROM sources WHERE sha256=?1",
        [&source.source_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let file = packets::source_file(&store.sources.path(), &source.source_id)?;
    if file.metadata()?.len() != source.bytes {
        return Err(invalid("retained source length changed"));
    }
    let mut packet_statement = store.connection.prepare_cached(
        "SELECT p.number,p.offset,p.length,p.original_length,p.ticks,p.framing_offset,p.format,p.context,p.flow,p.payload_length,p.direction,p.sha256 FROM packets p WHERE p.source=?1 ORDER BY p.number",
    )?;
    let mut packet_rows = packet_statement.query([source_number])?;
    let mut fact_writer = shared::FactWriter::new(expected, source_number)?;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut count = 0_u64;
    let mut unsupported = 0_u64;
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
            let (transport, facts) = ingest::decode_packet(&frame, locator.0, &mut caches.scopes)?;
            let row = packet_rows
                .next()?
                .ok_or_else(|| invalid("indexed packet missing"))?;
            let digest = verify_packet_row(
                store,
                row,
                (source_number, number),
                locator,
                &frame,
                transport.as_ref(),
                caches,
            )?;
            fact_writer.observe_packet(number, &frame, locator.0, &digest, facts)?;
            if let Some(transport) = transport {
                dns::observe(
                    expected,
                    &mut fact_writer,
                    source_number,
                    number,
                    &transport,
                )?;
            } else {
                // The row check above already established that the stored flow is NULL
                unsupported += 1;
            }
        }
        capture.collection_summary()
    };
    if packet_rows.next()?.is_some() {
        return Err(invalid("indexed source record count disagrees"));
    }
    if count != source.packets
        || bytes != source.bytes
        || EvidenceSourceId::from_bytes(hash.finalize().into()).to_string() != source.source_id
        || collection_summary != source.collection_summary
    {
        return Err(invalid(
            "retained source identity, record count, or collection summary changed",
        ));
    }
    if unsupported != stored_unsupported {
        return Err(invalid("indexed unsupported packet count disagrees"));
    }
    Ok(())
}

fn verify_flow_inventory(store: &Store) -> Result<()> {
    let orphaned: bool = store.connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM flows f WHERE NOT EXISTS(SELECT 1 FROM packets p WHERE p.flow=f.id))",
        [],
        |row| row.get(0),
    )?;
    if orphaned {
        return Err(invalid("indexed flow has no supported packet"));
    }
    Ok(())
}

fn verify_packet_row(
    store: &Store,
    row: &Row<'_>,
    (source, number): (i64, u32),
    (offset, framing, format): (u64, u64, u32),
    frame: &CapturedFrame,
    transport: Option<&flows::Transport<'_>>,
    caches: &mut ReplayCaches<'_>,
) -> Result<[u8; 32]> {
    if row.get::<_, u32>(0)? != number {
        return Err(invalid("indexed packet missing"));
    }
    let context_id: i64 = row.get(7)?;
    let context = caches.contexts.get(&store.connection, context_id)?;
    let digest: [u8; 32] = Sha256::digest(frame.bytes()).into();
    // Both blobs stay valid until the next row, so compare them in place
    let ticks = row.get_ref(4)?.as_blob_or_null()?;
    let expected_ticks = frame
        .metadata()
        .timestamp()
        .map(|timestamp| timestamp.ticks().to_be_bytes());
    if row.get::<_, u64>(1)? != offset
        || row.get::<_, usize>(2)? != frame.bytes().len()
        || row.get::<_, u32>(3)? != frame.metadata().original_len()
        || ticks != expected_ticks.as_ref().map(<[u8; 8]>::as_slice)
        || row.get::<_, u64>(5)? != framing
        || row.get::<_, u32>(6)? != format
        || *context != Context::from_metadata(frame.metadata())
        || digest.as_slice() != row.get_ref(11)?.as_blob()?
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
        let matches = caches.matches_flow(flow, transport.flow_key(source))?;
        if !matches
            || row.get::<_, usize>(9)? != transport.payload.len()
            || row.get::<_, u8>(10)? != transport.direction()
        {
            return Err(invalid("indexed flow disagrees with original packet"));
        }
    }
    Ok(digest)
}
