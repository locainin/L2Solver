use super::{
    Result, SharedFactKind, SharedGroup, SharedGroupCursor, SharedOccurrence,
    SharedOccurrenceCursor, SharedWarning, Store, flows, invalid,
};
use crate::evidence::SourceRange;
use l2_capture::{CapturedFrame, EvidenceSourceId};
use l2_discovery::{NetworkAddress, dns::DnsMessage};
use rusqlite::{Connection, params};
use serde_json::Value;
use std::{net::IpAddr, str::FromStr};

#[derive(Clone, Copy)]
pub(super) struct PacketFacts {
    pub(super) scope: Option<i64>,
    pub(super) addresses: Option<[NetworkAddress; 2]>,
}

impl PacketFacts {
    pub(super) const fn empty() -> Self {
        Self {
            scope: None,
            addresses: None,
        }
    }
}

/// Reuse the same statement throughout one source, including verification replay
pub(super) struct FactWriter<'a> {
    insert: rusqlite::Statement<'a>,
}

impl<'a> FactWriter<'a> {
    pub(super) fn new(connection: &'a Connection, source: i64) -> Result<Self> {
        let mut insert = connection.prepare(
            "INSERT INTO shared_facts(kind,fact_key,source,packet,scope,offset,length)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(kind,fact_key,source,packet) DO NOTHING",
        )?;
        // The writer belongs to a single source, even when replaying multiple files
        insert.raw_bind_parameter(3, source)?;
        Ok(Self { insert })
    }

    fn bind_range(
        &mut self,
        packet: u32,
        scope: Option<i64>,
        offset: u64,
        length: usize,
    ) -> Result<()> {
        // SQLite preserves bindings across resets. Refresh the entire range when
        // switching between a captured frame and a DNS payload, including a NULL scope
        self.insert.raw_bind_parameter(4, packet)?;
        self.insert.raw_bind_parameter(5, scope)?;
        self.insert.raw_bind_parameter(6, offset)?;
        self.insert.raw_bind_parameter(7, length)?;
        Ok(())
    }

    fn record(&mut self, kind: SharedFactKind, key: &[u8]) -> Result<()> {
        self.insert.raw_bind_parameter(1, kind.as_str())?;
        self.insert.raw_bind_parameter(2, key)?;
        self.insert.raw_execute()?;
        Ok(())
    }

    pub(super) fn observe_packet(
        &mut self,
        packet: u32,
        frame: &CapturedFrame,
        offset: u64,
        digest: &[u8; 32],
        facts: PacketFacts,
    ) -> Result<()> {
        // The digest and both addresses refer to the same complete frame
        self.bind_range(packet, facts.scope, offset, frame.captured_len())?;
        self.record(SharedFactKind::PacketBytes, digest)?;
        if let Some(addresses) = facts.addresses {
            for address in addresses {
                self.record(SharedFactKind::IpAddress, flows::address_slice(&address))?;
            }
        }
        Ok(())
    }

    pub(super) fn observe_dns_questions(
        &mut self,
        packet: u32,
        transport: &flows::Transport<'_>,
        message: &DnsMessage,
    ) -> Result<()> {
        self.bind_range(
            packet,
            Some(transport.scope),
            transport.payload_offset,
            transport.payload.len(),
        )?;
        for question in &message.questions {
            self.record(SharedFactKind::DnsQuestion, &question.name.canonical())?;
        }
        Ok(())
    }
}

impl Store {
    /// Stream exact cross-source values in deterministic keyset pages
    ///
    /// # Errors
    /// Returns storage or visitor errors and rejects malformed cursors
    pub fn visit_shared_groups(
        &self,
        after: Option<&SharedGroupCursor>,
        maximum: Option<u64>,
        mut visitor: impl FnMut(SharedGroup) -> Result<()>,
    ) -> Result<()> {
        if let Some(cursor) = after {
            validate_key(cursor.kind, &cursor.key)?;
        }
        let kind = after.map_or("", |cursor| cursor.kind.as_str());
        let key = after.map_or(&[][..], |cursor| cursor.key.as_slice());
        let limit = maximum.map(i64::try_from).transpose()?.unwrap_or(-1);
        let mut statement = self.connection.prepare_cached(
            "SELECT kind,fact_key,COUNT(DISTINCT source),COUNT(*),MIN(scope),MAX(scope),COUNT(scope) FROM shared_facts WHERE (kind,fact_key)>(?1,?2) GROUP BY kind,fact_key HAVING COUNT(DISTINCT source)>=2 ORDER BY kind,fact_key LIMIT ?3",
        )?;
        let mut rows = statement.query(params![kind, key, limit])?;
        while let Some(row) = rows.next()? {
            let kind = row.get::<_, String>(0)?.parse::<SharedFactKind>()?;
            let key: Vec<u8> = row.get(1)?;
            let first_scope: Option<i64> = row.get(4)?;
            let last_scope: Option<i64> = row.get(5)?;
            let multiple_scopes = first_scope != last_scope;
            let occurrence_count: u64 = row.get(3)?;
            let missing_scope = row.get::<_, u64>(6)? < occurrence_count;
            visitor(SharedGroup {
                kind,
                warnings: warnings(kind, &key, multiple_scopes, missing_scope)?,
                key,
                source_count: row.get(2)?,
                occurrence_count,
            })?;
        }
        Ok(())
    }

    /// Stream source-qualified packet witnesses for one exact shared value
    ///
    /// # Errors
    /// Returns storage or visitor errors and rejects invalid kinds, keys, or cursors
    pub fn visit_shared_occurrences(
        &self,
        kind: SharedFactKind,
        key: &[u8],
        after: Option<&SharedOccurrenceCursor>,
        maximum: Option<u64>,
        mut visitor: impl FnMut(SharedOccurrence) -> Result<()>,
    ) -> Result<()> {
        validate_key(kind, key)?;
        let after_source = after
            .map(|cursor| cursor_source(&self.connection, kind, key, cursor))
            .transpose()?
            .unwrap_or(0);
        let after_packet = after.map_or(0, |cursor| cursor.packet);
        let limit = maximum.map(i64::try_from).transpose()?.unwrap_or(-1);
        let mut statement = self.connection.prepare_cached(
            "SELECT s.sha256,f.packet,f.offset,f.length,c.value FROM shared_facts f JOIN sources s ON s.id=f.source LEFT JOIN scopes c ON c.id=f.scope WHERE f.kind=?1 AND f.fact_key=?2 AND (f.source,f.packet)>(?3,?4) ORDER BY f.source,f.packet LIMIT ?5",
        )?;
        let mut rows = statement.query(params![
            kind.as_str(),
            key,
            after_source,
            after_packet,
            limit
        ])?;
        while let Some(row) = rows.next()? {
            let source_id: String = row.get(0)?;
            let packet: u32 = row.get(1)?;
            let offset: u64 = row.get(2)?;
            let length: u64 = row.get(3)?;
            let scope: Option<Vec<u8>> = row.get(4)?;
            visitor(SharedOccurrence {
                kind,
                key: key.to_vec(),
                range: SourceRange {
                    source: source_id.clone(),
                    packet: Some(u64::from(packet)),
                    offset,
                    length,
                },
                scope: scope
                    .map(|bytes| serde_json::from_slice::<Value>(&bytes))
                    .transpose()?,
                source_id,
                packet,
            })?;
        }
        Ok(())
    }
}

fn cursor_source(
    connection: &Connection,
    kind: SharedFactKind,
    key: &[u8],
    cursor: &SharedOccurrenceCursor,
) -> Result<i64> {
    if cursor.packet == 0 {
        return Err(invalid("shared occurrence cursor packet must be nonzero"));
    }
    EvidenceSourceId::from_str(&cursor.source_id)
        .map_err(|_| invalid("invalid shared occurrence source identity"))?;
    let source: i64 = connection
        .prepare_cached("SELECT id FROM sources WHERE sha256=?1")?
        .query_row([&cursor.source_id], |row| row.get(0))?;
    let exists: bool = connection.prepare_cached("SELECT EXISTS(SELECT 1 FROM shared_facts WHERE kind=?1 AND fact_key=?2 AND source=?3 AND packet=?4)")?
        .query_row(params![kind.as_str(), key, source, cursor.packet], |row| row.get(0))?;
    if !exists {
        return Err(invalid(
            "shared occurrence cursor is not in this result set",
        ));
    }
    Ok(source)
}

fn validate_key(kind: SharedFactKind, key: &[u8]) -> Result<()> {
    let valid = match kind {
        SharedFactKind::IpAddress => matches!(key.len(), 4 | 16),
        SharedFactKind::DnsQuestion => !key.is_empty() && key.len() <= 255,
        SharedFactKind::PacketBytes => key.len() == 32,
    };
    if !valid {
        return Err(invalid("shared fact key length does not match its kind"));
    }
    Ok(())
}

fn warnings(
    kind: SharedFactKind,
    key: &[u8],
    multiple_scopes: bool,
    missing_scope: bool,
) -> Result<Vec<SharedWarning>> {
    let mut values = Vec::new();
    if kind == SharedFactKind::PacketBytes {
        values.push(SharedWarning::CaptureBytesMayBeCorrelated);
    }
    if missing_scope {
        values.push(SharedWarning::CaptureScopeUnavailable);
    }
    if kind == SharedFactKind::IpAddress && private_address(flows::ip(key)?) {
        values.push(SharedWarning::PrivateAddressAcrossSources);
        if multiple_scopes {
            values.push(SharedWarning::MultipleCaptureLocalScopes);
        }
    }
    Ok(values)
}

const fn private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.is_unique_local(),
    }
}
