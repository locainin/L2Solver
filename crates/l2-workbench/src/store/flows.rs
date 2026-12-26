use super::{Flow, Result, Store, invalid, schema};
use l2_discovery::NetworkAddress;
use rusqlite::{Connection, Row, params};
use std::{collections::HashMap, net::IpAddr};

// Spread eviction across the randomized map order so a scan just over the
// limit keeps most entries. A batch amortizes the scan without an extra queue
pub(super) fn make_room<K, V>(cache: &mut HashMap<K, V>) {
    const CACHE_ENTRIES: usize = 8192;
    if cache.len() == CACHE_ENTRIES {
        let mut position = 0_usize;
        cache.retain(|_, _| {
            position += 1;
            !position.is_multiple_of(16)
        });
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct FlowKey {
    source: i64,
    scope: i64,
    protocol: u8,
    a: NetworkAddress,
    ap: u16,
    b: NetworkAddress,
    bp: u16,
}

pub(super) struct Transport<'a> {
    pub scope: i64,
    pub protocol: u8,
    pub source: NetworkAddress,
    pub destination: NetworkAddress,
    pub ports: (u16, u16),
    pub payload: &'a [u8],
    pub payload_offset: u64,
}

impl Transport<'_> {
    pub(super) fn direction(&self) -> u8 {
        u8::from(
            (address_slice(&self.source), self.ports.0)
                > (address_slice(&self.destination), self.ports.1),
        )
    }

    pub(super) fn flow_key(&self, source: i64) -> FlowKey {
        let (a, ap, b, bp) = if self.direction() == 0 {
            (self.source, self.ports.0, self.destination, self.ports.1)
        } else {
            (self.destination, self.ports.1, self.source, self.ports.0)
        };
        FlowKey {
            source,
            scope: self.scope,
            protocol: self.protocol,
            a,
            ap,
            b,
            bp,
        }
    }
}

impl FlowKey {
    pub(super) fn matches_row(&self, row: &Row<'_>) -> rusqlite::Result<bool> {
        Ok(row.get::<_, i64>(0)? == self.source
            && row.get::<_, i64>(1)? == self.scope
            && row.get::<_, u8>(2)? == self.protocol
            && row.get_ref(3)?.as_blob()? == address_slice(&self.a)
            && row.get::<_, u16>(4)? == self.ap
            && row.get_ref(5)?.as_blob()? == address_slice(&self.b)
            && row.get::<_, u16>(6)? == self.bp)
    }
}

pub(super) const fn address_slice(address: &NetworkAddress) -> &[u8] {
    match address {
        NetworkAddress::Ipv4(bytes) => bytes.as_slice(),
        NetworkAddress::Ipv6(bytes) => bytes.as_slice(),
    }
}

pub(super) fn ip(bytes: &[u8]) -> Result<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes)?)),
        16 => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes)?)),
        _ => Err(invalid("invalid indexed IP address length")),
    }
}

// Keep both statements for the source transaction, including after cache eviction
pub(super) struct FlowWriter<'a> {
    ids: schema::IdLookup<'a>,
    cache: HashMap<FlowKey, i64>,
}

impl<'a> FlowWriter<'a> {
    pub(super) fn new(connection: &'a Connection) -> Result<Self> {
        let ids = schema::IdLookup::new(
            connection,
            "INSERT INTO flows(source,scope,protocol,a,ap,b,bp) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(source,scope,protocol,a,ap,b,bp) DO NOTHING",
            "SELECT id FROM flows WHERE source=?1 AND scope=?2 AND protocol=?3 AND a=?4 AND ap=?5 AND b=?6 AND bp=?7",
        )?;
        Ok(Self {
            ids,
            cache: HashMap::new(),
        })
    }

    pub(super) fn retain(&mut self, key: FlowKey) -> Result<i64> {
        if let Some(id) = self.cache.get(&key) {
            return Ok(*id);
        }
        let id = self.ids.resolve((
            key.source,
            key.scope,
            key.protocol,
            address_slice(&key.a),
            key.ap,
            address_slice(&key.b),
            key.bp,
        ))?;
        make_room(&mut self.cache);
        self.cache.insert(key, id);
        Ok(id)
    }
}

pub(super) fn flow_row(row: &Row<'_>) -> Result<Flow> {
    Ok(Flow {
        id: row.get(0)?,
        source_id: row.get(1)?,
        protocol: row.get(2)?,
        endpoint_a: ip(row.get_ref(3)?.as_blob()?)?,
        port_a: row.get(4)?,
        endpoint_b: ip(row.get_ref(5)?.as_blob()?)?,
        port_b: row.get(6)?,
        first_packet: u32::try_from(row.get::<_, i64>(7)?)?,
        last_packet: u32::try_from(row.get::<_, i64>(8)?)?,
        packets: u64::try_from(row.get::<_, i64>(9)?)?,
        frame_bytes: u64::try_from(row.get::<_, i64>(10)?)?,
        payload_bytes: u64::try_from(row.get::<_, i64>(11)?)?,
        scope: serde_json::from_slice(row.get_ref(12)?.as_blob()?)?,
    })
}

impl Store {
    /// Stream tuple summaries in stable index order without retaining all connections
    ///
    /// # Errors
    /// Returns storage or visitor errors and rejects malformed address fields
    pub fn visit_flows(
        &self,
        after: i64,
        maximum: Option<u64>,
        mut visitor: impl FnMut(Flow) -> Result<()>,
    ) -> Result<()> {
        let mut statement = self.connection.prepare_cached("SELECT f.id,s.sha256,f.protocol,f.a,f.ap,f.b,f.bp,MIN(p.number),MAX(p.number),COUNT(*),SUM(p.length),SUM(p.payload_length),c.value FROM flows f JOIN sources s ON s.id=f.source JOIN scopes c ON c.id=f.scope JOIN packets p ON p.flow=f.id WHERE f.id>?1 GROUP BY f.id ORDER BY f.id LIMIT ?2")?;
        let mut rows = statement.query(params![
            after,
            maximum.map(i64::try_from).transpose()?.unwrap_or(-1)
        ])?;
        while let Some(row) = rows.next()? {
            visitor(flow_row(row)?)?;
        }
        Ok(())
    }
}
