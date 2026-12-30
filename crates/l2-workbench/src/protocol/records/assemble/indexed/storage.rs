//! Spill immutable record coordinates and checkpoint them in source order

use super::{Result, Span};
use crate::protocol::{ParsedRecord, RecordError};
use rusqlite::{Connection, Row, params};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as _, SeqAccess, Visitor},
    ser::{Error as _, SerializeSeq},
};
use sha2::{Digest, Sha256};
use std::{fmt, io};

pub(super) struct Rows {
    db: Connection,
    pub(super) count: usize,
    pub(super) metadata: usize,
    last_end: usize,
    digest: Sha256,
}

impl Rows {
    pub(super) fn open() -> Result<Self> {
        // An empty SQLite filename creates a private, auto-deleted disk database
        // Only the sealed executor checkpoint survives interruption
        let db = Connection::open("")?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-512;
             PRAGMA temp_store=FILE;
             PRAGMA mmap_size=0;
             PRAGMA journal_mode=OFF;
             PRAGMA synchronous=OFF;
             CREATE TABLE records(
                 id INTEGER PRIMARY KEY, start INTEGER NOT NULL, payload INTEGER NOT NULL, end INTEGER NOT NULL,
                 identifier BLOB NOT NULL, sequence BLOB NOT NULL, checksum BLOB NOT NULL
             ) STRICT;
             CREATE INDEX by_group ON records(identifier,sequence,id);
             BEGIN;",
        )?;
        Ok(Self {
            db,
            count: 0,
            metadata: 0,
            last_end: 0,
            digest: Sha256::new(),
        })
    }

    pub(super) fn insert(&mut self, span: &Span) -> Result<()> {
        let Span(start, payload, end, key, sequence) = span;
        if *start < self.last_end || start >= payload || payload > end || key.is_empty() {
            return Err(RecordError::InvalidReport.into());
        }
        let checksum = checksum(self.count, span);
        self.db
            .prepare_cached("INSERT INTO records VALUES(?1,?2,?3,?4,?5,?6,?7)")?
            .execute(params![
                self.count,
                start,
                payload,
                end,
                key,
                sequence.to_be_bytes(),
                checksum
            ])?;
        self.count += 1;
        self.last_end = *end;
        self.metadata = self
            .metadata
            .saturating_add(size_of::<ParsedRecord>())
            .saturating_add(key.len());
        self.digest.update(checksum);
        Ok(())
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        self.count == other.count
            && self.digest.clone().finalize() == other.digest.clone().finalize()
    }

    pub(super) fn ordered(&self, mut visit: impl FnMut(usize, Span) -> Result<()>) -> Result<()> {
        let mut stmt = self
            .db
            .prepare("SELECT * FROM records ORDER BY identifier,sequence,id")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let (id, span) = decode(row)?;
            visit(id, span)?;
        }
        Ok(())
    }
}

fn checksum(id: usize, Span(start, payload, end, key, seq): &Span) -> [u8; 32] {
    Sha256::new()
        .chain_update(id.to_be_bytes())
        .chain_update(start.to_be_bytes())
        .chain_update(payload.to_be_bytes())
        .chain_update(end.to_be_bytes())
        .chain_update(seq.to_be_bytes())
        .chain_update(key)
        .finalize()
        .into()
}

fn decode(row: &Row<'_>) -> Result<(usize, Span)> {
    let id = row.get(0)?;
    let span = Span(
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        u64::from_be_bytes(row.get(5)?),
    );
    if checksum(id, &span) != row.get::<_, [u8; 32]>(6)? {
        return Err(io::Error::other("damaged record index row").into());
    }
    Ok((id, span))
}

impl Serialize for Rows {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.count))?;
        let mut stmt = self
            .db
            .prepare("SELECT * FROM records ORDER BY id")
            .map_err(S::Error::custom)?;
        let mut rows = stmt.query([]).map_err(S::Error::custom)?;
        let mut seen = 0;
        while let Some(row) = rows.next().map_err(S::Error::custom)? {
            let (id, span) = decode(row).map_err(S::Error::custom)?;
            if id != seen {
                return Err(S::Error::custom("record index gap"));
            }
            seq.serialize_element(&span)?;
            seen += 1;
        }
        if seen != self.count {
            return Err(S::Error::custom("missing indexed records"));
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Load;
        impl<'de> Visitor<'de> for Load {
            type Value = Rows;
            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("ordered record spans")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Rows, A::Error> {
                let mut rows = Rows::open().map_err(A::Error::custom)?;
                while let Some(span) = seq.next_element::<Span>()? {
                    rows.insert(&span).map_err(A::Error::custom)?;
                }
                Ok(rows)
            }
        }
        deserializer.deserialize_seq(Load)
    }
}
