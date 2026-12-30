//! Intern ordered membership lists while preserving every directed occurrence

use super::{DiskGraph, EdgeFilter, Io, PAGE, invalid, read, seal::Section};
use crate::evidence::{
    Edge, EvidenceStatus, MAX_REASON_BYTES, MAX_RELATION_BYTES, RetainedEdge, case::validate_text,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use sha2::{Digest, Sha256};
use std::io::Result;

pub(super) type Description<'a> = (&'a str, EvidenceStatus, &'a str);

pub(super) fn describe(value: Description<'_>) -> Result<Vec<u8>> {
    validate_text(value.0, MAX_RELATION_BYTES, "edge relation").io()?;
    validate_text(value.2, MAX_REASON_BYTES, "edge reason").io()?;
    Ok(serde_json::to_vec(&value)?)
}

fn description_id(db: &Connection, body: &[u8]) -> Result<i64> {
    let inserted = db
        .prepare_cached("INSERT INTO descriptions(body) VALUES(?1) ON CONFLICT(body) DO NOTHING")
        .io()?
        .execute([body])
        .io()?;
    if inserted == 1 {
        return Ok(db.last_insert_rowid());
    }
    db.prepare_cached("SELECT id FROM descriptions WHERE body=?1")
        .io()?
        .query_row([body], |r| r.get(0))
        .io()
}

fn list_digest(ids: &[u64]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for id in ids {
        digest.update(id.to_be_bytes());
    }
    digest.finalize().into()
}

fn read_members(db: &Connection, id: i64, members: &mut Vec<u64>) -> Result<()> {
    members.clear();
    members.try_reserve_exact(PAGE).io()?;
    let mut statement = db
        .prepare_cached("SELECT position,node FROM members WHERE list=?1 ORDER BY position")
        .io()?;
    let mut rows = statement.query([id]).io()?;
    while let Some(row) = rows.next().io()? {
        if members.len() == PAGE || row.get::<_, usize>(0).io()? != members.len() {
            return Err(invalid("invalid origin list positions"));
        }
        members.push(row.get(1).io()?);
    }
    if members.is_empty() {
        return Err(invalid("empty origin list"));
    }
    Ok(())
}

pub(super) fn verify_lists(db: &Connection) -> Result<()> {
    let mut lists = db
        .prepare(
            "SELECT id,digest,EXISTS(SELECT 1 FROM bindings WHERE list=s.id) FROM origin_sets s",
        )
        .io()?;
    let mut rows = lists.query([]).io()?;
    let mut members = Vec::new();
    while let Some(row) = rows.next().io()? {
        read_members(db, row.get(0).io()?, &mut members)?;
        if !row.get::<_, bool>(2).io()? || row.get::<_, [u8; 32]>(1).io()? != list_digest(&members)
        {
            return Err(invalid("inconsistent origin list"));
        }
    }
    // Check physical adjacency too. An overlap exactly at a logical page
    // boundary would otherwise be skipped when resuming after the cursor
    let mut bindings = db
        .prepare(
            "SELECT base,(SELECT max(position) FROM members WHERE list=b.list)
        FROM bindings b ORDER BY base",
        )
        .io()?;
    let mut rows = bindings.query([]).io()?;
    let mut next = 1_u64;
    while let Some(row) = rows.next().io()? {
        if row.get::<_, u64>(0).io()? != next {
            return Err(invalid("overlapping or missing graph bindings"));
        }
        next = next
            .checked_add(row.get::<_, u64>(1).io()?)
            .and_then(|end| end.checked_add(1))
            .ok_or_else(|| invalid("graph binding overflow"))?;
    }
    Ok(())
}

fn membership_id(db: &Connection, ids: &[u64]) -> Result<i64> {
    let key = list_digest(ids);
    let existing = db
        .prepare_cached("SELECT id FROM origin_sets WHERE digest=?1")
        .io()?
        .query_row([key], |r| r.get(0))
        .optional()
        .io()?;
    if let Some(id) = existing {
        // A digest hit only identifies a candidate list. Verify every ordinal
        // before reusing it, including repeated members and the final length
        let mut members = Vec::new();
        read_members(db, id, &mut members)?;
        if members != ids {
            return Err(invalid("origin list collision"));
        }
        return Ok(id);
    }
    db.prepare_cached("INSERT INTO origin_sets(digest) VALUES(?1)")
        .io()?
        .execute([key])
        .io()?;
    let list = db.last_insert_rowid();
    let mut insert = db
        .prepare_cached("INSERT INTO members VALUES(?1,?2,?3)")
        .io()?;
    for (position, node) in ids.iter().enumerate() {
        insert.execute(params![list, position, node]).io()?;
    }
    Ok(list)
}

pub(super) fn bind(
    db: &Connection,
    edges: &mut Section,
    anchor: u64,
    incoming: bool,
    ids: &[u64],
    desc: Description<'_>,
) -> Result<()> {
    if ids.is_empty() {
        return Err(invalid("empty graph origin set"));
    }
    let body = describe(desc)?;
    let description = description_id(db, &body)?;
    let mut insert = db
        .prepare_cached("INSERT INTO bindings VALUES(?1,?2,?3,?4,?5)")
        .io()?;
    for chunk in ids.chunks(PAGE) {
        let list = membership_id(db, chunk)?;
        let base = edges
            .count
            .checked_add(1)
            .ok_or_else(|| invalid("edge ordinal overflow"))?;
        insert
            .execute(params![base, anchor, incoming, list, description])
            .io()?;
        for &member in chunk {
            let (from, to) = endpoints(anchor, incoming, member);
            record(edges, from, to, &body)?;
        }
    }
    Ok(())
}

const fn endpoints(anchor: u64, incoming: bool, member: u64) -> (u64, u64) {
    if incoming {
        (member, anchor)
    } else {
        (anchor, member)
    }
}

pub(super) fn record(section: &mut Section, from: u64, to: u64, body: &[u8]) -> Result<()> {
    section.push_parts(&[&from.to_be_bytes(), &to.to_be_bytes(), body])
}

pub(super) fn import(
    db: &Connection,
    section: &mut Section,
    mut links: &[RetainedEdge],
) -> Result<()> {
    let mut members = Vec::new();
    members.try_reserve_exact(PAGE).io()?;
    while let Some((first, rest)) = links.split_first() {
        let incoming = rest
            .first()
            .is_some_and(|next| next.to == first.to && next.from != first.from);
        let anchor = if incoming { first.to } else { first.from };
        members.clear();
        for link in links.iter().take(PAGE) {
            let fixed = if incoming { link.to } else { link.from };
            if anchor != fixed || **link != **first {
                break;
            }
            members.push(if incoming { link.from } else { link.to });
        }
        bind(
            db,
            section,
            anchor,
            incoming,
            &members,
            (&first.relation, first.status, &first.reason),
        )?;
        links = links
            .get(members.len()..)
            .ok_or_else(|| invalid("bad edge group"))?;
    }
    Ok(())
}

pub(super) fn page(
    db: &Connection,
    filter: EdgeFilter,
    after: i64,
    limit: usize,
) -> Result<Vec<(u64, Edge)>> {
    read::check_limit(limit)?;
    let (selector, incoming) = match filter {
        EdgeFilter::All => (None, false),
        EdgeFilter::From(id) => (Some(id), false),
        EdgeFilter::To(id) => (Some(id), true),
    };
    if selector.is_some_and(|id| i64::try_from(id).is_err()) {
        return Ok(Vec::new());
    }
    let first = after.saturating_sub(i64::try_from(PAGE - 1).io()?);
    // At most one membership block overlaps the cursor. Both sides use
    // indexed keyset seeks and return original positions, never row offsets
    let mut query = db
        .prepare_cached(if selector.is_some() { FILTERED } else { ALL })
        .io()?;
    let mut rows = if let Some(id) = selector {
        query
            .query(params![first, after, limit, id, incoming])
            .io()?
    } else {
        query.query(params![first, after, limit]).io()?
    };
    let mut result = Vec::new();
    result.try_reserve(limit).io()?;
    while let Some(row) = rows.next().io()? {
        let base: u64 = row.get(0).io()?;
        let position: u64 = row.get(1).io()?;
        let ordinal = base
            .checked_add(position)
            .ok_or_else(|| invalid("bad link ordinal"))?;
        result.push((ordinal, decode_edge(row)?));
    }
    Ok(result)
}

fn decode_edge(row: &Row<'_>) -> Result<Edge> {
    let (from, to) = endpoints(row.get(2).io()?, row.get(3).io()?, row.get(4).io()?);
    let body = row.get_ref(5).io()?.as_blob().io()?;
    // Valid field bytes can at most double when JSON escapes quotes and
    // backslashes. Enforce a row bound before allocating any returned text
    if body.len() > 2 * (MAX_RELATION_BYTES + MAX_REASON_BYTES) + 64 {
        return Err(invalid("oversized graph description"));
    }
    let (relation, status, reason) = serde_json::from_slice(body)?;
    Ok(Edge {
        from,
        to,
        relation,
        status,
        reason,
    })
}

impl DiskGraph {
    // Only membership and distinct witness lookups may skip ordering. Walk
    // each indexed direction once without sorting or buffering the fanout
    pub(in crate::evidence) fn any_incident(
        &self,
        node: u64,
        incoming: bool,
        peer: Option<u64>,
        mut matches: impl FnMut(&RetainedEdge) -> bool,
    ) -> Result<bool> {
        if i64::try_from(node).is_err() || peer.is_some_and(|id| i64::try_from(id).is_err()) {
            return Ok(false);
        }
        let mut statement = self.db.prepare_cached(INCIDENT).io()?;
        let mut rows = statement.query(params![node, incoming, peer]).io()?;
        while let Some(row) = rows.next().io()? {
            if matches(&RetainedEdge::from(decode_edge(row)?)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

const INCIDENT: &str = "SELECT b.base,m.position,b.anchor,b.incoming,m.node,d.body
 FROM bindings b JOIN members m ON b.list=m.list JOIN descriptions d ON b.description=d.id
 WHERE b.anchor=?1 AND b.incoming=?2 AND (?3 IS NULL OR m.node=?3)
 UNION ALL
 SELECT b.base,m.position,b.anchor,b.incoming,m.node,d.body
 FROM members m JOIN bindings b ON b.list=m.list JOIN descriptions d ON b.description=d.id
 WHERE m.node=?1 AND b.incoming!=?2 AND (?3 IS NULL OR b.anchor=?3)";

const ALL: &str = "SELECT b.base,m.position,b.anchor,b.incoming,m.node,d.body
 FROM bindings b CROSS JOIN members m CROSS JOIN descriptions d
 WHERE b.base>?1 AND b.list=m.list AND b.description=d.id
 AND b.base+m.position>?2 ORDER BY b.base,m.position LIMIT ?3";

const FILTERED: &str = "SELECT b.base,m.position,b.anchor,b.incoming,m.node,d.body
 FROM bindings b JOIN members m ON b.list=m.list JOIN descriptions d ON b.description=d.id
 WHERE b.base>?1 AND b.base+m.position>?2 AND b.anchor=?4 AND b.incoming=?5
 UNION ALL
 SELECT b.base,m.position,b.anchor,b.incoming,m.node,d.body
 FROM members m JOIN bindings b ON b.list=m.list JOIN descriptions d ON b.description=d.id
 WHERE b.base>?1 AND b.base+m.position>?2 AND m.node=?4 AND b.incoming!=?5
 ORDER BY 1,2 LIMIT ?3";
