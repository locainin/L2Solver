//! All user strings enter SQLite through bound parameters, including literal substrings

use super::Result;
use crate::output::write_json_line;
use rusqlite::{Connection, params_from_iter};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Write;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Query {
    stage: Option<String>,
    status: Option<String>,
    capture: Option<String>,
    sha256: Option<String>,
    archive: Option<String>,
    reason: Option<String>,
    name: Option<String>,
    content: Option<String>,
    metadata: Option<String>,
    text: Option<String>,
}

pub(super) fn run(
    db: &Connection,
    query: Option<&str>,
    unresolved: bool,
    out: &mut impl Write,
) -> Result<()> {
    let q: Query = match query {
        Some(value) if value.trim_start().starts_with('{') => serde_json::from_str(value)?,
        _ => Query {
            text: query.map(str::to_owned),
            ..Query::default()
        },
    };
    let mut sql = String::from("SELECT r.capture,r.name,r.metadata,");
    let mut values = Vec::new();
    // SQLite blob offsets are bytes, including when a member contains invalid UTF-8
    if let Some(term) = q.content.as_ref().or(q.text.as_ref()) {
        sql.push_str("instr(c.body,CAST(? AS BLOB))-1 FROM records r LEFT JOIN contents c ON c.sha256=r.sha256 AND r.stage IN ('zip_member','download') AND r.status='completed' ");
        values.push(term);
    } else {
        sql.push_str("NULL FROM records r ");
    }
    sql.push_str(if unresolved {
        "WHERE r.unresolved=1"
    } else {
        "WHERE 1"
    });
    for (condition, term) in [
        ("r.stage=?", &q.stage),
        ("r.status=?", &q.status),
        ("r.capture=?", &q.capture),
        ("r.sha256=?", &q.sha256),
        ("r.archive=?", &q.archive),
        ("r.reason=?", &q.reason),
        ("instr(r.name,?)>0", &q.name),
        ("instr(r.metadata,?)>0", &q.metadata),
        ("instr(c.body,CAST(? AS BLOB))>0", &q.content),
    ] {
        if let Some(term) = term {
            sql.push_str(" AND ");
            sql.push_str(condition);
            values.push(term);
        }
    }
    if let Some(term) = &q.text {
        sql.push_str(
            " AND (instr(r.name,?)>0 OR instr(r.metadata,?)>0 OR instr(c.body,CAST(? AS BLOB))>0)",
        );
        values.extend([term; 3]);
    }
    sql.push_str(" ORDER BY r.id");
    let mut statement = db.prepare(&sql)?;
    let mut rows = statement.query(params_from_iter(values))?;
    while let Some(row) = rows.next()? {
        let receipt: Value = serde_json::from_slice(row.get_ref(2)?.as_bytes()?)?;
        let offset = row.get::<_, Option<i64>>(3)?.filter(|n| *n >= 0);
        write_json_line(
            &json!({"capture_sha256":row.get_ref(0)?.as_str()?,"member_name":row.get::<_,Option<String>>(1)?,
                     "content_offset":offset,"receipt":receipt}),
            out,
        )?;
    }
    Ok(())
}
