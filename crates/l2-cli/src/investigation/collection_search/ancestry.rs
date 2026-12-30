//! Link only the declared input roles for each stage and scope them to one capture

use super::{Result, catalog::text};
use crate::output::write_json_line;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::io::Write;

struct Edges<'a> {
    db: &'a Connection,
    capture: &'a str,
    number: i64,
}

impl Edges<'_> {
    fn add(&self, output: bool, role: &str, id: &str) -> Result<()> {
        let sql = if output {
            "INSERT OR IGNORE INTO producers(record,key) VALUES(?,?)"
        } else {
            "INSERT OR IGNORE INTO inputs(record,key) VALUES(?,?)"
        };
        self.db.prepare_cached(sql)?.execute(params![
            self.number,
            format!("{}:{role}:{id}", self.capture)
        ])?;
        Ok(())
    }

    fn input(&self, role: &str, hash: Option<&str>) -> Result<()> {
        if let Some(hash) = hash {
            self.add(false, role, hash)?;
        }
        Ok(())
    }

    fn resource(&self, source: &Value) -> Result<()> {
        if let Some(database) = text(source, "database_sha256") {
            self.add(false, "resource", database)?;
            if source
                .pointer("/object/commit")
                .and_then(Value::as_u64)
                .is_some_and(|c| c > 0)
            {
                self.input("resource", text(source, "wal_sha256"))?;
                self.input("wal", text(source, "wal_sha256"))?;
            }
            if let Some(blocks) = source.pointer("/object/blocks").and_then(Value::as_array) {
                for block in blocks {
                    self.input("tar_member", text(block, "remote_sha256"))?;
                }
            }
        }
        if let Some(key) = text(source, "key") {
            self.add(
                false,
                if source.get("base64_sha256").is_some() {
                    "mail_assembly"
                } else {
                    "http_assembly"
                },
                key,
            )?;
        }
        Ok(())
    }

    fn branch(&self, row: &Value) -> Result<()> {
        let child = super::digest(row, "sha256")?;
        self.db
            .prepare_cached("INSERT OR IGNORE INTO producers(record,key) VALUES(?,?)")?
            .execute(params![self.number, format!("{child}:parent:")])?;
        for part in row
            .get("parts")
            .and_then(Value::as_array)
            .ok_or("missing capture parts")?
        {
            if text(part, "origin") == Some("download") {
                self.add(false, "download", super::digest(part, "digest")?)?;
                continue;
            }
            let archive = super::digest(part, "archive")?;
            for key in ["manifest", "digest"] {
                if key == "manifest" && part.get(key).is_none() {
                    continue;
                }
                self.add(
                    false,
                    "part",
                    &format!("{archive}:{}", super::digest(part, key)?),
                )?;
            }
        }
        Ok(())
    }
}

pub(super) fn record(
    db: &Connection,
    number: i64,
    capture: &str,
    stage: &str,
    status: &str,
    row: &Value,
    hash: Option<&str>,
) -> Result<()> {
    let links = Edges {
        db,
        capture,
        number,
    };
    if stage == "capture" {
        links.add(true, "capture", "")?;
        return links.add(false, "parent", "");
    }
    links.add(false, "capture", "")?;
    if stage == "branch" {
        if status == "completed" {
            links.branch(row)?;
        }
        return Ok(());
    }
    if status != "completed" && stage != "zip" {
        return Ok(());
    }
    if let Some(hash) = hash {
        links.add(true, stage, hash)?;
    }
    dependencies(&links, stage, row, hash)
}

fn dependencies(links: &Edges<'_>, stage: &str, row: &Value, hash: Option<&str>) -> Result<()> {
    let source = row.get("source").unwrap_or(&Value::Null);
    match stage {
        "zip_member" => {
            let archive = super::digest(row, "archive")?;
            links.add(false, "zip", archive)?;
            links.add(
                true,
                "part",
                &format!("{archive}:{}", super::digest(row, "sha256")?),
            )?;
        }
        "zip" | "resource" | "download" => {
            links.resource(source)?;
            links.input("decode", hash)?;
        }
        "wal" => {
            links.input("resource", text(row, "database_sha256"))?;
            if let Some(id) = text(row, "wal_sha256") {
                links.add(true, "wal", id)?;
            }
        }
        "tar_member" => links.input("decode", text(row, "tar_sha256"))?,
        "decode" => {
            let input = row.pointer("/receipt/input_sha256").and_then(Value::as_str);
            for role in ["decode", "transfer", "assembly"] {
                links.input(role, input)?;
            }
        }
        "assembly" => {
            let kind = text(row, "kind").ok_or("missing assembly kind")?;
            let key = text(row, "key").ok_or("missing assembly key")?;
            links.add(true, &format!("{kind}_assembly"), key)?;
            links.add(false, &format!("{kind}_part"), key)?;
        }
        "http" | "mail" => {
            links.add(
                true,
                &format!("{stage}_part"),
                text(row, "key").ok_or("missing part key")?,
            )?;
            if let Some(id) = source.get("flow").and_then(Value::as_u64) {
                links.add(false, "flow", &id.to_string())?;
            }
        }
        "flow" => {
            if let Some(id) = row.get("flow").and_then(Value::as_u64) {
                links.add(true, "flow", &id.to_string())?;
            }
        }
        "transfer" => {
            for field in ["request_flow", "data_flow"] {
                if let Some(id) = source.get(field).and_then(Value::as_u64) {
                    links.add(false, "flow", &id.to_string())?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn trace(db: &Connection, hash: &str, out: &mut impl Write) -> Result<()> {
    // UNION deduplicates receipt IDs, terminating shared paths and cycles without
    // losing independent delivery records for the same content
    let mut stmt=db.prepare("WITH RECURSIVE upstream(id) AS (
       SELECT id FROM records WHERE sha256=?1
       UNION SELECT p.record FROM upstream u JOIN inputs i ON i.record=u.id JOIN producers p ON p.key=i.key
       LIMIT 1000001)
       SELECT r.id,r.capture,r.metadata FROM upstream u JOIN records r ON r.id=u.id ORDER BY r.id")?;
    let mut rows = stmt.query([hash])?;
    let mut count = 0;
    let mut parents=db.prepare("SELECT DISTINCT p.record FROM inputs i JOIN producers p ON p.key=i.key WHERE i.record=? ORDER BY p.record LIMIT 65537")?;
    while let Some(row) = rows.next()? {
        if count >= 1_000_000 {
            return Err("provenance receipt limit exceeded".into());
        }
        let id: i64 = row.get(0)?;
        let dependencies = parents
            .query_map([id], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if dependencies.len() > 65_536 {
            return Err("provenance parent limit exceeded".into());
        }
        let item: Value = serde_json::from_slice(row.get_ref(2)?.as_bytes()?)?;
        write_json_line(
            &json!({"id":id,"inputs":dependencies,"capture_sha256":row.get_ref(1)?.as_str()?,"receipt":item}),
            out,
        )?;
        count += 1;
    }
    if count == 0 {
        return Err("no collection receipt for that digest".into());
    }
    Ok(())
}
