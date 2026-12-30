//! Decode reassembled resources and follow exact content-addressed block references

use super::{
    MAX_BYTES, Result, database, http,
    journal::Phase,
    output::Package,
    parts::{self, event, issue},
    transfers,
};
use crate::tar;
use l2_workbench::{
    derivation::{
        Base64Alphabet, Base64Padding, Operation, StreamInput, StreamLimits, stream_transform,
    },
    job::MemoryBudget,
    sha256,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

fn transform(db: &Connection, bytes: &[u8], op: &Operation) -> Result<Option<Vec<u8>>> {
    let hash = sha256(bytes);
    let mut output = Vec::new();
    let mut source = bytes;
    let result = stream_transform(
        &mut source,
        &mut output,
        op,
        StreamInput {
            length: bytes.len(),
            sha256: &hash,
        },
        StreamLimits {
            max_input_bytes: MAX_BYTES,
            max_output_bytes: MAX_BYTES,
            max_work_bytes: 2 * MAX_BYTES + 4,
            max_expansion_ratio: 256,
        },
        &MemoryBudget::new(2 << 20),
    );
    match result {
        Ok(receipt) => {
            event(
                db,
                &json!({"stage":"decode","status":"completed","receipt":receipt}),
            )?;
            Ok(Some(output))
        }
        Err(e) => {
            issue(
                db,
                "decode",
                json!({"input":hash,"operation":op,"reason":e.to_string()}),
            )?;
            Ok(None)
        }
    }
}

fn pool(db: &Connection, name: &str, bytes: &[u8], origin: Value) -> Result<()> {
    if bytes.is_empty() {
        return issue(db, "transfer", origin);
    }
    let compressed = sha256(bytes);
    event(
        db,
        &json!({"stage":"transfer","status":"completed","name":name,"sha256":compressed,"source":origin}),
    )?;
    let Some(archive) = transform(db, bytes, &Operation::GzipDecompress {})? else {
        return Ok(());
    };
    let digest = sha256(&archive);
    let result = tar::members(&archive, |body, metadata| {
        let key = sha256(body);
        db.execute(
            "INSERT OR IGNORE INTO pool VALUES(?1,?2)",
            params![key, body],
        )?;
        event(
            db,
            &json!({"stage":"tar_member","status":"completed","tar_sha256":digest,"member":metadata,"sha256":key}),
        )
    });
    match result {
        Err(error) if error.is::<tar::InvalidTar>() => issue(
            db,
            "tar",
            json!({"tar_sha256":digest,"name":name,"reason":error.to_string()}),
        ),
        other => other,
    }
}

fn store(db: &Connection, name: &str, role: &str, body: &[u8], origin: &Value) -> Result<()> {
    let digest = sha256(body);
    db.execute(
        "INSERT OR IGNORE INTO resources VALUES(?1,?2,?3,?4)",
        params![name, role, digest, body],
    )?;
    event(
        db,
        &json!({"stage":"resource","status":"completed","name":name,"role":role,"sha256":digest,"source":origin}),
    )
}

fn mail(db: &Connection, key: &str, body: &[u8]) -> Result<()> {
    let Some((headers, payload)) = parts::headers(body) else {
        return issue(db, "message", json!({"key":key,"reason":"missing_headers"}));
    };
    let filename = parts::field(headers, "content-disposition").and_then(|s| {
        s.split(';')
            .find_map(|field| parts::parameter(field, "filename"))
    });
    let Some(name) = filename.and_then(|v| v.strip_suffix(".db-wal.gz")) else {
        return event(
            db,
            &json!({"stage":"message","key":key,"status":"negative","reason":"not_wal_attachment"}),
        );
    };
    if !parts::field(headers, "content-transfer-encoding")
        .is_some_and(|e| e.eq_ignore_ascii_case("base64"))
    {
        return issue(
            db,
            "message",
            json!({"key":key,"reason":"unsupported_encoding"}),
        );
    }
    let compact: Vec<u8> = payload
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let operation = Operation::Base64Decode {
        alphabet: Base64Alphabet::Standard,
        padding: Base64Padding::Required,
    };
    let Some(gzip) = transform(db, &compact, &operation)? else {
        return Ok(());
    };
    let Some(wal) = transform(db, &gzip, &Operation::GzipDecompress {})? else {
        return Ok(());
    };
    store(
        db,
        name,
        "wal",
        &wal,
        &json!({"key":key,"base64_sha256":sha256(&compact),"gzip_sha256":sha256(&gzip)}),
    )
}

fn response(
    db: &Connection,
    package: &mut Package,
    key: &str,
    name: &str,
    body: &[u8],
) -> Result<()> {
    // Preserve the assembled HTTP bytes before attempting a nested decode
    let source = json!({"key":key,"sha256":sha256(body)});
    let download = super::super::tree::fragments::download(body);
    if download {
        package.download(db, body, &source)?;
    }
    let decoded;
    let bytes = if body.starts_with(&[31, 139]) {
        let Some(value) = transform(db, body, &Operation::GzipDecompress {})? else {
            return Ok(());
        };
        decoded = value;
        decoded.as_slice()
    } else {
        body
    };
    if bytes.starts_with(b"SQLite format 3\0") {
        // Names are associations only. The WAL and assembled object must validate independently
        let label = name.rsplit('/').next().unwrap_or(name);
        return store(db, label, "database", bytes, &source);
    }
    if super::zip_signature(bytes) || (!download && http::full_download(key)) {
        return package.zip(db, bytes, &source);
    }
    if download {
        return Ok(());
    }
    event(
        db,
        &json!({"stage":"identify","status":"negative","source":source}),
    )
}

fn database(
    db: &Connection,
    package: &mut Package,
    after: (&str, &str),
    revision: usize,
) -> Result<Phase> {
    let mut bases = db.prepare(if revision == 0 {
        "SELECT name,digest,body FROM resources WHERE role='database' AND (name,digest)>(?1,?2) ORDER BY name,digest LIMIT 1"
    } else {
        "SELECT name,digest,body FROM resources WHERE role='database' AND (name,digest)=(?1,?2)"
    })?;
    let mut rows = bases.query(after)?;
    if let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let digest: String = row.get(1)?;
        let base = row.get_ref(2)?.as_blob()?;
        if sha256(base) != digest {
            return Err("database scratch digest changed".into());
        }
        // Share the exact association rule used for the journal receipts
        let mut query = db.prepare(
            "SELECT j.journal,r.body FROM journal_pairs j JOIN resources r
             ON r.name=j.name AND r.role='wal' AND r.digest=j.journal
             WHERE j.name=?1 AND j.base=?2 AND j.bases=1 AND j.journals=1",
        )?;
        let mut journals = query.query(params![&name, &digest])?;
        // Replay from the pinned SQLite row, retaining the already verified WAL identity
        let (journal, wal) = if let Some(journal) = journals.next()? {
            let id = journal.get_ref(0)?.as_str()?;
            let body = journal.get_ref(1)?.as_blob()?;
            if sha256(body) != id {
                return Err("WAL scratch digest changed".into());
            }
            (Some(id), Some(body))
        } else {
            (None, None)
        };
        let next = database::replay(
            base,
            wal,
            revision,
            &mut |hash| {
                let data: Option<Vec<u8>> = db
                    .query_row("SELECT body FROM pool WHERE digest=?1", [hash], |r| {
                        r.get(0)
                    })
                    .optional()?;
                if data.as_ref().is_some_and(|bytes| sha256(bytes) != hash) {
                    return Err("external block digest changed".into());
                }
                Ok(data)
            },
            &mut |bytes, object| {
                let origin = json!({"database_sha256":digest,"name":name,"wal_sha256":journal,"object":object});
                if !bytes.is_empty() {
                    package.zip(db, bytes, &origin)
                } else if object.get("status").and_then(Value::as_str) == Some("negative") {
                    event(
                        db,
                        &json!({"stage":"database","status":"negative","source":origin}),
                    )
                } else {
                    issue(db, "database", origin)
                }
            },
        )?;
        return Ok(Phase::Databases(name, digest, next.unwrap_or(0)));
    }
    if revision != 0 {
        return Err("database missing at saved revision".into());
    }
    Ok(Phase::Ready)
}

pub(super) fn step(db: &Connection, package: &mut Package, phase: &Phase) -> Result<Phase> {
    match phase {
        Phase::Transfers(after) => {
            let next = transfers::page(db, *after, |name, bytes, origin| {
                pool(db, name, bytes, origin)
            })?;
            Ok(next.map_or_else(
                || Phase::Groups(String::new(), String::new()),
                Phase::Transfers,
            ))
        }
        Phase::Groups(kind, key) => groups(db, package, (kind, key)),
        Phase::Journals(name, digest) => journals(db, (name, digest)),
        Phase::Databases(name, digest, revision) => {
            database(db, package, (name, digest), *revision)
        }
        _ => Err("unexpected collection stage".into()),
    }
}

fn groups(db: &Connection, package: &mut Package, after: (&str, &str)) -> Result<Phase> {
    // The collection key fixes the resource name. Never split an overlap check
    // across commits or publish an incomplete message
    let mut groups = db.prepare(
        "SELECT kind,identity,MIN(name) FROM parts WHERE (kind,identity)>(?1,?2)
        GROUP BY kind,identity ORDER BY kind,identity LIMIT 16",
    )?;
    let mut rows = groups.query(after)?;
    let mut next = Phase::Journals(String::new(), String::new());
    while let Some(row) = rows.next()? {
        let kind = row.get_ref(0)?.as_str()?;
        let key = row.get_ref(1)?.as_str()?;
        let name = row.get_ref(2)?.as_str()?;
        if let Some(body) = parts::assemble(db, kind, key)? {
            if kind == "mail" {
                mail(db, key, &body)?;
            } else {
                response(db, package, key, name, &body)?;
            }
        }
        next = Phase::Groups(kind.to_owned(), key.to_owned());
    }
    Ok(next)
}

// Scan journals independently so that a missing base cannot silently remove
// a journal from the plan. Each distinct resource has a single disposition
fn journals(db: &Connection, after: (&str, &str)) -> Result<Phase> {
    let mut query = db.prepare(
        "SELECT name,journal,bases,journals,base FROM journal_pairs
         WHERE (name,journal)>(?1,?2) ORDER BY name,journal LIMIT 16",
    )?;
    let mut rows = query.query(after)?;
    let mut next = Phase::Databases(String::new(), String::new(), 0);
    while let Some(row) = rows.next()? {
        let name = row.get_ref(0)?.as_str()?;
        let digest = row.get_ref(1)?.as_str()?;
        let bases: u64 = row.get(2)?;
        if bases == 1 && row.get::<_, u64>(3)? == 1 {
            let base = row.get_ref(4)?.as_str()?;
            event(
                db,
                &json!({"stage":"wal","status":"completed","name":name,
                "database_sha256":base,"wal_sha256":digest}),
            )?;
        } else {
            let reason = if bases == 0 {
                "missing_database"
            } else {
                "ambiguous_association"
            };
            issue(
                db,
                "wal",
                json!({"name":name,"wal_sha256":digest,"reason":reason}),
            )?;
        }
        next = Phase::Journals(name.to_owned(), digest.to_owned());
    }
    Ok(next)
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/associations.rs"]
mod tests;
