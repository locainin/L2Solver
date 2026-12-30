//! Bind each part to its own archive before joining across verified archives

use super::super::collection_search;
use super::{Limits, Result, collections};
use l2_workbench::job::Job;
mod manifest;
mod scan;
use l2_workbench::{artifact::zip::MAX_ZIP_ENTRY_EXPANDED_BYTES, sha256};
pub(in crate::investigation) use scan::download;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Clone, Serialize)]
pub(super) struct Part {
    archive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<[String; 4]>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    via: Vec<Value>,
    origin: &'static str,
    member: u64,
    digest: String,
    start: usize,
    total: usize,
    present: bool,
}

pub(super) struct Group {
    pub hash: String,
    pub parts: Vec<Part>,
    payload: Payload,
}

enum Payload {
    Mapped,
    Capture(Vec<u8>),
    Blocked(Value),
}

fn member(dir: &Path, digest: &str, ext: &str) -> Result<Vec<u8>> {
    if !collections::valid_digest(digest) {
        return Err("invalid member digest".into());
    }
    let data = collections::read(
        dir,
        &format!("{digest}.{ext}"),
        MAX_ZIP_ENTRY_EXPANDED_BYTES as u64,
    )?;
    if sha256(&data) != digest {
        return Err("fragment member changed".into());
    }
    Ok(data)
}

type Entries = BTreeMap<String, BTreeSet<(String, u64)>>;

fn entries(dir: &Path, source: &str, scan: &mut scan::Scan<'_>) -> Result<Entries> {
    let mut entries = Entries::new();
    collection_search::visit(dir, None, |actual, item| {
        if actual != source {
            return Err("capture report mismatch".into());
        }
        if scan.exhausted() {
            return Ok(());
        }
        let (archive, ordinal) = match collection_search::member_extension(&item) {
            Some("bin") => (
                collection_search::digest(&item, "archive")?.to_owned(),
                item.get("member")
                    .and_then(Value::as_u64)
                    .ok_or("missing member ordinal")?,
            ),
            // Raw downloads are never eligible for a cross-file manifest link
            Some("download") => (String::new(), 0),
            _ => return Ok(()),
        };
        let member = (
            collection_search::digest(&item, "sha256")?.to_owned(),
            ordinal,
        );
        let set = entries.entry(archive).or_default();
        if !set.contains(&member) && scan.admit_member()? {
            set.insert(member);
        }
        Ok(())
    })?;
    Ok(entries)
}

pub(super) fn groups(
    dir: &Path,
    source: &str,
    keys: Option<[&str; 4]>,
    remaining: &mut usize,
    control: &Job,
    limits: Limits,
) -> Result<Vec<Group>> {
    let mut scan = scan::Scan::new(remaining, control, limits);
    let mut mapped = BTreeMap::<String, Vec<Part>>::new();
    for (archive, members) in entries(dir, source, &mut scan)? {
        let download = archive.is_empty();
        let mut declared = BTreeSet::new();
        let mut candidates = Vec::new();
        // Defer magic checks until every manifest in this archive is known.
        // The first fragment often starts with a real but incomplete PCAP header
        for (digest, ordinal) in &members {
            if scan.exhausted() {
                break;
            }
            control.check_cancelled()?;
            let bytes = member(dir, digest, if download { "download" } else { "bin" })?;
            if !scan.charge(bytes.len()) {
                break;
            }
            let part = Part {
                archive: archive.clone(),
                manifest: None,
                fields: None,
                member: *ordinal,
                digest: digest.clone(),
                start: 0,
                total: bytes.len(),
                present: true,
                via: Vec::new(),
                origin: if download { "download" } else { "zip_member" },
            };
            if scan::candidate(&bytes) {
                candidates.push(part);
            } else if !download
                && let Some((hash, piece)) = manifest::parse(&bytes, keys, part, &members)
            {
                if !scan.admit_branch() {
                    break;
                }
                declared.insert(piece.digest.clone());
                mapped.entry(hash).or_default().push(piece);
            }
        }
        for part in candidates {
            if scan.exhausted() {
                break;
            }
            if !declared.contains(&part.digest) {
                let bytes = member(dir, &part.digest, if download { "download" } else { "bin" })?;
                scan.inspect(&bytes, &part)?;
            }
        }
    }
    let mut result = scan.finish();
    result.extend(mapped.into_iter().map(|(hash, mut parts)| {
        parts.sort_by_key(|p| p.start);
        Group {
            hash,
            parts,
            payload: Payload::Mapped,
        }
    }));
    Ok(result)
}

impl Group {
    // Evidence defects block only this branch. Filesystem or integrity failures abort publication
    pub(super) fn assemble(
        &self,
        dir: &Path,
        charged: &mut usize,
        limits: Limits,
    ) -> Result<std::result::Result<Vec<u8>, Value>> {
        if let Payload::Blocked(reason) = &self.payload {
            return Ok(Err(reason.clone()));
        }
        let total = match &self.payload {
            Payload::Capture(data) => data.len(),
            _ => self.parts.first().ok_or("empty group")?.total,
        };
        if self.hash.is_empty()
            || self
                .parts
                .iter()
                .any(|p| p.digest.is_empty() || p.total == usize::MAX || p.start == usize::MAX)
        {
            return Ok(Err(json!("invalid_manifest")));
        }
        if total > limits.max_child_bytes
            || total
                .checked_add(*charged)
                .is_none_or(|n| n > limits.max_total_bytes)
        {
            return Ok(Err(json!("child_byte_limit")));
        }
        *charged += total;
        if let Payload::Capture(data) = &self.payload {
            return Ok(self.checked(data.clone()));
        }
        let mut bytes = Vec::new();
        for p in &self.parts {
            if !p.present {
                return Ok(Err(json!("missing_archive_member")));
            }
            if p.total != total || p.start > total {
                return Ok(Err(json!("inconsistent_extent")));
            }
            if p.start > bytes.len() {
                return Ok(Err(gap(bytes.len(), p.start)));
            }
            let input = member(dir, &p.digest, "bin")?;
            if input.len() > total - p.start {
                return Ok(Err(json!("invalid_extent")));
            }
            let overlap = (bytes.len() - p.start).min(input.len());
            let (prefix, suffix) = input.split_at(overlap);
            if bytes.get(p.start..p.start + overlap) != Some(prefix) {
                return Ok(Err(json!("conflicting_parts")));
            }
            bytes.try_reserve(suffix.len())?;
            bytes.extend_from_slice(suffix);
        }
        if bytes.len() < total {
            return Ok(Err(gap(bytes.len(), total)));
        }
        Ok(self.checked(bytes))
    }

    fn checked(&self, bytes: Vec<u8>) -> std::result::Result<Vec<u8>, Value> {
        if sha256(&bytes) != self.hash {
            return Err(json!("child_digest_mismatch"));
        }
        if let Err(error) = validate(&bytes) {
            return Err(
                json!({"kind":"invalid_or_unsupported_capture","detail":error.to_string()}),
            );
        }
        Ok(bytes)
    }
}

fn gap(start: usize, end: usize) -> Value {
    json!({"kind":"missing_parts","start":start,"end_exclusive":end})
}

fn validate(bytes: &[u8]) -> std::result::Result<(), l2_pcap::Error> {
    let mut reader = l2_pcap::CaptureSource::new(bytes)?;
    while reader.next_packet_ref()?.is_some() {}
    Ok(())
}
