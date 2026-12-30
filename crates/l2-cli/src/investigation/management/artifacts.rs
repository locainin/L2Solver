//! Digest-only export keeps member paths out of destination selection

use super::{Result, collection_search, collections};
use crate::{export::workspace_files::destination, input::HashingReader, input::regular_no_follow};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::Path,
};

pub(super) fn export(
    dir: &Path,
    digest: &str,
    output: &Path,
    out: &mut impl Write,
) -> Result<bool> {
    let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
    if !collections::valid_digest(digest) {
        return Err("expected a lowercase SHA-256 digest".into());
    }
    if destination(output)?.starts_with(dir.canonicalize()?) {
        return Err("choose an export path outside the investigation".into());
    }
    // Accept only objects named in a checked receipt or a child capture in the sealed tree
    let mut selected = None;
    collection_search::walk(dir, |path, expected| {
        if selected.is_some() {
            return Ok(());
        }
        if expected
            .and_then(|c| c.get("directory"))
            .and_then(serde_json::Value::as_str)
            == Some(digest)
        {
            selected = Some(dir.join(format!("{digest}.pcap")));
            return Ok(());
        }
        collection_search::visit(path, expected, |_, row| {
            let detail = row.get("detail").unwrap_or(&row);
            if detail.get("sha256").and_then(serde_json::Value::as_str) == Some(digest)
                && let Some(ext) = collection_search::artifact_extension(&row)
            {
                selected = Some(path.join(format!("{digest}.{ext}")));
            }
            Ok(())
        })?;
        Ok(())
    })?;
    let file = selected.ok_or("digest has no retained artifact")?;
    let input = regular_no_follow(&file)?;
    let length = crate::publish::create(output, |dest| {
        const MAX: u64 = 256 << 20;
        let mut hash = Sha256::new();
        let mut bytes = 0;
        // Probe one byte past the limit. Failed copies stay in private staging
        let mut reader = HashingReader {
            inner: input.take(MAX + 1),
            hash: &mut hash,
            length: &mut bytes,
        };
        io::copy(&mut reader, dest)?;
        if bytes > MAX {
            return Err(io::Error::other("artifact exceeds export limit"));
        }
        if l2_core::hex::encode_hex(&hash.finalize()) != digest {
            return Err(io::Error::other("artifact digest mismatch"));
        }
        Ok(bytes)
    })?;
    writeln!(
        out,
        "{}",
        json!({"sha256":digest,"bytes":length,"source":file,"output":output})
    )?;
    Ok(true)
}
