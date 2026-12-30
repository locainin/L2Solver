//! Group structurally recognized ZIP payloads without dropping any prefixed observations

use super::{super::artifact_collection::ArtifactProvenance, summary_text};
use crate::workbench::artifact_export::ZipIntegrity;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

#[derive(Default)]
pub(super) struct Groups(BTreeMap<String, BTreeMap<String, Origin>>);

struct Origin {
    check: ZipIntegrity,
    kinds: BTreeSet<String>,
}

impl Groups {
    pub(super) fn observe(
        &mut self,
        file: &str,
        provenance: &ArtifactProvenance,
    ) -> serde_json::Result<()> {
        let Some(details) = provenance
            .selection
            .as_ref()
            .and_then(|s| s.get("zip_integrity"))
        else {
            return Ok(());
        };
        let check: ZipIntegrity = serde_json::from_value(details.clone())?;
        let origin = self
            .0
            .entry(check.payload_sha256.clone())
            .or_default()
            .entry(file.to_owned())
            .or_insert_with(|| Origin {
                check,
                kinds: BTreeSet::new(),
            });
        if let Some(node) = &provenance.node {
            origin.kinds.insert(summary_text(&node.kind));
        }
        Ok(())
    }

    pub(super) fn write_warning(&self, output: &mut impl Write) -> io::Result<()> {
        // Report each payload once regardless of how many prefixes were retained
        let incomplete = self
            .0
            .values()
            .filter(|files| {
                files
                    .values()
                    .any(|origin| origin.check.failed != 0 || origin.check.unchecked != 0)
            })
            .count();
        if incomplete != 0 {
            writeln!(
                output,
                "WARNING: {incomplete} ZIP payload group(s) have failed or unchecked members. See ZIP payload groups for CRC and origin details."
            )?;
        }
        Ok(())
    }

    pub(super) fn write(self, output: &mut impl Write) -> io::Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        writeln!(
            output,
            "ZIP payload groups: {} (container recognition alone does not verify members)",
            self.0.len()
        )?;
        for (digest, files) in self.0 {
            writeln!(output, "  ZIP payload SHA-256 {digest}")?;
            for (file, origin) in files {
                let check = origin.check;
                let kinds = origin.kinds.into_iter().collect::<Vec<_>>().join(", ");
                let warning = if check.failed + check.unchecked > 0 {
                    "WARNING: "
                } else {
                    ""
                };
                writeln!(
                    output,
                    "    {file} (prefix {} bytes, {kinds}) {warning}{} verified, {} failed ({} CRC mismatch), {} unchecked",
                    check.prefix_bytes,
                    check.verified,
                    check.failed,
                    check.crc_mismatches,
                    check.unchecked
                )?;
            }
        }
        Ok(())
    }
}
