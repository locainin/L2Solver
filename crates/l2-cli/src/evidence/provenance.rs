//! Project only schema numbers and policy digests from bounded saved reports
use super::{Artifact, Manifest, Result, external_parent};
use crate::html_report;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
};

#[derive(Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Provenance {
    pub(super) report_schema_version: Option<u32>,
    decoder_schema_version: Option<u32>,
    policy_sha256: Option<String>,
    policy_claimed_by_report: bool,
}

#[derive(Deserialize)]
struct Projection {
    #[serde(alias = "schema_version")]
    report_schema_version: Option<u32>,
    decoder_schema_version: Option<u32>,
    policy_sha256: Option<String>,
}

impl Provenance {
    pub(super) fn project(json: Option<&[u8]>) -> Result<Self> {
        let Some(data) = json else {
            return Ok(Self::default());
        };
        // Non-JSON reports remain opaque. Reject malformed fields in JSON objects
        // instead of silently dropping a policy claim
        if data.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
            return Ok(Self::default());
        }
        let record = match serde_json::from_slice::<Projection>(data) {
            Ok(record) => record,
            Err(error) if error.is_data() => return Err(error.into()),
            Err(_) => return Ok(Self::default()),
        };
        Ok(Self {
            report_schema_version: record.report_schema_version,
            decoder_schema_version: record.decoder_schema_version,
            policy_claimed_by_report: record.policy_sha256.is_some(),
            policy_sha256: record.policy_sha256,
        })
    }
}

// Rebuild the binding from measured bytes during both creation and verification
pub(super) fn bind(items: &mut [Artifact], links: &BTreeSet<String>) -> Result<()> {
    let mut policies = BTreeMap::new();
    for link in links {
        let Some((id, source)) = link.split_once('=') else {
            continue;
        };
        if source.starts_with("policy:") {
            let policy = items
                .iter()
                .find(|item| item.id == source)
                .ok_or("missing linked policy")?;
            if policies.insert(id, policy.sha256.clone()).is_some() {
                return Err("expected at most one policy per result".into());
            }
        }
    }
    for item in items {
        let Some(record) = &mut item.provenance else {
            continue;
        };
        let digest = policies.remove(item.id.as_str());
        if record.policy_claimed_by_report && record.policy_sha256 != digest {
            return Err(format!("missing or mismatched policy link for {}", item.id).into());
        }
        record.policy_sha256 = digest;
    }
    Ok(())
}

pub(super) fn export(
    directory: &Path,
    path: &Path,
    manifest: &Manifest,
    bytes: &[u8],
    status: &str,
) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(external_parent(directory, path)?)?;
    html_report::begin(&mut file, "L2Solver evidence provenance")?;
    writeln!(file, "<p>Evidence {status}</p>")?;
    file.write_all(b"<p>Relationships are operator declarations. A matching policy digest confirms the linked bytes.</p>")?;
    write_results(&mut file, manifest)?;
    file.write_all(b"<h2>Verified manifest</h2><pre>")?;
    // Render the exact snapshot that passed verification, including legacy fields
    html_report::escaped(&mut file, std::str::from_utf8(bytes)?)?;
    file.write_all(b"</pre>")?;
    html_report::end(&mut file)?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn schema(version: Option<u32>) -> String {
    version.map_or_else(|| "unknown".into(), |n| n.to_string())
}

fn write_results(file: &mut impl Write, manifest: &Manifest) -> Result<()> {
    for item in &manifest.artifacts {
        let Some(record) = &item.provenance else {
            continue;
        };
        // IDs are canonical and digests were matched against measured bytes
        writeln!(
            file,
            "<h2>{}</h2><p>Report schema {} · Decoder schema {}</p>",
            item.id,
            schema(record.report_schema_version),
            schema(record.decoder_schema_version)
        )?;
        if let Some(digest) = &record.policy_sha256 {
            let origin = if record.policy_claimed_by_report {
                "matched report claim"
            } else {
                "operator link only"
            };
            writeln!(file, "<p>Policy SHA-256 ({origin})</p><pre>{digest}</pre>")?;
        }
    }
    Ok(())
}
