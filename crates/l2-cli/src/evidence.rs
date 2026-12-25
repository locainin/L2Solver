//! Integrity covers exact saved bytes. Relationships are operator declarations
//! and an unsigned manifest cannot authenticate its author
mod provenance;
mod signature;
use provenance::Provenance;

use crate::{
    arguments::{
        EvidenceArgs,
        evidence::{EvidenceCommand, Inputs, MAX_BYTES},
    },
    build_info, input,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    error::Error,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const VERSION: u32 = 2;
const MAX_ARTIFACTS: usize = 256;
const MAX_LINKS: usize = 1024;
const MAX_MANIFEST: u64 = 512 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    tool: Tool,
    metadata_only: bool,
    artifacts: Vec<Artifact>,
    relationships: BTreeSet<String>,
    #[serde(rename = "manifest_sha256")]
    checksum: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    version: String,
    features: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Artifact {
    id: String,
    bytes: u64,
    sha256: String,
    schema_version: Option<u32>,
    // Omission preserves the exact signed v1 representation
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Provenance>,
}

// Project only a numeric schema when present, never report-supplied strings
#[derive(Deserialize)]
struct Schema {
    schema_version: u32,
}

const fn input_count(inputs: &Inputs) -> usize {
    inputs.reports.len() + inputs.captures.len() + inputs.policies.len() + inputs.aggregates.len()
}

fn sources(inputs: &Inputs) -> impl Iterator<Item = (String, &Path)> {
    [
        ("report", &inputs.reports),
        ("capture", &inputs.captures),
        ("policy", &inputs.policies),
        ("aggregate", &inputs.aggregates),
    ]
    .into_iter()
    .flat_map(|(role, paths)| {
        paths
            .iter()
            .enumerate()
            .map(move |(index, path)| (format!("{role}:{}", index + 1), path.as_path()))
    })
}

fn payload(directory: &Path, id: &str) -> PathBuf {
    directory.join(id.replace(':', "-"))
}

fn measure(
    id: String,
    path: &Path,
    copy: Option<&Path>,
    remaining: &mut u64,
    version: u32,
) -> Result<Artifact> {
    let mut source = input::regular_no_follow(path)?;
    let mut destination = copy
        .map(|dir| File::create_new(payload(dir, &id)))
        .transpose()?;
    let mut hash = Sha256::new();
    let start = *remaining;
    // Keep opaque captures streaming. Only retain a bounded JSON candidate
    let mut json = (!id.starts_with("capture:")).then(|| {
        let hint = source
            .metadata()
            .ok()
            .and_then(|meta| usize::try_from(meta.len()).ok())
            .filter(|&len| len <= crate::output::MAX_SURVEY_JSON_BYTES)
            .unwrap_or(0);
        Vec::with_capacity(hint)
    });
    let mut buffer = [0; 16384];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = buffer.get(..count).ok_or("invalid input read")?;
        *remaining = remaining
            .checked_sub(count as u64)
            .ok_or("evidence byte limit exceeded")?;
        hash.update(chunk);
        if let Some(file) = &mut destination {
            file.write_all(chunk)?;
        }
        if let Some(data) = &mut json {
            if data.len() + count <= crate::output::MAX_SURVEY_JSON_BYTES {
                data.extend_from_slice(chunk);
            } else {
                json = None;
            }
        }
    }
    let provenance =
        if version == VERSION && (id.starts_with("report:") || id.starts_with("aggregate:")) {
            Some(Provenance::project(json.as_deref())?)
        } else {
            None
        };
    let schema_version = provenance.as_ref().map_or_else(
        || {
            json.and_then(|data| serde_json::from_slice::<Schema>(&data).ok())
                .map(|s| s.schema_version)
        },
        |record| record.report_schema_version,
    );
    Ok(Artifact {
        id,
        bytes: start - *remaining,
        sha256: l2_core::hex::encode_hex(&hash.finalize()),
        schema_version,
        provenance,
    })
}

fn validate_links(manifest: &Manifest) -> Result<()> {
    if manifest.relationships.len() > MAX_LINKS {
        return Err("too many evidence relationships".into());
    }
    let ids: BTreeSet<_> = manifest.artifacts.iter().map(|a| a.id.as_str()).collect();
    for link in &manifest.relationships {
        let (result, source) = link.split_once('=').ok_or("expected RESULT=SOURCE")?;
        let permitted = matches!(
            (result.split(':').next(), source.split(':').next()),
            (Some("report"), Some("capture" | "policy"))
                | (Some("aggregate"), Some("report" | "policy"))
        );
        if !permitted || !ids.contains(result) || !ids.contains(source) {
            return Err("invalid evidence relationship".into());
        }
    }
    Ok(())
}

impl Manifest {
    // The checksum covers compact JSON with the checksum field empty
    fn encode(&mut self) -> Result<Vec<u8>> {
        validate_links(self)?;
        self.checksum.clear();
        self.checksum = l2_core::hex::encode_hex(&Sha256::digest(serde_json::to_vec(self)?));
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err("manifest too large".into());
        }
        Ok(bytes)
    }
}

fn create(
    directory: &Path,
    inputs: &Inputs,
    metadata_only: bool,
    immutable: bool,
    links: &[String],
    mut limit: u64,
) -> Result<()> {
    if !(1..=MAX_ARTIFACTS).contains(&input_count(inputs)) || links.len() > MAX_LINKS {
        return Err("expected 1–256 artifacts and at most 1024 links".into());
    }
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = builder.tempdir_in(directory.parent().ok_or("expected a new directory name")?)?;
    let target = stage.path();
    let mut artifacts = sources(inputs)
        .map(|(id, path)| {
            measure(
                id,
                path,
                (!metadata_only).then_some(target),
                &mut limit,
                VERSION,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let relationships = links.iter().cloned().collect();
    provenance::bind(&mut artifacts, &relationships)?;
    let mut manifest = Manifest {
        schema_version: VERSION,
        tool: Tool {
            name: "l2solver".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            features: build_info::features()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
        metadata_only,
        artifacts,
        relationships,
        checksum: String::new(),
    };
    let bytes = manifest.encode()?;
    File::create_new(target.join("manifest.json"))?.write_all(&bytes)?;
    publish(stage, directory, immutable)
}

// Publish only complete bundles and never replace even an empty directory
#[cfg(target_os = "linux")]
fn publish(stage: tempfile::TempDir, directory: &Path, immutable: bool) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::PermissionsExt;
    let target = stage.path();
    if immutable {
        for entry in fs::read_dir(target)? {
            fs::set_permissions(entry?.path(), fs::Permissions::from_mode(0o400))?;
        }
        fs::set_permissions(target, fs::Permissions::from_mode(0o500))?;
    }
    if let Err(error) = renameat_with(CWD, target, CWD, directory, RenameFlags::NOREPLACE) {
        // TempDir needs write access to remove its unpublished contents
        if immutable {
            fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
        }
        return Err(error.into());
    }
    let _ = stage.keep();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn publish(stage: tempfile::TempDir, directory: &Path, immutable: bool) -> Result<()> {
    let target = stage.path();
    if immutable {
        return Err("read-only publication requires Linux".into());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)?;
    // Hard links fail on collisions. Publish the completion marker last
    for entry in fs::read_dir(target)? {
        let entry = entry?;
        if entry.file_name() != "manifest.json" {
            fs::hard_link(entry.path(), directory.join(entry.file_name()))?;
        }
    }
    fs::hard_link(
        target.join("manifest.json"),
        directory.join("manifest.json"),
    )?;
    Ok(())
}

// Only canonical role IDs can ever become bundle paths
fn validate_ids(items: &[Artifact]) -> Result<()> {
    let mut rest = items;
    for role in ["report", "capture", "policy", "aggregate"] {
        let mut index = 1;
        while let Some((item, tail)) = rest.split_first() {
            if item.id != format!("{role}:{index}") {
                break;
            }
            rest = tail;
            index += 1;
        }
    }
    if !rest.is_empty() {
        return Err("invalid artifact ID or order".into());
    }
    Ok(())
}

fn read_manifest(directory: &Path) -> Result<(Manifest, Vec<u8>)> {
    if !directory.symlink_metadata()?.is_dir() {
        return Err("expected evidence directory".into());
    }
    let mut bytes = Vec::new();
    input::regular_no_follow(&directory.join("manifest.json"))?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err("manifest too large".into());
    }
    let mut manifest: Manifest = serde_json::from_slice(&bytes)?;
    if !matches!(manifest.schema_version, 1 | VERSION)
        || manifest.tool.name != "l2solver"
        || !(1..=MAX_ARTIFACTS).contains(&manifest.artifacts.len())
    {
        return Err("unsupported evidence manifest".into());
    }
    if manifest.encode()? != bytes {
        return Err("manifest checksum or encoding mismatch".into());
    }
    validate_ids(&manifest.artifacts)?;
    Ok((manifest, bytes))
}

fn verify(directory: &Path, inputs: &Inputs) -> Result<(Manifest, Vec<u8>)> {
    let (manifest, bytes) = read_manifest(directory)?;
    let count = manifest.artifacts.len();
    let mut originals = sources(inputs);
    let external = if manifest.metadata_only { count } else { 0 };
    if input_count(inputs) != external {
        return Err("provide exactly the original inputs for metadata-only bundles and none for full bundles".into());
    }
    // Every expected file is opened below, so a count also detects extras
    let expected = 1 + count - external;
    let entries = fs::read_dir(directory)?
        .take(expected + 1)
        .try_fold(0, |n, entry| entry.map(|_| n + 1))?;
    if entries != expected {
        return Err("unexpected or missing evidence files".into());
    }
    let mut limit = MAX_BYTES;
    let mut measured = Vec::with_capacity(count);
    for item in &manifest.artifacts {
        let path = payload(directory, &item.id);
        let (id, file) = originals.next().unwrap_or_else(|| (item.id.clone(), &path));
        measured.push(measure(
            id,
            file,
            None,
            &mut limit,
            manifest.schema_version,
        )?);
    }
    if manifest.schema_version == VERSION {
        provenance::bind(&mut measured, &manifest.relationships)?;
    }
    for (actual, item) in measured.iter().zip(&manifest.artifacts) {
        if actual != item {
            return Err(format!("evidence mismatch for {}", item.id).into());
        }
    }
    Ok((manifest, bytes))
}

pub fn run(options: &EvidenceArgs, output: &mut impl Write) -> Result<()> {
    let status = match &options.command {
        EvidenceCommand::Create {
            directory,
            inputs,
            metadata_only,
            immutable,
            links,
            max_bytes,
        } => {
            create(
                directory,
                inputs,
                *metadata_only,
                *immutable,
                links,
                *max_bytes,
            )?;
            "created"
        }
        EvidenceCommand::Verify {
            directory,
            inputs,
            signature,
            public_key,
            html,
        } => {
            let (manifest, bytes) = verify(directory, inputs)?;
            let status = match (signature, public_key) {
                (Some(file), Some(key)) => {
                    signature::verify(&bytes, key, file)?;
                    "verified (signature checked)"
                }
                (None, None) => "verified (integrity only, no signature checked)",
                _ => return Err("both signature and public key required".into()),
            };
            if let Some(path) = html {
                provenance::export(directory, path, &manifest, &bytes, status)?;
            }
            status
        }
        EvidenceCommand::Sign {
            directory,
            inputs,
            private_key,
            signature,
        } => {
            let (_, bytes) = verify(directory, inputs)?;
            signature::sign(directory, &bytes, private_key, signature)?;
            "signed"
        }
    };
    writeln!(output, "evidence {status}")?;
    Ok(())
}

fn external_parent<'a>(directory: &Path, output: &'a Path) -> Result<&'a Path> {
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.canonicalize()? == directory.canonicalize()? {
        return Err("detached output must be outside the bundle".into());
    }
    Ok(parent)
}
