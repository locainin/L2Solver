use crate::result_directory::{ResultDirectory, ResultIdentity, ResultKind, ReusedResult};
use l2_workbench::job::{Job, Phase, PhaseState, cache::SourceIdentity};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs, io,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn inspect(path: &Path, kind: ResultKind) -> TestResult<ResultDirectory> {
    ResultDirectory::inspect(path, kind, &Job::new("inspect"))
}

pub(super) struct Fixture {
    pub(super) root: TempDir,
    pub(super) input: PathBuf,
    pub(super) output: PathBuf,
    pub(super) identity: ResultIdentity,
}

impl Fixture {
    pub(super) fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let input = root.path().join("capture.pcap");
        fs::write(&input, b"capture-input")?;
        let identity = ResultIdentity {
            kind: ResultKind::Extract,
            algorithm_version: 1,
            source: SourceIdentity::sha256_file(&input)?,
            settings: json!({"flows": true, "limit": 7}),
        };
        Ok(Self {
            output: root.path().join("capture.export"),
            input,
            identity,
            root,
        })
    }

    pub(super) fn published(status: &str, bytes: &[u8]) -> TestResult<Self> {
        let fixture = Self::new()?;
        fixture.publish(status, bytes)?;
        Ok(fixture)
    }

    pub(super) fn published_complete() -> TestResult<Self> {
        Self::published("complete", b"artifact-content")
    }

    pub(super) fn inspect(&self) -> TestResult<ResultDirectory> {
        inspect(&self.output, ResultKind::Extract)
    }

    pub(super) fn reuse(&self, strict: bool) -> TestResult<Option<ReusedResult>> {
        self.inspect()?.reuse(
            &self.identity,
            Some(&self.input),
            strict,
            &Job::new("reuse"),
        )
    }

    pub(super) fn sha256_source(&self) -> TestResult<&str> {
        match &self.identity.source {
            SourceIdentity::Sha256(digest) => Ok(digest.as_str()),
            SourceIdentity::Fast(_) => Err(io::Error::other("fixture needs SHA-256").into()),
            _ => Err(io::Error::other("unsupported fixture identity").into()),
        }
    }

    pub(super) fn mutate_manifest(
        &self,
        edit: impl FnOnce(&mut Value) -> TestResult,
    ) -> TestResult {
        let mut manifest = read_manifest(&self.output)?;
        edit(&mut manifest)?;
        write_manifest(&self.output, &manifest)
    }

    pub(super) fn assert_unchanged(&self, manifest_before: &[u8], artifact: &[u8]) -> TestResult {
        assert_eq!(
            fs::read(self.output.join("manifest.json"))?,
            manifest_before
        );
        assert_eq!(fs::read(self.output.join("artifact.bin"))?, artifact);
        Ok(())
    }

    pub(super) fn publish(&self, export_status: &str, artifact_bytes: &[u8]) -> TestResult {
        let destination = self.inspect()?;
        let job = Job::new("extract");
        destination.publish(&self.identity, &job, |staging| {
            self.write_output(staging, export_status, artifact_bytes)
        })?;
        assert_eq!(
            job.snapshot()?.phase(Phase::Publication).map(|p| p.state),
            Some(PhaseState::Completed)
        );
        let manifest = read_manifest(&self.output)?;
        assert_eq!(
            json_field(&manifest, "/l2solver_result/job/current_phase")?.as_str(),
            Some("publication")
        );
        assert!(
            json_field(&manifest, "/l2solver_result/job/phases")?
                .as_array()
                .is_some_and(|phases| phases.iter().any(|p| {
                    p.get("phase").and_then(Value::as_str) == Some("publication")
                        && p.get("state").and_then(Value::as_str) == Some("in_progress")
                }))
        );
        Ok(())
    }

    pub(super) fn write_output(
        &self,
        staging: &Path,
        export_status: &str,
        artifact_bytes: &[u8],
    ) -> TestResult {
        fs::write(staging.join("artifact.bin"), artifact_bytes)?;
        fs::write(staging.join("summary.txt"), b"summary")?;
        fs::write(staging.join("evidence.jsonl"), b"")?;
        let manifest = json!({
            "schema_version": 1,
            "export_status": export_status,
            "full_source_coverage": {"source": {"source_id": format!("sha256:{}", self.sha256_source()?)}},
            "artifacts": [{"file": "artifact.bin", "byte_length": artifact_bytes.len(), "provenance": []}]
        });
        write_manifest(staging, &manifest)
    }

    pub(super) fn publish_with_gzip_evidence(&self) -> TestResult {
        self.inspect()?
            .publish(&self.identity, &Job::new("extract"), |staging| {
                self.write_gzip_output(staging, "artifact.bin", b"artifact-content", b"summary")
            })
            .map(|((), _)| ())
    }

    pub(super) fn write_gzip_output(
        &self,
        staging: &Path,
        artifact_file: &str,
        artifact_bytes: &[u8],
        summary: &[u8],
    ) -> TestResult {
        let sidecar = "evidence.jsonl.gz";
        if artifact_file != sidecar {
            fs::write(staging.join(artifact_file), artifact_bytes)?;
        }
        fs::write(staging.join("summary.txt"), summary)?;
        fs::write(staging.join(sidecar), b"gzip-sidecar")?;
        let manifest = json!({
            "schema_version": 1,
            "export_status": "complete",
            "full_source_coverage": {"source": {"source_id": format!("sha256:{}", self.sha256_source()?)}},
            "evidence": {"file": sidecar},
            "artifacts": [{"file": artifact_file, "byte_length": artifact_bytes.len(), "provenance": []}]
        });
        write_manifest(staging, &manifest)
    }
}

pub(super) fn read_manifest(directory: &Path) -> TestResult<Value> {
    Ok(serde_json::from_slice(&fs::read(
        directory.join("manifest.json"),
    )?)?)
}

pub(super) fn write_manifest(directory: &Path, manifest: &Value) -> TestResult {
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(manifest)?,
    )?;
    Ok(())
}

pub(super) fn assert_manifest_limit_error(path: &Path, kind: ResultKind) -> TestResult {
    let Err(error) = inspect(path, kind) else {
        return Err("over-limit result manifest should be rejected during parsing".into());
    };
    let msg = error.to_string();
    assert!(msg.contains("limit"), "{msg}");
    Ok(())
}

pub(super) fn assert_invalid_snapshot_error(path: &Path) -> TestResult {
    let Err(error) = inspect(path, ResultKind::Extract) else {
        return Err("invalid job phase topology should be rejected".into());
    };
    let msg = error.to_string();
    assert!(msg.contains("phase"), "{msg}");
    Ok(())
}

pub(super) fn publish_refine_result(output: &Path) -> TestResult<ResultIdentity> {
    let source_bytes = b"one refine source";
    let source_sha256 = l2_workbench::sha256(source_bytes);
    let source_id = crate::refine::refine_source_identity_sha256([(
        u64::try_from(source_bytes.len())?,
        source_sha256.as_str(),
    )])?;
    let identity = ResultIdentity {
        kind: ResultKind::Refine,
        algorithm_version: 1,
        source: SourceIdentity::from_sha256(source_id)?,
        settings: json!({"profile": "balanced"}),
    };
    inspect(output, ResultKind::Refine)?.publish(&identity, &Job::new("refine"), |staging| {
        fs::write(staging.join("summary.txt"), b"refined summary")?;
        write_manifest(
            staging,
            &json!({
                "schema_version": 1, "complete": true,
                "sources": [{"byte_length": source_bytes.len(), "sha256": source_sha256}],
                "artifacts": []
            }),
        )
    })?;
    Ok(identity)
}

pub(super) fn json_field<'a>(value: &'a Value, pointer: &str) -> TestResult<&'a Value> {
    value
        .pointer(pointer)
        .ok_or_else(|| io::Error::other(format!("missing JSON field at {pointer}")).into())
}

pub(super) fn json_field_mut<'a>(value: &'a mut Value, pointer: &str) -> TestResult<&'a mut Value> {
    value
        .pointer_mut(pointer)
        .ok_or_else(|| io::Error::other(format!("missing JSON field at {pointer}")).into())
}

pub(super) fn set_json_field(value: &mut Value, pointer: &str, replacement: Value) -> TestResult {
    *json_field_mut(value, pointer)? = replacement;
    Ok(())
}

pub(super) fn insert_json_field(
    value: &mut Value,
    pointer: &str,
    key: &str,
    replacement: Value,
) -> TestResult {
    let object = if pointer.is_empty() {
        value.as_object_mut()
    } else {
        value.pointer_mut(pointer).and_then(Value::as_object_mut)
    }
    .ok_or_else(|| io::Error::other(format!("missing JSON object at {pointer}")))?;
    let _previous = object.insert(key.to_owned(), replacement);
    Ok(())
}
