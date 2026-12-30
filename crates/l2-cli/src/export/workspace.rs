//! Explicit job ownership and plan pinning, independent of shared cache policy

pub mod files;

use crate::{
    arguments::{ExportOptions, RecoveryProfile},
    result_directory::ResultIdentity,
};
use l2_workbench::job::{Counter, Job};
use serde::{Deserialize, Serialize};
use std::{
    cell::OnceCell,
    error::Error,
    fs::File,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PLAN: &str = "plan.json";
const STATUS: &str = "status.json";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u32,
    capture: PathBuf,
    output: PathBuf,
    profile: RecoveryProfile,
    memory: u64,
    stage_limit: u64,
    require_tshark: bool,
    identity: ResultIdentity,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    plan: Plan,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    generation: u64,
    state: State,
    reused_stages: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publication: Option<Publication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_publication: Option<Publication>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    complete: bool,
    manifest_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Running,
    Published,
    Interrupted,
    Failed,
}

pub struct Workspace {
    root: PathBuf,
    directory: OnceCell<File>,
    generation: u64,
    previous: Option<ResultIdentity>,
    publication: Option<Publication>,
    staged: OnceCell<Publication>,
}

impl Status {
    fn reconcile(self, output: &Path) -> Result<Option<Publication>> {
        if self.generation == 0
            || matches!(self.state, State::Published)
                && (self.publication.is_none() || self.staged_publication.is_some())
        {
            return Err("invalid workspace publication status".into());
        }
        // The last durable write can precede or follow the atomic directory rename
        if (self.publication.is_some() || self.staged_publication.is_some())
            && output.try_exists()?
        {
            let digest = files::manifest_digest(output)?;
            return [self.staged_publication, self.publication]
                .into_iter()
                .flatten()
                .find(|pin| pin.manifest_sha256 == digest)
                .map(Some)
                .ok_or_else(|| "workspace manifest digest changed".into());
        }
        Ok(self.publication)
    }
}

impl Workspace {
    // A fresh job has no public plan while the input is still being hashed
    pub(crate) fn resume_path(&self) -> Option<&Path> {
        files::verify_directory(&self.root, self.directory.get()?).ok()?;
        Some(&self.root)
    }

    pub(crate) fn prepare(options: &mut ExportOptions) -> Result<Option<Self>> {
        let workspace = if options.resume {
            Self::resume(options)?
        } else if let Some(root) = &options.workspace {
            let root = files::destination(root)?;
            let output = files::destination(&super::run::destination(options)?)?;
            if options.capture == Path::new("-") {
                return Err("a recovery workspace requires a regular capture file".into());
            }
            crate::input::regular_no_follow(&options.capture)?;
            options.capture = options.capture.canonicalize()?;
            options.output = Some(output.clone());
            files::check_paths(&root, &options.capture, &output)?;
            // Decide the destination before hashing, but expose it only with a
            // resumable plan. The final rename also checks for a racing creator
            crate::publish::check_new_directory_destination(&root).map_err(|error| {
                format!("cannot create new workspace {}: {error}", root.display())
            })?;
            Self {
                root,
                directory: OnceCell::new(),
                generation: 1,
                previous: None,
                publication: None,
                staged: OnceCell::new(),
            }
        } else {
            return Ok(None);
        };
        // The pipeline uses only the dedicated job store in this mode. The
        // shared cache is never opened, even if --no-cache was not supplied
        options.workspace = Some(workspace.root.clone());
        options.recovery.no_cache = false;
        options.recovery.strict_cache = true;
        Ok(Some(workspace))
    }

    fn resume(options: &mut ExportOptions) -> Result<Self> {
        let root = files::destination(&options.capture)?;
        let directory = files::lock(&root)?;
        let Receipt { plan, sha256 } = files::read(&root.join(PLAN))?;
        if plan.version != VERSION || l2_workbench::sha256(&serde_json::to_vec(&plan)?) != sha256 {
            return Err("workspace plan has changed or is incompatible".into());
        }
        files::check_paths(&root, &plan.capture, &plan.output)?;
        let status = root.join(STATUS);
        let (generation, publication) = if status.try_exists()? {
            let previous: Status = files::read(&status)?;
            let generation = previous
                .generation
                .checked_add(1)
                .ok_or("workspace generation exhausted")?;
            let publication = previous.reconcile(&plan.output)?;
            (generation, publication)
        } else {
            // A crash can occur just after the plan is durably installed
            (1, None)
        };
        options.capture = plan.capture;
        options.output = Some(plan.output);
        options.require_tshark = plan.require_tshark;
        options.recovery.profile = plan.profile;
        options.recovery.memory_limit = plan.memory;
        options.recovery.cache_max_bytes = plan.stage_limit;
        Ok(Self {
            root,
            directory: OnceCell::from(directory),
            generation,
            previous: Some(plan.identity),
            publication,
            staged: OnceCell::new(),
        })
    }

    pub(super) fn begin(&self, options: &ExportOptions, identity: &ResultIdentity) -> Result<()> {
        if let Some(expected) = &self.previous {
            if expected.source != identity.source {
                return Err("workspace source digest changed".into());
            }
            if identity != expected {
                return Err("workspace analysis plan or tool version changed".into());
            }
        } else {
            let plan = Plan {
                version: VERSION,
                capture: options.capture.clone(),
                output: super::run::destination(options)?,
                profile: options.recovery.profile,
                memory: options.recovery.memory_limit,
                stage_limit: options.recovery.cache_max_bytes,
                require_tshark: options.require_tshark,
                identity: identity.clone(),
            };
            let sha256 = l2_workbench::sha256(&serde_json::to_vec(&plan)?);
            // Sync the plan and directory before the no-replace rename. Keep
            // the staging lock across the rename so a concurrent resume cannot
            // start a second generation before this writer records its status
            let directory = crate::publish::create_directory(&self.root, |staging| {
                let lock = files::lock(&staging.canonicalize()?)?;
                let mut file = File::create_new(staging.join(PLAN))?;
                serde_json::to_writer(&mut file, &Receipt { plan, sha256 })?;
                Ok(lock)
            })?;
            self.directory
                .set(directory)
                .map_err(|_| "workspace already initialized")?;
        }
        self.status(State::Running, 0, None)
    }

    // Pin the final receipt before allowing the directory rename. The old pin
    // remains authoritative if publication fails or the machine stops earlier
    pub(super) fn stage(&self, path: &Path, complete: bool) -> Result<()> {
        let publication = Publication {
            complete,
            manifest_sha256: files::manifest_digest(path)?,
        };
        self.staged
            .set(publication)
            .map_err(|_| "workspace publication already staged")?;
        self.status(State::Running, 0, None)
    }

    pub(super) fn finish(
        &self,
        job: &Job,
        options: &ExportOptions,
        result: &Result<bool>,
    ) -> Result<()> {
        let (state, publication) = match result {
            Ok(complete) => {
                let manifest_sha256 = files::manifest_digest(&super::run::destination(options)?)?;
                let expected = self.staged.get().or(self.publication.as_ref());
                if expected.is_some_and(|pin| pin.manifest_sha256 != manifest_sha256) {
                    return Err("workspace manifest digest changed during publication".into());
                }
                (
                    State::Published,
                    Some(Publication {
                        complete: *complete,
                        manifest_sha256,
                    }),
                )
            }
            Err(_) if job.is_cancelled() => (State::Interrupted, None),
            Err(_) => (State::Failed, None),
        };
        let hits = job
            .progress_snapshot()?
            .counters
            .get(&Counter::CacheHits)
            .copied()
            .unwrap_or_default();
        self.status(state, hits, publication)
    }

    fn status(
        &self,
        state: State,
        reused_stages: u64,
        publication: Option<Publication>,
    ) -> Result<()> {
        let directory = self
            .directory
            .get()
            .ok_or("workspace has no committed plan")?;
        files::verify_directory(&self.root, directory)?;
        let status = Status {
            generation: self.generation,
            state,
            reused_stages,
            staged_publication: if publication.is_some() {
                None
            } else {
                self.staged.get().cloned()
            },
            publication: publication.or_else(|| self.publication.clone()),
        };
        let mut temporary = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut temporary, &status)?;
        temporary.as_file().sync_all()?;
        temporary.persist(self.root.join(STATUS))?;
        directory.sync_all()?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/export/workspace/initial.rs"]
mod initial;
