//! Bounded dependency scheduling for offline evidence collection

mod actions;
mod files;
mod plan;

use crate::{
    html_report,
    outcome::{AssessmentOutcome, RunOutcome},
};
use files::Receipt;
use plan::{Failure, Plan, Step};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    error::Error,
    io::Write,
    path::{Path, PathBuf},
    thread,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Context<'a> {
    plan: &'a Plan,
    digest: &'a str,
    base: &'a Path,
    stage: &'a Path,
    check: bool,
}

#[derive(Clone, Copy)]
struct Job<'a> {
    run: &'a Context<'a>,
    step: &'a Step,
}

impl Job<'_> {
    fn resolve(&self, name: &str) -> PathBuf {
        // Check mode keeps intermediate reports private for downstream validation
        if self.run.check && self.run.plan.steps.iter().any(|step| step.output == name) {
            self.run.stage.join(name)
        } else {
            self.run.base.join(name)
        }
    }
}

#[derive(Serialize)]
struct Entry<'a> {
    id: &'a str,
    description: Option<&'a str>,
    depends_on: &'a [String],
    output: &'a str,
    status: &'static str,
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
struct Manifest<'a> {
    version: u8,
    outcome: &'static str,
    name: &'a str,
    description: Option<&'a str>,
    plan_sha256: &'a str,
    steps: Vec<Entry<'a>>,
}

impl Manifest<'_> {
    fn html(&self) -> Result<Vec<u8>> {
        let mut html = Vec::new();
        html_report::begin(&mut html, self.name)?;
        html_report::escaped(&mut html, self.description.unwrap_or_default())?;
        write!(html, "<p>Overall result: {}</p><ol>", self.outcome)?;
        for step in &self.steps {
            html.write_all(b"<li><strong>")?;
            html_report::escaped(&mut html, step.id)?;
            write!(html, "</strong> {} ", step.status)?;
            html_report::escaped(&mut html, step.output)?;
            html.write_all(b"<br>")?;
            html_report::escaped(&mut html, step.description.unwrap_or_default())?;
            if let Some(receipt) = &step.receipt {
                write!(
                    html,
                    "<pre>complete={} findings={} SHA-256 {}</pre>",
                    receipt.complete, receipt.failed_findings, receipt.sha256
                )?;
            }
            html.write_all(b"</li>")?;
        }
        html.write_all(b"</ol>")?;
        html_report::end(&mut html)?;
        Ok(html)
    }

    fn publish(&self, plan: &Plan, base: &Path) -> Result<()> {
        if let Some(name) = &plan.summary {
            files::publish_bytes(&base.join(name), &self.html()?, plan.resume)?;
        }
        if let Some(name) = &plan.manifest {
            files::publish_bytes(
                &base.join(name),
                &serde_json::to_vec_pretty(self)?,
                plan.resume,
            )?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Progress<'a> {
    blocked: BTreeSet<&'a str>,
    stopped: bool,
    errors: Vec<String>,
    steps: Vec<Entry<'a>>,
}

impl<'a> Progress<'a> {
    fn ready(&self, step: &Step) -> bool {
        !self.stopped
            && !step
                .depends_on
                .iter()
                .any(|id| self.blocked.contains(id.as_str()))
    }

    fn record(
        &mut self,
        step: &'a Step,
        plan: &Plan,
        result: Option<std::result::Result<(Receipt, bool), String>>,
        check: bool,
        output: &mut impl Write,
    ) -> Result<Entry<'a>> {
        let (status, receipt) = match result {
            Some(Ok((receipt, reused))) => {
                let action = if check {
                    "checked"
                } else if reused {
                    "reused"
                } else {
                    "published"
                };
                writeln!(output, "{action} {}", step.output)?;
                ("completed", Some(receipt))
            }
            Some(Err(error)) => {
                self.errors.push(format!("step {}: {error}", step.id));
                self.stopped |= step.on_failure.unwrap_or(plan.on_failure) == Failure::Stop;
                ("failed", None)
            }
            None => ("blocked", None),
        };
        if receipt.is_none() {
            self.blocked.insert(&step.id);
        }
        Ok(Entry {
            id: &step.id,
            description: step.description.as_deref(),
            depends_on: &step.depends_on,
            output: &step.output,
            status,
            receipt,
        })
    }

    fn outcome(&self, fail_on_findings: bool) -> RunOutcome {
        let mut total = AssessmentOutcome {
            complete: true,
            failed_findings: false,
        };
        for receipt in self.steps.iter().filter_map(|s| s.receipt.as_ref()) {
            total.complete &= receipt.complete;
            total.failed_findings |= receipt.failed_findings;
        }
        total.process_outcome(fail_on_findings)
    }

    fn execute(
        &mut self,
        batches: Vec<Vec<&'a Step>>,
        run: &'a Context<'a>,
        output: &mut impl Write,
    ) -> Result<()> {
        let mut input_left = run.plan.limits.max_total_input_bytes;
        let mut output_left = run.plan.limits.max_total_output_bytes;
        for batch in batches {
            // Join in plan order so scheduling never changes diagnostics or the manifest
            thread::scope(|scope| -> Result<()> {
                let mut workers = Vec::new();
                for step in batch {
                    let job = Job { run, step };
                    let worker = if self.ready(step) {
                        let admission = job
                            .charge_inputs(&mut input_left)
                            .map_err(|e| e.to_string());
                        Some(thread::Builder::new().spawn_scoped(scope, move || {
                            admission?;
                            job.execute().map_err(|e| e.to_string())
                        })?)
                    } else {
                        None
                    };
                    workers.push((job, worker));
                }
                for (job, worker) in workers {
                    let result = worker.map(|w| {
                        let (receipt, reused) =
                            w.join().unwrap_or_else(|_| Err("worker panicked".into()))?;
                        job.finish(receipt, reused, &mut output_left)
                            .map_err(|e| e.to_string())
                    });
                    let entry = self.record(job.step, run.plan, result, run.check, output)?;
                    self.steps.push(entry);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Schedule<'a> {
    #[serde(flatten)]
    plan: &'a Plan,
    plan_sha256: &'a str,
    batches: &'a [Vec<&'a Step>],
}

/// Validate the whole graph before executing a single bounded batch
///
/// # Errors
/// Returns configuration, analysis, verification or publication errors
pub fn run(path: &Path, check: bool, output: &mut impl Write) -> Result<RunOutcome> {
    let (plan, digest) = Plan::read(path)?;
    let base = path.parent().ok_or("missing playbook directory")?;
    let batches = plan.batches()?;
    plan.preflight(base)?;
    if check {
        for (index, batch) in batches.iter().enumerate() {
            for step in batch {
                writeln!(output, "batch {} {} -> {}", index + 1, step.id, step.output)?;
            }
        }
    } else if let Some(name) = &plan.schedule {
        let schedule = Schedule {
            plan: &plan,
            plan_sha256: &digest,
            batches: &batches,
        };
        files::publish_bytes(
            &base.join(name),
            &serde_json::to_vec_pretty(&schedule)?,
            plan.resume,
        )?;
    }
    let stage = tempfile::tempdir()?;

    let mut progress = Progress::default();
    let context = Context {
        plan: &plan,
        digest: &digest,
        base,
        stage: stage.path(),
        check,
    };
    progress.execute(batches, &context, output)?;
    let outcome = progress.outcome(plan.fail_on_findings);
    let manifest = Manifest {
        version: 1,
        name: plan.name.as_deref().unwrap_or("Offline playbook"),
        description: plan.description.as_deref(),
        plan_sha256: &digest,
        outcome: if progress.errors.is_empty() {
            match outcome {
                RunOutcome::Completed => "completed",
                RunOutcome::Incomplete => "incomplete",
                RunOutcome::Findings => "findings",
                #[cfg(any(feature = "workbench", feature = "live"))]
                RunOutcome::Interrupted => "interrupted",
            }
        } else {
            "failed"
        },
        steps: progress.steps,
    };
    // Resumable failures keep per-step receipts and reserve final summaries for success
    if !check && (progress.errors.is_empty() || !plan.resume) {
        manifest.publish(&plan, base)?;
    }
    if !progress.errors.is_empty() {
        return Err(progress.errors.join("\n").into());
    }
    Ok(if check {
        RunOutcome::Completed
    } else {
        outcome
    })
}
