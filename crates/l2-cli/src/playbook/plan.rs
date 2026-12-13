//! Validate all names and schedule independent steps before opening any output

use super::{Result, files};
use crate::{arguments::valid_source_label, input, output::MAX_SURVEY_JSON_BYTES, safe_filename};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    num::NonZeroU64,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    version: u8,
    pub name: Option<String>,
    pub description: Option<String>,
    #[serde(rename = "plan_output")]
    pub schedule: Option<String>,
    pub summary: Option<String>,
    pub manifest: Option<String>,
    #[serde(default)]
    pub resume: bool,
    #[serde(default)]
    pub fail_on_findings: bool,
    #[serde(default)]
    pub on_failure: Failure,
    #[serde(default)]
    pub limits: Limits,
    #[serde(skip_serializing)]
    pub steps: Vec<Step>,
}

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Failure {
    #[default]
    Stop,
    Continue,
}

#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Limits {
    #[serde(rename = "max_parallel")]
    pub parallel: usize,
    pub max_total_input_bytes: u64,
    pub max_total_output_bytes: u64,
    #[serde(rename = "max_input_bytes")]
    pub input_bytes: u64,
    #[serde(rename = "max_output_bytes")]
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            parallel: 1,
            // At most 16 steps with 16 sensor inputs each
            max_total_input_bytes: 256 << 40,
            max_total_output_bytes: 16 * MAX_SURVEY_JSON_BYTES as u64,
            input_bytes: 1 << 40,
            output_bytes: MAX_SURVEY_JSON_BYTES,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StepLimits {
    pub max_input_bytes: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

// Only omitted IDs receive an ordinal, explicit IDs must be usable by dependencies
fn step_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !valid_source_label(&id) {
        return Err(serde::de::Error::custom("invalid playbook step id"));
    }
    Ok(id)
}

#[derive(Serialize, Deserialize)]
pub(super) struct Step {
    #[serde(default, deserialize_with = "step_id")]
    pub id: String,
    pub description: Option<String>,
    pub output: String,
    #[serde(default)]
    pub limits: StepLimits,
    pub on_failure: Option<Failure>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Serialize, Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub(super) enum Profile {
    #[default]
    Opportunistic,
    Standard,
    Full,
}

fn default_window() -> NonZeroU64 {
    NonZeroU64::new(1000).unwrap_or(NonZeroU64::MIN)
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Action {
    Wired {
        capture: String,
        policy: Option<String>,
        #[serde(default)]
        profile: Profile,
    },
    Wifi {
        capture: String,
        policy: Option<String>,
    },
    Inspect {
        capture: String,
    },
    History {
        capture: String,
        #[serde(default = "default_window")]
        window_ms: NonZeroU64,
    },
    AirHistory {
        capture: String,
        #[serde(default = "default_window")]
        window_ms: NonZeroU64,
    },
    Controls {
        file: String,
        previous: Option<String>,
    },
    Fields {
        capture: String,
        packet: u32,
        compare: Option<u32>,
        compare_capture: Option<String>,
        #[serde(default)]
        also: Vec<u32>,
        #[serde(default)]
        fields: Vec<String>,
    },
    BaselineCreate {
        capture: String,
    },
    BaselineCompare {
        capture: String,
        baseline: String,
    },
    ReportValidate {
        report: String,
    },
    Aggregate {
        sensors: BTreeMap<String, String>,
    },
}

impl Action {
    pub fn inputs(&self) -> Vec<&String> {
        match self {
            Self::Wired {
                capture, policy, ..
            }
            | Self::Wifi { capture, policy } => std::iter::once(capture).chain(policy).collect(),
            Self::Fields {
                capture,
                compare_capture,
                ..
            } => std::iter::once(capture).chain(compare_capture).collect(),
            Self::Controls { file, previous } => std::iter::once(file).chain(previous).collect(),
            Self::History { capture, .. }
            | Self::AirHistory { capture, .. }
            | Self::Inspect { capture }
            | Self::BaselineCreate { capture } => vec![capture],
            Self::BaselineCompare { capture, baseline } => vec![capture, baseline],
            Self::ReportValidate { report } => vec![report],
            Self::Aggregate { sensors } => sensors.values().collect(),
        }
    }

    fn validate(&self, output: &str) -> Result<()> {
        let extensions: &[&str] = match self {
            Self::Wired { .. } | Self::Wifi { .. } => &["json", "html"],
            Self::AirHistory { .. } | Self::Inspect { .. } | Self::BaselineCompare { .. } => {
                &["txt"]
            }
            Self::Fields {
                packet,
                compare,
                compare_capture,
                also,
                fields,
                ..
            } => {
                if compare_capture.is_some() && compare.is_none() {
                    return Err("compare_capture requires compare".into());
                }
                if also.len() > 63 || fields.len() > 128 || fields.iter().any(String::is_empty) {
                    return Err("invalid fields selection".into());
                }
                let mut selected = BTreeSet::from([packet]);
                if also.iter().any(|n| !selected.insert(n)) {
                    return Err("duplicate record selection".into());
                }
                if std::iter::once(packet)
                    .chain(also)
                    .chain(compare)
                    .any(|n| !(1..=l2_pcap::MAX_RECORD_COUNT).contains(n))
                {
                    return Err("invalid packet index".into());
                }
                &["json", "txt", "html"]
            }
            Self::Controls { .. } => &["json", "txt", "html"],
            Self::Aggregate { sensors } => {
                if !(2..=16).contains(&sensors.len())
                    || sensors.keys().any(|s| !valid_source_label(s))
                {
                    return Err("expected 2 to 16 valid sensor labels".into());
                }
                &["json"]
            }
            Self::History { .. } | Self::BaselineCreate { .. } | Self::ReportValidate { .. } => {
                &["json"]
            }
        };
        extension(output, extensions)
    }
}

fn extension(name: &str, allowed: &[&str]) -> Result<()> {
    if !Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| allowed.contains(&s))
    {
        return Err(format!("invalid output extension for {name:?}, expected {allowed:?}").into());
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    // Flat names exclude traversal, schemes, drive prefixes and stdin
    if !safe_filename::is_safe_flat_file_name(name)
        || name.len() > 255
        || name.contains(':')
        || name == "-"
    {
        return Err(format!("expected a local filename, got {name:?}").into());
    }
    Ok(())
}

impl Plan {
    pub fn read(path: &Path) -> Result<(Self, String)> {
        let mut text = String::new();
        input::regular_no_follow(path)?
            .take(65537)
            .read_to_string(&mut text)?;
        if text.len() > 65536 {
            return Err("playbook exceeds 65536 bytes".into());
        }
        let mut plan: Self = toml::from_str(&text)?;
        if plan.version != 1 || !(1..=16).contains(&plan.steps.len()) {
            return Err("expected playbook version 1 with 1 to 16 steps".into());
        }
        let ceiling = Limits::default();
        if !(1..=ceiling.max_total_input_bytes).contains(&plan.limits.max_total_input_bytes)
            || !(1..=ceiling.max_total_output_bytes).contains(&plan.limits.max_total_output_bytes)
            || !(1..=4).contains(&plan.limits.parallel)
            || !(1..=ceiling.input_bytes).contains(&plan.limits.input_bytes)
            || !(1..=MAX_SURVEY_JSON_BYTES).contains(&plan.limits.output_bytes)
        {
            return Err("playbook resource limit out of range".into());
        }
        for (index, step) in plan.steps.iter_mut().enumerate() {
            step.on_failure.get_or_insert(plan.on_failure);
            let output = step
                .limits
                .max_output_bytes
                .get_or_insert(plan.limits.output_bytes);
            if !(1..=plan.limits.output_bytes).contains(output)
                || step
                    .limits
                    .max_input_bytes
                    .is_some_and(|n| !(1..=plan.limits.input_bytes).contains(&n))
            {
                return Err(format!("step {} resource limit out of range", index + 1).into());
            }
            if step.id.is_empty() {
                step.id = format!("step-{}", index + 1);
            }
        }
        Ok((plan, files::digest(text.as_bytes())))
    }

    pub fn preflight(&self, base: &Path) -> Result<()> {
        let mut names = BTreeSet::new();
        let mut reserve = |name: &str| -> Result<bool> {
            validate_name(name)?;
            if !names.insert(name.to_owned()) {
                return Err(format!("duplicate playbook output {name:?}").into());
            }
            files::destination(&base.join(name), self.resume)
        };
        for (name, ext) in [
            (&self.schedule, "json"),
            (&self.manifest, "json"),
            (&self.summary, "html"),
        ] {
            if let Some(name) = name {
                extension(name, &[ext])?;
                reserve(name)?;
            }
        }
        let mut producers = BTreeMap::new();
        for step in &self.steps {
            step.action.validate(&step.output)?;
            let exists = reserve(&step.output)?;
            if self.resume && !reserve(&step.receipt())? && exists {
                return Err(format!("missing receipt for {}", step.output).into());
            }
            producers.insert(&step.output, &step.id);
        }
        self.check_inputs(base, &names, &producers)
    }

    fn check_inputs(
        &self,
        base: &Path,
        names: &BTreeSet<String>,
        producers: &BTreeMap<&String, &String>,
    ) -> Result<()> {
        let mut remaining = self.limits.max_total_input_bytes;
        for step in &self.steps {
            let mut bytes = 0;
            for name in step.action.inputs() {
                validate_name(name)?;
                // Generated inputs require an explicit edge, even if an old file exists
                if let Some(id) = producers.get(name) {
                    if !step.depends_on.contains(id) {
                        return Err(format!("missing dependency on {id}").into());
                    }
                } else if names.contains(name) {
                    return Err("reserved playbook input".into());
                } else {
                    bytes += files::check_size(&base.join(name), self.limits.input_bytes)?;
                }
            }
            step.charge_inputs(bytes, &mut remaining)?;
        }
        Ok(())
    }

    pub fn batches(&self) -> Result<Vec<Vec<&Step>>> {
        let mut pending = Vec::new();
        let mut ids = BTreeSet::new();
        for step in &self.steps {
            let unique: BTreeSet<_> = step.depends_on.iter().collect();
            if unique.len() != step.depends_on.len() {
                return Err("duplicate step dependency".into());
            }
            if !ids.insert(&step.id) {
                return Err(format!("duplicate step id {:?}", step.id).into());
            }
            pending.push(step);
        }
        let mut done = BTreeSet::new();
        let mut batches = Vec::new();
        while !pending.is_empty() {
            // Freeze readiness for each batch and break ties in declaration order
            let batch: Vec<_> = pending
                .iter()
                .copied()
                .filter(|s| s.depends_on.iter().all(|id| done.contains(id)))
                .take(self.limits.parallel)
                .collect();
            if batch.is_empty() {
                return Err("unknown or cyclic playbook dependency".into());
            }
            done.extend(batch.iter().map(|s| &s.id));
            pending.retain(|s| !done.contains(&s.id));
            batches.push(batch);
        }
        Ok(batches)
    }
}

impl Step {
    pub fn charge_inputs(&self, bytes: u64, remaining: &mut u64) -> Result<()> {
        if self.limits.max_input_bytes.is_some_and(|max| bytes > max) {
            return Err(format!("step {} exceeds max_input_bytes", self.id).into());
        }
        *remaining = remaining
            .checked_sub(bytes)
            .ok_or("playbook exceeds max_total_input_bytes")?;
        Ok(())
    }

    pub fn receipt(&self) -> String {
        format!("{}.receipt.json", self.output)
    }
}
