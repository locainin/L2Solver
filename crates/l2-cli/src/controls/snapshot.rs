//! Input boundary and deterministic, per-scope reconciliation

use super::policy::{Decision, Exception, Policy, Profile, Version};
use crate::{bounded_json, input};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, error::Error, path::Path};

pub(super) type Key = (String, String);
pub(super) type Snapshot = BTreeMap<Key, Entry>;

#[derive(Serialize)]
pub(super) struct Metadata {
    pub schema: &'static str,
    pub as_of: Option<u64>,
    pub lineage: Vec<Version>,
}

#[derive(Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
enum Document {
    #[serde(rename = "control-evidence-v1")]
    V1 { claims: Vec<Record> },
    #[serde(rename = "control-evidence-v2")]
    V2 {
        claims: Vec<Record>,
        as_of: u64,
        profile: String,
        profiles: Vec<Profile>,
        #[serde(default)]
        exceptions: Vec<Exception>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
enum Record {
    Declared(Fields),
    Observed(Fields),
    Verified(Fields),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    scope: String,
    control: String,
    state: String,
    source: String,
    sha256: String,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Claim {
    pub role: &'static str,
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
}

#[derive(Serialize, PartialEq, Eq)]
pub(super) struct Entry {
    pub scope: String,
    pub control: String,
    pub declared: &'static str,
    pub observed: &'static str,
    pub verified: &'static str,
    pub status: &'static str,
    pub claims: Vec<Claim>,
    pub quality: BTreeMap<&'static str, &'static str>,
    pub required: Vec<String>,
    pub missing: Vec<String>,
    pub exception: Option<Decision>,
    pub disposition: &'static str,
}

pub(super) fn read(path: &Path) -> Result<(Metadata, Snapshot), Box<dyn Error>> {
    let file = input::regular(path)?;
    // Parser errors may include rejected input values, so expose only the location
    let document: Document = bounded_json::read(file, 1_048_576).map_err(|error| {
        if let Some(json) = error.downcast_ref::<serde_json::Error>() {
            return Box::<dyn Error>::from(format!(
                "invalid control evidence at line {}, column {}",
                json.line(),
                json.column()
            ));
        }
        error
    })?;
    let (claims, as_of, mut policy) = match document {
        // Legacy claims enter the same pipeline without inferred requirements
        Document::V1 { claims } => (claims, None, Policy::default()),
        Document::V2 {
            claims,
            as_of,
            profile,
            profiles,
            exceptions,
        } => (
            claims,
            Some(as_of),
            Policy::resolve(&profile, &profiles, exceptions, as_of)?,
        ),
    };
    let controls = reconcile_rows(claims, &mut policy)?;
    Ok((
        Metadata {
            schema: if as_of.is_some() {
                "control-evidence-v2"
            } else {
                "control-evidence-v1"
            },
            as_of,
            lineage: policy.lineage,
        },
        controls,
    ))
}

fn reconcile_rows(claims: Vec<Record>, policy: &mut Policy) -> Result<Snapshot, &'static str> {
    if claims.len() > 4096 {
        return Err("control evidence exceeds 4096 claims");
    }
    let mut grouped = BTreeMap::<_, Vec<_>>::new();
    for record in claims {
        let (key, claim) = record.validate()?;
        grouped.entry(key).or_default().push(claim);
    }
    // Required rows remain visible even when all their evidence is absent
    for key in policy.rules.keys() {
        grouped.entry(key.clone()).or_default();
    }
    if grouped.len() > 4096 {
        return Err("too many control rows");
    }
    let mut controls = Snapshot::new();
    for (key, mut claims) in grouped {
        // Input order carries no authority and must not create history entries
        claims.sort_unstable();
        if claims
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a == b))
        {
            return Err("duplicate control claim");
        }
        let control = Entry::reconcile(
            &key,
            claims,
            policy.rules.remove(&key).unwrap_or_default(),
            policy.exceptions.remove(&key),
        );
        controls.insert(key, control);
    }
    Ok(controls)
}

pub(super) fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Record {
    fn validate(self) -> Result<((String, String), Claim), &'static str> {
        let (role, fields) = match self {
            Self::Declared(fields) => ("declared", fields),
            Self::Observed(fields) => ("observed", fields),
            Self::Verified(fields) if fields.source == "review" => ("verified", fields),
            Self::Verified(_) => return Err("verified claims require a review"),
        };
        fields.validate_reference()?;
        let state = match fields.state.as_str() {
            "enabled" => "enabled",
            "disabled" => "disabled",
            _ => return Err("invalid control state"),
        };
        Ok((
            (fields.scope, fields.control),
            Claim {
                role,
                state,
                source: fields.source,
                sha256: fields.sha256,
            },
        ))
    }
}

impl Entry {
    fn reconcile(
        key: &Key,
        claims: Vec<Claim>,
        required: Vec<String>,
        exception: Option<Decision>,
    ) -> Self {
        let declared = summary(&claims, "declared");
        let observed = summary(&claims, "observed");
        let verified = summary(&claims, "verified");
        let values = [declared, observed, verified];
        let status = overall_status(values);
        let quality: BTreeMap<_, _> = ["declared", "observed", "verified"]
            .into_iter()
            .zip(values)
            .map(|(role, state)| {
                (
                    role,
                    match state {
                        "unknown" => "missing",
                        "conflict" => "conflicting",
                        _ => "consistent",
                    },
                )
            })
            .collect();
        let missing: Vec<_> = required
            .iter()
            .filter(|stage| quality.get(stage.as_str()) == Some(&"missing"))
            .cloned()
            .collect();
        // Exceptions affect missing paperwork only, never the reconciled status
        let disposition = if required.is_empty() {
            "unscoped"
        } else if missing.is_empty() {
            "complete"
        } else if exception.as_ref().is_some_and(|e| !e.expired) {
            "excepted"
        } else {
            "incomplete"
        };
        Self {
            scope: key.0.clone(),
            control: key.1.clone(),
            quality,
            required,
            missing,
            exception,
            disposition,
            declared,
            observed,
            verified,
            status,
            claims,
        }
    }
}

fn overall_status(values: [&str; 3]) -> &'static str {
    // A disagreement survives even when a separate review is available
    if values.contains(&"conflict") || (values.contains(&"enabled") && values.contains(&"disabled"))
    {
        "conflict"
    } else if values.iter().filter(|&&state| state != "unknown").count() >= 2 {
        "agreement"
    } else {
        "unknown"
    }
}

fn summary(claims: &[Claim], role: &str) -> &'static str {
    let mut values = claims
        .iter()
        .filter(|claim| claim.role == role)
        .map(|claim| claim.state);
    let Some(first) = values.next() else {
        return "unknown";
    };
    if values.any(|state| state != first) {
        "conflict"
    } else {
        first
    }
}

impl Fields {
    fn validate_reference(&self) -> Result<(), &'static str> {
        if !identifier(&self.control) || !identifier(&self.scope) {
            return Err("invalid control or scope identifier");
        }
        if !matches!(
            self.source.as_str(),
            "policy" | "configuration" | "log" | "report" | "review"
        ) {
            return Err("unknown control source");
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid control source SHA-256");
        }
        Ok(())
    }
}
