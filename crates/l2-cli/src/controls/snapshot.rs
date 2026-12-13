//! Input boundary and deterministic, per-scope reconciliation

pub(super) mod saved;
use super::policy::{Decision, Exception, Policy, Profile, Version};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) type Key = (String, String);
pub(super) type Snapshot = BTreeMap<Key, Entry>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub schema: String,
    pub as_of: Option<u64>,
    pub lineage: Vec<Version>,
}

#[derive(Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
pub(super) enum Document {
    #[serde(rename = "control-events-v1")]
    Events { as_of: u64, events: Vec<Event> },
    #[serde(rename = "control-evidence-v1")]
    V1 { claims: Vec<Record> },
    #[serde(rename = "control-evidence-v2")]
    V2 {
        claims: Vec<Record>,
        as_of: u64,
        #[serde(default)]
        events: Vec<Event>,
        profile: String,
        profiles: Vec<Profile>,
        #[serde(default)]
        exceptions: Vec<Exception>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    at: u64,
    origin: Origin,
    scope: String,
    control: String,
    state: String,
    sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Origin {
    Management,
    Switch,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(super) struct Provenance {
    origin: Origin,
    at: u64,
}

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub(super) enum Record {
    #[serde(skip)]
    Event {
        fields: Fields,
        event: Provenance,
    },
    Declared(Fields),
    Observed(Fields),
    Verified(Fields),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fields {
    scope: String,
    control: String,
    state: String,
    source: String,
    sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim<T = &'static str> {
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<Provenance>,
    pub role: T,
    pub state: T,
    pub source: String,
    pub sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry<T: Ord = &'static str> {
    pub scope: String,
    pub control: String,
    pub declared: T,
    pub observed: T,
    pub verified: T,
    pub status: T,
    pub claims: Vec<Claim<T>>,
    pub quality: BTreeMap<T, T>,
    pub required: Vec<String>,
    pub missing: Vec<String>,
    pub exception: Option<Decision>,
    pub disposition: T,
}

pub(super) type Frame = (Metadata, Snapshot);

impl Document {
    pub(super) fn resolve(self) -> Result<Frame, &'static str> {
        let (schema, mut claims, events, as_of, mut policy) = match self {
            Self::V1 { claims } => (
                "control-evidence-v1",
                claims,
                Vec::new(),
                None,
                Policy::default(),
            ),
            Self::Events { as_of, events } => (
                "control-events-v1",
                Vec::new(),
                events,
                Some(as_of),
                Policy::default(),
            ),
            Self::V2 {
                claims,
                events,
                as_of,
                profile,
                profiles,
                exceptions,
            } => (
                "control-evidence-v2",
                claims,
                events,
                Some(as_of),
                Policy::resolve(&profile, &profiles, exceptions, as_of)?,
            ),
        };
        // Normalized log entries cannot choose their role or supply a review
        for event in events {
            if Some(event.at) > as_of {
                return Err("event follows snapshot time");
            }
            claims.push(Record::Event {
                fields: Fields {
                    scope: event.scope,
                    control: event.control,
                    state: event.state,
                    source: "log".into(),
                    sha256: event.sha256,
                },
                event: Provenance {
                    origin: event.origin,
                    at: event.at,
                },
            });
        }
        let controls = reconcile_rows(claims, &mut policy)?;
        Ok((
            Metadata {
                schema: schema.into(),
                as_of,
                lineage: policy.lineage,
            },
            controls,
        ))
    }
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
        let (role, fields, event) = match self {
            Self::Event { fields, event } => ("observed", fields, Some(event)),
            Self::Declared(fields) => ("declared", fields, None),
            Self::Observed(fields) => ("observed", fields, None),
            Self::Verified(fields) if fields.source == "review" => ("verified", fields, None),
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
                event,
                state,
                source: fields.source,
                sha256: fields.sha256,
            },
        ))
    }
}

impl Claim {
    pub(super) const fn provenance(&self) -> Option<(&'static str, u64)> {
        let Some(event) = &self.event else {
            return None;
        };
        let origin = match event.origin {
            Origin::Management => "management",
            Origin::Switch => "switch",
        };
        Some((origin, event.at))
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
