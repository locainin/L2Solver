//! Resolve bounded, snapshot-local reporting requirements

use super::snapshot::{Key, identifier};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU32, NonZeroU64},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    id: String,
    version: NonZeroU32,
    extends: Option<String>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    scope: String,
    control: String,
    required: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exception {
    scope: String,
    control: String,
    justification: Reason,
    expires: NonZeroU64,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Reason {
    PendingReview,
    ScheduledMaintenance,
    RecordsUnavailable,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    justification: Reason,
    expires: NonZeroU64,
    pub expired: bool,
}

impl Decision {
    pub const fn reason(&self) -> &'static str {
        match self.justification {
            Reason::PendingReview => "pending_review",
            Reason::ScheduledMaintenance => "scheduled_maintenance",
            Reason::RecordsUnavailable => "records_unavailable",
        }
    }
    pub const fn expires(&self) -> u64 {
        self.expires.get()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Version {
    pub id: String,
    pub version: NonZeroU32,
}

#[derive(Default)]
pub(super) struct Policy {
    pub lineage: Vec<Version>,
    pub rules: BTreeMap<Key, Vec<String>>,
    pub exceptions: BTreeMap<Key, Decision>,
}

type Profiles<'a> = BTreeMap<&'a str, &'a Profile>;

fn validate(profiles: &[Profile]) -> Result<Profiles<'_>, &'static str> {
    if !(1..=64).contains(&profiles.len())
        || profiles.iter().map(|p| p.rules.len()).sum::<usize>() > 4096
    {
        return Err("invalid profile or rule count");
    }
    let mut index = Profiles::new();
    for profile in profiles {
        if !identifier(&profile.id) || index.insert(&profile.id, profile).is_some() {
            return Err("invalid or duplicate profile");
        }
        validate_rules(&profile.rules)?;
    }
    Ok(index)
}

fn validate_rules(rules: &[Rule]) -> Result<(), &'static str> {
    let mut keys = BTreeSet::new();
    for rule in rules {
        if !identifier(&rule.scope)
            || !identifier(&rule.control)
            || !keys.insert((&rule.scope, &rule.control))
        {
            return Err("invalid or duplicate profile rule");
        }
        validate_stages(&rule.required)?;
    }
    Ok(())
}

pub(super) fn validate_stages(required: &[String]) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    if required.is_empty()
        || required.iter().any(|stage| {
            !matches!(stage.as_str(), "declared" | "observed" | "verified") || !seen.insert(stage)
        })
    {
        return Err("invalid required stages");
    }
    Ok(())
}

fn lineage<'a>(index: &Profiles<'a>, selected: &str) -> Result<Vec<&'a Profile>, &'static str> {
    let mut chain = Vec::new();
    let mut next = Some(selected);
    while let Some(id) = next {
        // Even a cycle confined to an unused profile must fail validation
        if chain.len() == 16 {
            return Err("cyclic or excessive profile inheritance");
        }
        let profile = *index.get(id).ok_or("unknown profile")?;
        chain.push(profile);
        next = profile.extends.as_deref();
    }
    chain.reverse();
    Ok(chain)
}

impl Policy {
    pub fn resolve(
        selected: &str,
        profiles: &[Profile],
        exceptions: Vec<Exception>,
        as_of: u64,
    ) -> Result<Self, &'static str> {
        let index = validate(profiles)?;
        for id in index.keys() {
            lineage(&index, id)?;
        }
        let mut policy = Self::default();
        for profile in lineage(&index, selected)? {
            policy.lineage.push(Version {
                id: profile.id.clone(),
                version: profile.version,
            });
            // A child replaces the complete requirement for the same key
            for rule in &profile.rules {
                let mut required = rule.required.clone();
                required.sort_unstable();
                policy
                    .rules
                    .insert((rule.scope.clone(), rule.control.clone()), required);
            }
        }
        policy.apply_exceptions(exceptions, as_of)?;
        Ok(policy)
    }

    fn apply_exceptions(
        &mut self,
        exceptions: Vec<Exception>,
        as_of: u64,
    ) -> Result<(), &'static str> {
        if exceptions.len() > 1024 {
            return Err("too many control exceptions");
        }
        for item in exceptions {
            let key = (item.scope, item.control);
            let decision = Decision {
                justification: item.justification,
                expires: item.expires,
                expired: item.expires.get() <= as_of,
            };
            if !self.rules.contains_key(&key) || self.exceptions.insert(key, decision).is_some() {
                return Err("unmatched or duplicate control exception");
            }
        }
        Ok(())
    }
}
