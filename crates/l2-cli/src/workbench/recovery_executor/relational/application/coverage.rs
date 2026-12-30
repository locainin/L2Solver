//! Reconcile final application receipts independently of search and materialization

use serde_json::Value;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct ApplicationCoverage {
    input_incomplete: bool,
    evaluated_rules: usize,
    pending_evidence_rules: usize,
    blocked_rules: usize,
    // A rule can hit different limits in the aggregate parser and the record gate
    work_limited_rules: usize,
    byte_limited_rules: usize,
    parser_limited_rules: usize,
    pub(in crate::workbench::recovery_executor::relational) retention_limited_rules: usize,
}

impl ApplicationCoverage {
    pub(in crate::workbench::recovery_executor::relational) fn summarize(
        input_complete: bool,
        supported_indices: impl Iterator<Item = usize>,
        across_sessions: bool,
        evidence: &[Value],
        aggregates: &[Value],
    ) -> Option<Self> {
        let mut coverage = Self {
            input_incomplete: !input_complete,
            ..Self::default()
        };
        let mut evidence = evidence.iter();
        let mut aggregates = aggregates.iter();
        // Match identities in frozen report order so a duplicate cannot hide a missing rule
        for index in supported_indices {
            let check = evidence.next()?;
            if check.get("candidate_index")?.as_u64()? != u64::try_from(index).ok()? {
                return None;
            }
            let aggregate = if across_sessions {
                let aggregate = aggregates.next()?;
                if aggregate.get("candidate_index") != check.get("candidate_index") {
                    return None;
                }
                Some(aggregate)
            } else {
                None
            };
            coverage.record(check, aggregate)?;
        }
        (evidence.next().is_none() && aggregates.next().is_none()).then_some(coverage)
    }

    fn record(&mut self, check: &Value, aggregate: Option<&Value>) -> Option<()> {
        let pending = check.get("status")?.as_str()? == "pending";
        let gate_work = match check.get("work_limited_at")? {
            Value::Null => false,
            limit => {
                limit.as_u64()?;
                pending
            }
        };
        let retention = check.get("retention_limited")?.as_bool()?;
        let limit = AggregateLimit::from_receipt(aggregate)?;
        let work = gate_work || limit == AggregateLimit::Work;
        let bytes = limit == AggregateLimit::Bytes;
        let parser = limit == AggregateLimit::Parser || (pending && parser_omitted(check));
        self.work_limited_rules += usize::from(work);
        self.byte_limited_rules += usize::from(bytes);
        self.parser_limited_rules += usize::from(parser);
        self.retention_limited_rules += usize::from(retention);
        if work || bytes || parser || retention {
            self.blocked_rules += 1;
        } else if pending {
            self.pending_evidence_rules += 1;
        } else {
            self.evaluated_rules += 1;
        }
        Some(())
    }

    pub(in crate::workbench::recovery_executor::relational) const fn reason(
        self,
    ) -> Option<&'static str> {
        // The diagnostic names the first blocker while the report preserves every count
        if self.input_incomplete {
            Some("application_incomplete_input")
        } else if self.work_limited_rules > 0 {
            Some("application_work_limit")
        } else if self.byte_limited_rules > 0 {
            Some("application_byte_limit")
        } else if self.parser_limited_rules > 0 {
            Some("application_parser_limit")
        } else if self.retention_limited_rules > 0 {
            Some("supported_rule_application_limit")
        } else if self.pending_evidence_rules > 0 {
            Some("application_pending_evidence")
        } else {
            None
        }
    }

    pub(in crate::workbench::recovery_executor::relational) const fn complete(self) -> bool {
        self.reason().is_none()
    }
}

fn parser_omitted(check: &Value) -> bool {
    let Some(details) = check.get("details") else {
        return false;
    };
    // A completed retry supersedes its primary assessment
    details
        .pointer("/full_inference_fallback/assessment")
        .unwrap_or(details)
        .get("parser_omissions")
        .and_then(Value::as_u64)
        .is_some_and(|count| count > 0)
}

#[derive(Eq, PartialEq)]
enum AggregateLimit {
    None,
    Work,
    Bytes,
    Parser,
}

impl AggregateLimit {
    fn from_receipt(receipt: Option<&Value>) -> Option<Self> {
        let Some(receipt) = receipt else {
            return Some(Self::None);
        };
        match receipt.get("status")?.as_str()? {
            "unresolved_on_aggregate_work_limit" => Some(Self::Work),
            "unresolved_on_aggregate_byte_limit" => Some(Self::Bytes),
            "omitted_on_parser_budget" => Some(Self::Parser),
            "validated_exact_range"
            | "validated_non_exact_range"
            | "boundary_unproven"
            | "rejected"
            | "unsupported" => Some(Self::None),
            _ => None,
        }
    }
}
