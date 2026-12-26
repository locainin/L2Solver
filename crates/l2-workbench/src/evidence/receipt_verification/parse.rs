//! Streaming bounded deserializers for indexed-flow selection receipt payloads

use super::model::ReceiptVerificationError;
use serde::{
    Deserialize, Deserializer,
    de::{self, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{collections::HashSet, fmt};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFlowSelectionReceipt<'a> {
    #[serde(borrow)]
    requested_flow_ids: &'a RawValue,
    #[serde(borrow)]
    flow_contributions: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowContribution {
    flow_id: i64,
    packet_records: u64,
}

#[derive(Clone, Copy)]
enum DeferredFailure {
    Limit {
        resource: &'static str,
        maximum: usize,
    },
    Allocation {
        resource: &'static str,
    },
    Contradiction {
        invariant: &'static str,
    },
}

impl DeferredFailure {
    const fn into_error(self) -> ReceiptVerificationError {
        match self {
            Self::Limit { resource, maximum } => {
                ReceiptVerificationError::LimitExceeded { resource, maximum }
            }
            Self::Allocation { resource } => {
                ReceiptVerificationError::AllocationFailed { resource }
            }
            Self::Contradiction { invariant } => {
                ReceiptVerificationError::Contradiction { invariant }
            }
        }
    }
}

pub(super) struct ReceiptClaims {
    pub(super) requested_flow_count: u64,
    pub(super) flow_count: u64,
    pub(super) duplicate_flow_selections_removed: u64,
    pub(super) selected_records: u64,
    pub(super) expected_flow_id: Option<i64>,
}

struct ParseContext {
    maximum_entries: Option<usize>,
    entries: usize,
    failure: Option<DeferredFailure>,
}

impl ParseContext {
    const fn new(maximum_entries: Option<usize>) -> Self {
        Self {
            maximum_entries,
            entries: 0,
            failure: None,
        }
    }

    fn observe_entry(&mut self) -> Result<(), DeferredFailure> {
        let next = self
            .entries
            .checked_add(1)
            .ok_or(DeferredFailure::Allocation {
                resource: "receipt list accounting",
            })?;
        if let Some(maximum) = self.maximum_entries
            && next > maximum
        {
            return Err(DeferredFailure::Limit {
                resource: "receipt list entries",
                maximum,
            });
        }
        self.entries = next;
        Ok(())
    }

    fn reject<E: de::Error>(&mut self, failure: DeferredFailure) -> E {
        self.failure.get_or_insert(failure);
        E::custom("built-in receipt validation failed")
    }

    fn map_json_error(&self) -> ReceiptVerificationError {
        self.failure
            .map_or(ReceiptVerificationError::ReceiptJson, |failure| {
                failure.into_error()
            })
    }
}

struct RequestedFlows {
    count: usize,
    first_seen: Vec<i64>,
    seen: HashSet<i64>,
}

impl RequestedFlows {
    fn new() -> Self {
        Self {
            count: 0,
            first_seen: Vec::new(),
            seen: HashSet::new(),
        }
    }
}

struct RequestedFlowVisitor<'a> {
    context: &'a mut ParseContext,
    flows: &'a mut RequestedFlows,
}

impl<'de> Visitor<'de> for RequestedFlowVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of positive indexed flow identifiers")
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while let Some(flow_id) = sequence.next_element::<i64>()? {
            if let Err(failure) = self.context.observe_entry() {
                return Err(self.context.reject(failure));
            }
            if flow_id <= 0 {
                return Err(self.context.reject(DeferredFailure::Contradiction {
                    invariant: "requested_flow_ids.positive",
                }));
            }
            self.flows.count = self.flows.count.checked_add(1).ok_or_else(|| {
                self.context.reject(DeferredFailure::Allocation {
                    resource: "requested flow count",
                })
            })?;
            if !self.flows.seen.contains(&flow_id) {
                self.flows.seen.try_reserve(1).map_err(|_| {
                    self.context.reject(DeferredFailure::Allocation {
                        resource: "requested flow membership",
                    })
                })?;
                self.flows.first_seen.try_reserve(1).map_err(|_| {
                    self.context.reject(DeferredFailure::Allocation {
                        resource: "requested flow order",
                    })
                })?;
                self.flows.seen.insert(flow_id);
                self.flows.first_seen.push(flow_id);
            }
        }
        Ok(())
    }
}

struct ContributionSummary {
    count: usize,
    packet_records: u64,
}

struct ContributionVisitor<'a> {
    context: &'a mut ParseContext,
    expected_flows: &'a [i64],
    summary: &'a mut ContributionSummary,
}

impl<'de> Visitor<'de> for ContributionVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of indexed flow contribution objects")
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while let Some(contribution) = sequence.next_element::<FlowContribution>()? {
            if let Err(failure) = self.context.observe_entry() {
                return Err(self.context.reject(failure));
            }
            if self.expected_flows.get(self.summary.count) != Some(&contribution.flow_id) {
                return Err(self.context.reject(DeferredFailure::Contradiction {
                    invariant: "flow_contributions.first_seen_order",
                }));
            }
            self.summary.packet_records = self
                .summary
                .packet_records
                .checked_add(contribution.packet_records)
                .ok_or_else(|| {
                    self.context.reject(DeferredFailure::Contradiction {
                        invariant: "flow_contributions.packet_records_sum",
                    })
                })?;
            self.summary.count = self.summary.count.checked_add(1).ok_or_else(|| {
                self.context.reject(DeferredFailure::Allocation {
                    resource: "flow contribution count",
                })
            })?;
        }
        Ok(())
    }
}

fn parse_requested_flows(
    raw: &RawValue,
    context: &mut ParseContext,
) -> Result<RequestedFlows, ReceiptVerificationError> {
    let mut flows = RequestedFlows::new();
    let mut deserializer = serde_json::Deserializer::from_str(raw.get());
    let result = deserializer.deserialize_seq(RequestedFlowVisitor {
        context,
        flows: &mut flows,
    });
    if result.is_err() || deserializer.end().is_err() {
        return Err(context.map_json_error());
    }
    if flows.count == 0 {
        return Err(ReceiptVerificationError::Contradiction {
            invariant: "requested_flow_ids.nonempty",
        });
    }
    Ok(flows)
}

fn parse_contributions(
    raw: &RawValue,
    context: &mut ParseContext,
    expected_flows: &[i64],
) -> Result<ContributionSummary, ReceiptVerificationError> {
    let mut summary = ContributionSummary {
        count: 0,
        packet_records: 0,
    };
    let mut deserializer = serde_json::Deserializer::from_str(raw.get());
    let result = deserializer.deserialize_seq(ContributionVisitor {
        context,
        expected_flows,
        summary: &mut summary,
    });
    if result.is_err() || deserializer.end().is_err() {
        return Err(context.map_json_error());
    }
    if summary.count != expected_flows.len() {
        return Err(ReceiptVerificationError::Contradiction {
            invariant: "flow_contributions.first_seen_order",
        });
    }
    Ok(summary)
}

pub(super) fn decode_claims(
    bytes: &[u8],
    maximum_entries: Option<usize>,
) -> Result<ReceiptClaims, ReceiptVerificationError> {
    // Raw values retain duplicate-key detection at both receipt object levels
    let receipt: RawFlowSelectionReceipt<'_> =
        serde_json::from_slice(bytes).map_err(|_| ReceiptVerificationError::ReceiptJson)?;
    let mut context = ParseContext::new(maximum_entries);
    let requested = parse_requested_flows(receipt.requested_flow_ids, &mut context)?;
    let contributions = parse_contributions(
        receipt.flow_contributions,
        &mut context,
        &requested.first_seen,
    )?;
    let requested_count =
        u64::try_from(requested.count).map_err(|_| ReceiptVerificationError::AllocationFailed {
            resource: "requested flow count",
        })?;
    let flow_count = u64::try_from(requested.first_seen.len()).map_err(|_| {
        ReceiptVerificationError::AllocationFailed {
            resource: "flow contribution count",
        }
    })?;
    let duplicates = requested_count - flow_count;
    let expected_flow_id = if requested.count == 1 {
        requested.first_seen.first().copied()
    } else {
        None
    };
    Ok(ReceiptClaims {
        requested_flow_count: requested_count,
        flow_count,
        duplicate_flow_selections_removed: duplicates,
        selected_records: contributions.packet_records,
        expected_flow_id,
    })
}
