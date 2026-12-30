//! Count each accepted task once, including tasks restored from a checkpoint

use l2_workbench::recovery::{
    RecoveryCandidate, RecoveryCandidateState, RecoveryResult, RecoveryTask,
};
use serde::{Deserialize, Serialize};
use std::io;

// Keep the wire names and the exhaustive match over scheduler tasks together
macro_rules! stages {
    ($($tag:literal => $name:ident => $task:pat),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        pub struct StageLedger {
            $($name: States,)+
        }

        impl StageLedger {
            // The two ASCII bytes at 2 * candidate.index() name the stage and state
            // Explicit wire codes keep old receipts stable when variants are reordered
            pub(crate) fn capture(candidates: &[RecoveryCandidate])
                -> Result<(Self, String), std::collections::TryReserveError> {
                let mut ledger = Self::default();
                let mut sequence = String::new();
                sequence.try_reserve_exact(candidates.len().saturating_mul(2))?;
                for candidate in candidates {
                    let (tag, states) = match candidate.task() {
                        $($task => ($tag, &mut ledger.$name),)+
                    };
                    sequence.push(char::from(tag));
                    sequence.push(char::from(states.observe(candidate.state())));
                }
                Ok((ledger, sequence))
            }

            pub(crate) fn matches_dispositions(&self, sequence: &str) -> bool {
                let mut counted = Self::default();
                let mut entries = sequence.as_bytes().chunks_exact(2);
                for entry in &mut entries {
                    let &[tag, state] = entry else { return false };
                    let states = match tag {
                        $($tag => &mut counted.$name,)+
                        _ => return false,
                    };
                    if !states.observe_code(state) {
                        return false;
                    }
                }
                entries.remainder().is_empty() && *self == counted
            }

            pub(crate) fn merge(&mut self, other: &Self) -> io::Result<()> {
                $(self.$name.merge(&other.$name)?;)+
                Ok(())
            }

            pub(crate) const fn allows_completion(&self) -> bool {
                $(self.$name.allows_completion())&&+
            }

            pub(crate) fn accounts_for(&self, candidates: u64) -> bool {
                [$(&self.$name,)+].into_iter()
                    .try_fold(0u64, |total, stage| total.checked_add(stage.total()?))
                    == Some(candidates)
            }
        }
    };
}

stages! {
    b'A' => transform => RecoveryTask::Transform(_),
    b'B' => transform_discovery => RecoveryTask::TransformDiscovery,
    b'C' => framing_discovery => RecoveryTask::FramingDiscovery,
    b'D' => materialize_framing => RecoveryTask::MaterializeFraming(_),
    b'E' => record_discovery => RecoveryTask::RecordDiscovery,
    b'F' => relational_transform_discovery => RecoveryTask::RelationalTransformDiscovery,
    b'G' => relational_transform_discovery_incremental => RecoveryTask::RelationalTransformDiscoveryIncremental,
    b'H' => assemble_records => RecoveryTask::AssembleRecords(_),
    b'I' => embedded_discovery => RecoveryTask::EmbeddedDiscovery,
    b'J' => structural_validation => RecoveryTask::StructuralValidation,
    b'K' => recursive_expansion => RecoveryTask::RecursiveExpansion,
}

// Keep hypotheses separate from negative searches and resource denials
macro_rules! states {
    ($($tag:literal => $name:ident => $state:pat),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        struct States {
            $($name: u64,)+
        }

        impl States {
            const fn observe(&mut self, state: &RecoveryCandidateState) -> u8 {
                match state {
                    $($state => {
                        self.$name += 1;
                        $tag
                    },)+
                }
            }

            const fn observe_code(&mut self, code: u8) -> bool {
                match code {
                    $($tag => self.$name += 1,)+
                    _ => return false,
                }
                true
            }

            fn merge(&mut self, other: &Self) -> io::Result<()> {
                $(self.$name = self.$name.checked_add(other.$name)
                    .ok_or_else(|| io::Error::other("recovery ledger overflow"))?;)+
                Ok(())
            }

            fn total(&self) -> Option<u64> {
                [$(self.$name,)+].into_iter().try_fold(0, u64::checked_add)
            }
        }
    };
}

states! {
    b'0' => queued => RecoveryCandidateState::Queued,
    b'1' => running => RecoveryCandidateState::Running(_),
    b'2' => context_pending => RecoveryCandidateState::ContextPending { .. },
    b'3' => validated => RecoveryCandidateState::Finished { result: RecoveryResult::ObservedValidation { .. }, .. },
    b'4' => derived => RecoveryCandidateState::Finished { result: RecoveryResult::Derived { .. }, .. },
    b'5' => hypothesis => RecoveryCandidateState::Finished { result: RecoveryResult::Hypothesis { .. }, .. },
    b'6' => rejected => RecoveryCandidateState::Finished { result: RecoveryResult::Rejected { .. }, .. },
    b'7' => unsupported => RecoveryCandidateState::Finished { result: RecoveryResult::Unsupported, .. },
    b'8' => omitted => RecoveryCandidateState::Finished { result: RecoveryResult::Omitted, .. },
    b'9' => resource_exhausted => RecoveryCandidateState::Finished { result: RecoveryResult::ResourceExhausted { .. }, .. },
}

impl States {
    // A terminal resource stop or omission still leaves part of the plan undone
    const fn allows_completion(&self) -> bool {
        self.queued == 0
            && self.running == 0
            && self.context_pending == 0
            && self.omitted == 0
            && self.resource_exhausted == 0
    }
}

// One selected input means one application of a frozen rule. Several records
// may come from one frame and several hypotheses may select the same source
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordApplications {
    pub(crate) assemblies: u64,
    pub(crate) selected_inputs: u64,
    pub(crate) parsed_records: u64,
    pub(crate) rejected_inputs: u64,
    pub(crate) pages: u64,
}

impl RecordApplications {
    pub(crate) fn matches_stages(self, ledger: &StageLedger) -> bool {
        let stage = &ledger.assemble_records;
        // Every derived assembly has one receipt. A structural contradiction may
        // instead produce an explicit schema rejection before any frame parses
        self.rejected_inputs <= self.selected_inputs
            && (self.rejected_inputs < self.selected_inputs || self.parsed_records == 0)
            && self.assemblies <= self.selected_inputs
            && self
                .assemblies
                .checked_sub(stage.derived)
                .is_some_and(|n| n <= stage.rejected)
    }

    pub(crate) fn capture(case: &l2_workbench::evidence::Case) -> io::Result<Self> {
        let mut totals = Self::default();
        // Project only committed receipts. Failed transactions and interrupted
        // pages contribute nothing until the corresponding assembly is retained
        for node in case
            .nodes()
            .iter()
            .filter(|n| n.kind == "record_parse_receipt")
        {
            let number = |name: &str| {
                node.details
                    .get(name)
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| io::Error::other("invalid record receipt counter"))
            };
            totals.merge(Self {
                assemblies: 1,
                selected_inputs: number("input_count")?,
                parsed_records: number("record_count")?,
                rejected_inputs: number("rejected_input_count")?,
                pages: node
                    .details
                    .pointer("/paged_input/pages")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default(),
            })?;
        }
        Ok(totals)
    }

    pub(crate) fn merge(&mut self, other: Self) -> io::Result<()> {
        let add = |a: u64, b| {
            a.checked_add(b)
                .ok_or_else(|| io::Error::other("record application counter overflow"))
        };
        *self = Self {
            assemblies: add(self.assemblies, other.assemblies)?,
            selected_inputs: add(self.selected_inputs, other.selected_inputs)?,
            parsed_records: add(self.parsed_records, other.parsed_records)?,
            rejected_inputs: add(self.rejected_inputs, other.rejected_inputs)?,
            pages: add(self.pages, other.pages)?,
        };
        Ok(())
    }
}

// Keep the graph node bounded for arbitrarily many source runs. The immutable
// receipt retains the full list and the verifier replays the ordered edges
pub fn record_origin(previous: &str, node: u64, rejected: bool) -> String {
    l2_workbench::sha256(
        &[
            previous.as_bytes(),
            &node.to_be_bytes(),
            &[u8::from(rejected)],
        ]
        .concat(),
    )
}

// A one-byte fixed rule covers every byte exactly once. Chain the existing
// ordered recovery_result links so repeated contents retain separate origins
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ByteNegatives {
    pub(crate) runs: u64,
    pub(crate) frames: u64,
    // A pair proof is valid only for a cohort consisting of whole pairs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pair_frames: Option<u64>,
    origins_sha256: String,
}

impl ByteNegatives {
    // Count only reports in the committed prefix. A failed attempt can leave
    // completed siblings, but cannot advance this total without its proof
    pub(crate) fn capture(case: &l2_workbench::evidence::Case) -> io::Result<u64> {
        case.nodes()
            .iter()
            .filter(|n| n.kind == "recovery_framing_discovery_report")
            .filter_map(|n| n.details.get("single_byte_negatives"))
            .try_fold(0, |count, value| {
                let pass: Self = serde_json::from_value(value.clone())?;
                pass.add_to(count)
            })
    }

    pub(crate) fn add_to(&self, count: u64) -> io::Result<u64> {
        count
            .checked_add(self.frames)
            .and_then(|n| n.checked_add(self.pair_frames.unwrap_or_default()))
            .ok_or_else(|| io::Error::other("grouped negative count overflow"))
    }

    pub(crate) fn start(pairs: bool) -> Self {
        if !pairs {
            return Self::default();
        }
        Self {
            // Bind the additional rule to the ordered digest of input nodes
            origins_sha256: l2_workbench::sha256(b"fixed-size 1 and 2"),
            pair_frames: Some(0),
            ..Self::default()
        }
    }

    pub(crate) fn push(&mut self, node: u64, length: usize, digest: &str) -> bool {
        let Ok(length) = u64::try_from(length) else {
            return false;
        };
        if length == 0 || length > 4096 || digest.len() != 64 {
            return false;
        }
        let (Some(runs), Some(frames)) =
            (self.runs.checked_add(1), self.frames.checked_add(length))
        else {
            return false;
        };
        if let Some(pairs) = &mut self.pair_frames {
            if length < 4 || !length.is_multiple_of(2) {
                return false;
            }
            *pairs = frames / 2;
        }
        self.origins_sha256 = l2_workbench::sha256(
            &[
                self.origins_sha256.as_bytes(),
                &node.to_be_bytes(),
                &length.to_be_bytes(),
                digest.as_bytes(),
            ]
            .concat(),
        );
        self.runs = runs;
        self.frames = frames;
        true
    }
}
