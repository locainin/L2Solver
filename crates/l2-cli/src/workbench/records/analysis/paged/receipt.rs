//! Encode physical provenance in the retained blob and bounded totals on the node

use super::super::{Analysis, InputDescriptor, RejectedInput};
use super::{
    RecordCursor, RecordError, RecordLimits, RecordRun, RecordSchema, Rejection, Result,
    rejection_bytes, selected,
};
use l2_workbench::{evidence::Case, protocol::RecordInput};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
pub(in crate::workbench::records) struct Coverage {
    version: u8,
    #[serde(flatten)]
    selection: Selection,
    pub(in crate::workbench::records) selected: usize,
    rejected: usize,
    pages: usize,
    #[serde(skip)]
    pub(in crate::workbench::records) rejected_origins: Vec<bool>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Selection {
    Single {
        run_node: u64,
        first_frame: usize,
        end_frame: usize,
    },
    Multiple {
        sources: usize,
        origins_sha256: String,
    },
}

#[derive(Serialize)]
struct PagedReceipt<'a> {
    interpretation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_node: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<&'a [PhysicalInput<'a>]>,
    schema: &'a RecordSchema,
    paged_input: &'a Coverage,
    rejected: &'a [Rejection],
    assembly_complete: bool,
    assembly: l2_workbench::protocol::RecordAssemblyReport<'a>,
}

#[derive(Serialize)]
struct PhysicalInput<'a> {
    input_node: u64,
    input_sha256: &'a str,
    input_length: usize,
    selected: usize,
    rejected: usize,
    pages: usize,
}

impl RecordCursor {
    pub(in crate::workbench::records) fn finish(
        self,
        case: &Case,
        schema: &RecordSchema,
        limits: RecordLimits,
    ) -> Result<Analysis> {
        if self.current_input != self.sources.len() || self.next_frame != 0 {
            return Err(RecordError::InvalidReport.into());
        }
        let (inputs, bytes) = self.physical_inputs(case)?;
        let coverage = self.coverage(case, &inputs)?;
        let single = if let [input] = inputs.as_slice() {
            Some(input)
        } else {
            None
        };
        let parsed_record_count = self.records.record_count();
        let assembly = self.records.assemble(&bytes, schema, limits)?;
        let report = PagedReceipt {
            interpretation: if single.is_some() {
                "fixed_width_record_run"
            } else {
                "ordered_record_runs"
            },
            input_node: single.map(|s| s.input_node),
            input_sha256: single.map(|s| s.input_sha256),
            inputs: single.is_none().then_some(inputs.as_slice()),
            schema,
            paged_input: &coverage,
            rejected: &self.rejected,
            assembly_complete: self.rejected.is_empty()
                && assembly
                    .groups()
                    .iter()
                    .all(|group| group.receipt().complete),
            assembly: assembly.report(),
        };
        let report_storage = assembly
            .report_bytes()
            .saturating_add(rejection_bytes(self.rejected.len()))
            .saturating_add(
                size_of::<PhysicalInput<'_>>().saturating_mul(inputs.len().saturating_sub(1)),
            );
        let receipt = super::super::receipt::encode(&report, report_storage, limits)?;
        let rejected_inputs = map_rejections(&inputs, self.rejected)?;
        let assembly_input_indexes = (0..inputs.len()).collect();
        let inputs = inputs
            .into_iter()
            .map(|input| InputDescriptor {
                node: input.input_node,
                input_length: input.input_length,
                input_sha256: input.input_sha256.to_owned(),
                frame_index: None,
                count_source: None,
            })
            .collect();
        Ok(Analysis {
            inputs,
            paged_input: Some(coverage),
            assembly_input_indexes,
            assembly,
            parsed_record_count,
            receipt,
            rejected_inputs,
        })
    }

    fn physical_inputs<'a>(
        &self,
        case: &'a Case,
    ) -> Result<(Vec<PhysicalInput<'a>>, Vec<RecordInput<'a>>)> {
        let mut inputs = Vec::new();
        let mut bytes = Vec::new();
        inputs
            .try_reserve_exact(self.sources.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        bytes
            .try_reserve_exact(self.sources.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        for source in &self.sources {
            let (node, data) = selected::bytes(case, source.node)?;
            let digest = node
                .blob
                .as_deref()
                .and_then(|id| id.strip_prefix("sha256:"))
                .ok_or(RecordError::InvalidReport)?;
            let pages = if node.kind == RecordRun::KIND {
                RecordRun::deserialize(&node.details)?
                    .page_count()
                    .ok_or(RecordError::InvalidReport)?
            } else {
                0
            };
            inputs.push(PhysicalInput {
                input_node: node.id,
                input_sha256: digest,
                input_length: data.len(),
                selected: source.selected,
                rejected: source.rejected,
                pages,
            });
            bytes.push(RecordInput::new(data));
        }
        Ok((inputs, bytes))
    }

    fn coverage(&self, case: &Case, inputs: &[PhysicalInput<'_>]) -> Result<Coverage> {
        let (version, selection) = if let [input] = inputs {
            let node = case
                .node(input.input_node)
                .ok_or(RecordError::InvalidReport)?;
            let run = RecordRun::deserialize(&node.details)?;
            (
                1,
                Selection::Single {
                    run_node: input.input_node,
                    first_frame: 0,
                    end_frame: run.frame_count,
                },
            )
        } else {
            let mut digest = String::new();
            for input in inputs {
                digest = crate::recovery_ledger::record_origin(
                    &digest,
                    input.input_node,
                    input.rejected > 0,
                );
            }
            (
                2,
                Selection::Multiple {
                    sources: inputs.len(),
                    origins_sha256: digest,
                },
            )
        };
        Ok(Coverage {
            version,
            selection,
            selected: self.selected,
            rejected: self.rejected.len(),
            pages: inputs.iter().map(|input| input.pages).sum(),
            rejected_origins: inputs.iter().map(|input| input.rejected > 0).collect(),
        })
    }
}

// Logical occurrence indices span the whole batch. Rejected frames retain the
// physical node that actually supplied them, even when an input was repeated
fn map_rejections(
    inputs: &[PhysicalInput<'_>],
    rejected: Vec<Rejection>,
) -> Result<Vec<RejectedInput>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(rejected.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut rejections = rejected.into_iter();
    for input in inputs {
        for _ in 0..input.rejected {
            let item = rejections.next().ok_or(RecordError::InvalidReport)?;
            result.push(RejectedInput {
                input_index: item.input_index,
                input_node_id: input.input_node,
                error: item.error,
            });
        }
    }
    if rejections.next().is_some() {
        return Err(RecordError::InvalidReport.into());
    }
    Ok(result)
}
