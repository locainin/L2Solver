mod content;
use content::Disposition;
pub(in crate::workbench) use content::{CheckedRows, ContentScreen, FrameTrace};
mod input;
mod paged;
pub(in crate::workbench) use paged::{PAGE_BYTES, indexed_width, retain_selected};

pub(in crate::workbench) use input::{
    clip_mappings, contextual_bytes, validate_cli_discovered_rule,
};

pub(in crate::workbench) use input::SelectionCache;
use input::{byte_range, select_input};
use l2_workbench::{
    evidence::{ByteMapping, Case, CheckedByteMappingCursor, Edge, EvidenceError, EvidenceStatus},
    protocol::{self, BoundaryStatus, ByteRange, FrameBoundary, FramingKind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::error::Error;

const FRAMING_LIMITATION: &str = "Materialized frame boundaries remain a selected hypothesis and do not establish an application grammar";
const FRAMED_REASON: &str = "This exact byte interval follows the selected rule; the rule does not establish an application message boundary";
const TAIL_REASON: &str =
    "These exact remaining bytes follow the selected rule's incomplete or invalid boundary result";
pub(in crate::workbench) const FRAME_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::workbench) struct FramingOutcome {
    pub(in crate::workbench) receipt_node: u64,
    pub(in crate::workbench) frame_nodes: Vec<u64>,
    pub(in crate::workbench) tail_node: Option<u64>,
    pub(in crate::workbench) status: BoundaryStatus,
}

/// Provenance for the rule selected to materialize frame boundaries
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::workbench) enum FramingSelectionBasis {
    /// The rule was supplied directly by the caller
    CallerSupplied {},
    /// The rule was selected from one retained framing discovery report
    Discovered { report_node: u64 },
    /// The same rule was supplied directly and selected from one discovery report
    CallerAndDiscovered { report_node: u64 },
}

impl FramingSelectionBasis {
    pub(in crate::workbench) const fn report_node(self) -> Option<u64> {
        match self {
            Self::CallerSupplied {} => None,
            Self::Discovered { report_node } | Self::CallerAndDiscovered { report_node } => {
                Some(report_node)
            }
        }
    }
}

struct Selection {
    content_screen: Option<ContentScreen>,
    input_kind: String,
    input_blob: String,
    input_bytes: Vec<u8>,
    mappings: Vec<ByteMapping>,
}

enum PreparedInput {
    Individual(Selection),
    Paged(paged::Pages),
}

/// Exact output size and verified provenance before frame evidence is committed
pub(in crate::workbench) struct PreparedFraming {
    input_node: u64,
    selection: PreparedInput,
    rule: FramingKind,
    basis: FramingSelectionBasis,
    verified_report_blob: Option<String>,
    output_bytes: usize,
    pub(in crate::workbench) required_nodes: usize,
}

impl PreparedFraming {
    pub(in crate::workbench) fn individual_bytes(&self) -> Option<&[u8]> {
        match &self.selection {
            PreparedInput::Individual(selection) => Some(&selection.input_bytes),
            PreparedInput::Paged(_) => None,
        }
    }

    pub(in crate::workbench) fn record_content_screen(
        &mut self,
        mut screen: ContentScreen,
        work_bytes: usize,
    ) {
        if let PreparedInput::Individual(selection) = &mut self.selection {
            screen.summary.work_bytes = work_bytes;
            selection.content_screen = Some(screen);
        }
    }

    // The stride and occurrence count are established by the same verified
    // partition. The caller never infers a fixed-size rule from a delimiter
    pub(in crate::workbench) const fn deferred_partition(&self) -> Option<(usize, usize)> {
        match &self.selection {
            PreparedInput::Paged(pages) => pages.deferred_partition(),
            PreparedInput::Individual(_) => None,
        }
    }

    pub(in crate::workbench) const fn output_bytes(&self) -> usize {
        self.output_bytes
    }
}

struct MaterializedFrames {
    nodes: Vec<u64>,
    status: BoundaryStatus,
    trailing: Option<ByteRange>,
    tail_node: Option<u64>,
}

struct MaterializationContext<'a> {
    input_node: u64,
    selection: &'a Selection,
}

#[derive(Serialize)]
struct FramingReceipt<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    content_screen: Option<&'a ContentScreen>,
    schema_version: u32,
    input_node: u64,
    input_kind: &'a str,
    input_blob: &'a str,
    input_length: usize,
    input_sha256: &'a str,
    framing_rule: &'a FramingKind,
    selection_basis: FramingSelectionBasis,
    status: BoundaryStatus,
    frame_count: usize,
    trailing: Option<ByteRange>,
    issue_offset: Option<usize>,
}

/// Materialize one exact framing interpretation and its evidence atomically
pub(in crate::workbench) fn apply(
    case: &mut Case,
    input_node: u64,
    rule: &FramingKind,
) -> Result<FramingOutcome, Box<dyn Error>> {
    apply_with_basis(
        case,
        input_node,
        rule,
        FramingSelectionBasis::CallerSupplied {},
    )
}

/// Materialize one exact framing interpretation and its typed selection provenance atomically
pub(in crate::workbench) fn apply_with_basis(
    case: &mut Case,
    input_node: u64,
    rule: &FramingKind,
    basis: FramingSelectionBasis,
) -> Result<FramingOutcome, Box<dyn Error>> {
    let prepared = prepare_recovery_with_basis(case, input_node, rule, basis, None)?;
    commit_recovery(case, prepared)
}

/// Parse exact ranges and verify the selected provenance without writing evidence nodes
pub(in crate::workbench) fn prepare_recovery_with_basis(
    case: &Case,
    input_node: u64,
    rule: &FramingKind,
    basis: FramingSelectionBasis,
    spill_directory: Option<&std::path::Path>,
) -> Result<PreparedFraming, Box<dyn Error>> {
    prepare_cached(
        case,
        input_node,
        rule,
        basis,
        spill_directory,
        &mut SelectionCache::default(),
    )
}

pub(in crate::workbench) fn prepare_cached(
    case: &Case,
    input_node: u64,
    rule: &FramingKind,
    basis: FramingSelectionBasis,
    spill_directory: Option<&std::path::Path>,
    cache: &mut SelectionCache,
) -> Result<PreparedFraming, Box<dyn Error>> {
    let verified_report_blob = cache.validate(case, basis)?;
    if let Some(directory) = spill_directory
        && (basis.report_node().is_some()
            || matches!(
                rule,
                FramingKind::FixedSize { bytes: 2.. }
                    | FramingKind::Delimiter { .. }
                    | FramingKind::LengthPrefix { .. }
            ))
        && let Some(pages) = paged::prepare(case, input_node, rule, basis.report_node(), directory)?
    {
        return Ok(PreparedFraming {
            input_node,
            rule: rule.clone(),
            basis,
            verified_report_blob,
            output_bytes: pages.len(),
            required_nodes: pages.required_nodes(),
            selection: PreparedInput::Paged(pages),
        });
    }
    let selection = select_input(case, input_node)?;
    let mut output_bytes = 0_usize;
    // One receipt plus one node per complete frame or trailing range
    let mut required_nodes = 1_usize;
    for boundary in protocol::frame_boundaries(&selection.input_bytes, rule) {
        required_nodes = required_nodes
            .checked_add(1)
            .ok_or("frame count overflowed")?;
        let range = match boundary {
            FrameBoundary::Frame(range) | FrameBoundary::Tail { range, .. } => range,
        };
        let range_length = range
            .end
            .checked_sub(range.start)
            .ok_or("invalid frame range")?;
        output_bytes = output_bytes
            .checked_add(range_length)
            .ok_or("framing output length overflowed")?;
    }
    Ok(PreparedFraming {
        input_node,
        selection: PreparedInput::Individual(selection),
        rule: rule.clone(),
        basis,
        verified_report_blob,
        output_bytes,
        required_nodes,
    })
}

/// Commit prechecked frame ranges atomically to the recovery-owned Case
pub(in crate::workbench) fn commit_recovery(
    case: &mut Case,
    prepared: PreparedFraming,
) -> Result<FramingOutcome, Box<dyn Error>> {
    let PreparedFraming {
        input_node,
        selection,
        rule,
        basis,
        verified_report_blob,
        ..
    } = prepared;
    case.transaction(|case| {
        if let Some(report_node_id) = basis.report_node() {
            // Skip re-parsing the discovery JSON when the report node still references the verified blob
            let unchanged = verified_report_blob.as_deref().is_some_and(|blob| {
                case.node(report_node_id).is_some_and(|node| {
                    node.kind == "recovery_framing_discovery_report"
                        && node.blob.as_deref() == Some(blob)
                })
            });
            if !unchanged {
                SelectionCache::default().validate(case, basis)?;
            }
        }
        let selection = match selection {
            PreparedInput::Individual(selection) => selection,
            PreparedInput::Paged(pages) => return pages.commit(case, input_node, &rule, basis),
        };
        let materialized = materialize(case, input_node, &selection, &rule)?;
        let receipt_node = add_receipt(case, input_node, &selection, &rule, basis, &materialized)?;
        link_receipt(case, input_node, receipt_node, basis, &materialized)?;
        case.add_limitation(FRAMING_LIMITATION)?;
        Ok(FramingOutcome {
            receipt_node,
            frame_nodes: materialized.nodes,
            tail_node: materialized.tail_node,
            status: materialized.status,
        })
    })
}

fn add_receipt(
    case: &mut Case,
    input_node: u64,
    selection: &Selection,
    rule: &FramingKind,
    basis: FramingSelectionBasis,
    materialized: &MaterializedFrames,
) -> Result<u64, Box<dyn Error>> {
    // Reuse the content-addressed blob digest instead of re-hashing the input bytes
    let owned_digest;
    let input_sha256 = if let Some(digest) = selection.input_blob.strip_prefix("sha256:") {
        digest
    } else {
        owned_digest = l2_workbench::sha256(&selection.input_bytes);
        &owned_digest
    };
    let receipt = FramingReceipt {
        content_screen: selection.content_screen.as_ref(),
        schema_version: FRAME_SCHEMA_VERSION,
        input_node,
        input_kind: &selection.input_kind,
        input_blob: &selection.input_blob,
        input_length: selection.input_bytes.len(),
        input_sha256,
        framing_rule: rule,
        selection_basis: basis,
        status: materialized.status,
        frame_count: materialized.nodes.len(),
        trailing: materialized.trailing,
        issue_offset: materialized.trailing.map(|range| range.start),
    };
    store_receipt(case, &receipt, None)
}

fn store_receipt(
    case: &mut Case,
    receipt: &FramingReceipt<'_>,
    pages: Option<&paged::Pages>,
) -> Result<u64, Box<dyn Error>> {
    let mut details = json!({
        "representation":"json_blob",
        "receipt_schema_version":receipt.schema_version,
        "input_node":receipt.input_node,
        "input_length":receipt.input_length,
        "input_sha256":receipt.input_sha256,
        "framing_rule":receipt.framing_rule,
        "selection_basis":receipt.selection_basis,
        "status":receipt.status,
        "frame_count":receipt.frame_count,
        "trailing":receipt.trailing,
    });
    if let Some(screen) = receipt.content_screen {
        details
            .as_object_mut()
            .ok_or("invalid frame receipt")?
            .insert("content_screen".into(), json!(screen.summary));
    }
    let kind = if let Some(pages) = pages {
        pages.describe(&mut details)?
    } else {
        "custom_protocol_framing_receipt"
    };
    Ok(case.add_bytes_node(kind, &serde_json::to_vec(receipt)?, Vec::new(), details)?)
}

fn link_receipt(
    case: &mut Case,
    input_node: u64,
    receipt_node: u64,
    basis: FramingSelectionBasis,
    materialized: &MaterializedFrames,
) -> Result<(), Box<dyn Error>> {
    link_selection(case, input_node, receipt_node, basis)?;
    for frame in materialized
        .nodes
        .iter()
        .copied()
        .chain(materialized.tail_node)
    {
        link_frame(
            case,
            receipt_node,
            frame,
            Some(frame) == materialized.tail_node,
        )?;
    }
    Ok(())
}

fn link_frame(
    case: &mut Case,
    receipt_node: u64,
    frame: u64,
    tail: bool,
) -> Result<(), EvidenceError> {
    add_edge(
        case,
        receipt_node,
        frame,
        "materialized",
        if tail {
            "The receipt records the selected framing rule and exact remaining byte range"
        } else {
            "The receipt records the selected framing rule used for this exact byte range"
        },
    )
}

fn link_selection(
    case: &mut Case,
    input_node: u64,
    receipt_node: u64,
    basis: FramingSelectionBasis,
) -> Result<(), Box<dyn Error>> {
    add_edge(
        case,
        input_node,
        receipt_node,
        "framing_tested_by",
        "The receipt records the selected rule, exact input digest, frame count, and any remaining bytes",
    )?;
    if let Some(report_node) = basis.report_node() {
        add_edge(
            case,
            report_node,
            receipt_node,
            "framing_rule_selected_from",
            "The selected framing rule is associated with this retained discovery report",
        )?;
    }
    Ok(())
}

fn add_edge(
    case: &mut Case,
    from: u64,
    to: u64,
    relation: &str,
    reason: &str,
) -> Result<(), EvidenceError> {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Observed,
        reason: reason.to_owned(),
    })
}

fn materialize(
    case: &mut Case,
    input_node: u64,
    selection: &Selection,
    rule: &FramingKind,
) -> Result<MaterializedFrames, Box<dyn Error>> {
    let context = MaterializationContext {
        input_node,
        selection,
    };
    let mut result = MaterializedFrames {
        nodes: Vec::new(),
        status: BoundaryStatus::Complete,
        trailing: None,
        tail_node: None,
    };
    let mut cursor = CheckedByteMappingCursor::new(&selection.mappings)?;
    for boundary in protocol::frame_boundaries(&selection.input_bytes, rule) {
        match boundary {
            FrameBoundary::Frame(range) => {
                let frame_index = result.nodes.len();
                let frame = add_segment(
                    case,
                    &context,
                    range,
                    SegmentKind::Frame {
                        frame_index,
                        disposition: selection
                            .content_screen
                            .as_ref()
                            .map(|screen| {
                                screen
                                    .children
                                    .get(frame_index)
                                    .copied()
                                    .ok_or("frame screen does not cover every ordinal")
                            })
                            .transpose()?,
                    },
                    &mut cursor,
                )?;
                result.nodes.try_reserve(1)?;
                result.nodes.push(frame);
            }
            FrameBoundary::Tail { range, status } => {
                result.tail_node = Some(add_segment(
                    case,
                    &context,
                    range,
                    SegmentKind::Tail { status },
                    &mut cursor,
                )?);
                result.status = status;
                result.trailing = Some(range);
            }
        }
    }
    if selection
        .content_screen
        .as_ref()
        .is_some_and(|screen| screen.children.len() != result.nodes.len())
    {
        return Err("frame screen exceeds the selected frame sequence".into());
    }
    Ok(result)
}

#[derive(Clone, Copy)]
enum SegmentKind {
    Frame {
        frame_index: usize,
        disposition: Option<Disposition>,
    },
    Tail {
        status: BoundaryStatus,
    },
}

fn add_segment(
    case: &mut Case,
    context: &MaterializationContext<'_>,
    range: ByteRange,
    segment: SegmentKind,
    cursor: &mut Option<CheckedByteMappingCursor<'_>>,
) -> Result<u64, Box<dyn Error>> {
    let bytes = byte_range(&context.selection.input_bytes, range)?;
    let mappings = clip_mappings(&context.selection.mappings, cursor, range.start..range.end)?;
    store_segment(case, context.input_node, range, segment, bytes, &mappings)
}

fn store_segment(
    case: &mut Case,
    input_node: u64,
    range: ByteRange,
    segment: SegmentKind,
    bytes: &[u8],
    mappings: &[ByteMapping],
) -> Result<u64, Box<dyn Error>> {
    let sha256 = l2_workbench::sha256(bytes);
    let (node_kind, relation, reason, mut details) = match segment {
        SegmentKind::Frame { frame_index, .. } => (
            "custom_protocol_frame",
            "candidate_framed_as",
            FRAMED_REASON,
            json!({
                "framing_schema_version":FRAME_SCHEMA_VERSION,
                "input_node":input_node,
                "frame_index":frame_index,
                "stream_start":range.start,
                "stream_end":range.end,
                "sha256":sha256,
            }),
        ),
        SegmentKind::Tail { status } => (
            "custom_protocol_framing_tail",
            "candidate_framing_tail",
            TAIL_REASON,
            json!({
                "framing_schema_version":FRAME_SCHEMA_VERSION,
                "input_node":input_node,
                "stream_start":range.start,
                "stream_end":range.end,
                "status":status,
                "issue_offset":range.start,
                "sha256":sha256,
            }),
        ),
    };
    if let SegmentKind::Frame {
        disposition: Some(disposition),
        ..
    } = segment
    {
        let fields = details.as_object_mut().ok_or("invalid frame details")?;
        fields.insert(
            "content_negative".into(),
            json!(matches!(disposition, Disposition::Negative)),
        );
        if let Disposition::Inconclusive {
            regions,
            region_bytes,
        } = disposition
        {
            if regions != 0 {
                fields.insert("omitted_regions".into(), json!(regions));
            }
            if region_bytes != 0 {
                fields.insert("omitted_region_bytes".into(), json!(region_bytes));
            }
        }
    }
    let node = case.add_mapped_bytes_node(node_kind, bytes, mappings, details)?;
    case.add_edge(Edge {
        from: input_node,
        to: node,
        relation: relation.to_owned(),
        status: EvidenceStatus::Hypothesis,
        reason: reason.to_owned(),
    })?;
    Ok(node)
}

/// Read the exact stored range from a compact or legacy materialized frame
pub(in crate::workbench) fn frame_stream_range(details: &Value) -> Option<ByteRange> {
    match details.get("framing_schema_version") {
        None if details.get("stream_start").is_none() && details.get("stream_end").is_none() => {
            serde_json::from_value(details.get("stream_range")?.clone()).ok()
        }
        Some(version) if version.as_u64() == Some(u64::from(FRAME_SCHEMA_VERSION)) => {
            if details.get("stream_range").is_some() {
                return None;
            }
            Some(ByteRange {
                start: usize::try_from(details.get("stream_start")?.as_u64()?).ok()?,
                end: usize::try_from(details.get("stream_end")?.as_u64()?).ok()?,
            })
        }
        _ => None,
    }
}
