use super::super::{
    HeaderParseTemplate, ParsedRecord, RecordAssemblyPart, RecordError, RecordGroupReceipt,
    RecordLimits, RecordSchema,
    assemble::{
        AssemblyPlanBudget, PhysicalPart, PreparedGroup, PreparedRecordGroups, RecordMetadataInput,
        prepare_record_groups,
    },
    parse::{validate_limits, validate_schema},
};
use super::{
    CompiledGroup, CompiledInput, CompiledModel, PhysicalLayout, RecordAssemblyHeaderModel,
    RecordAssemblyPlan, RecordAssemblyPlanStats, SharedInputExpectation,
};
use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
};

pub(super) fn cohort_input_count(
    models: &[RecordAssemblyHeaderModel],
    control: &mut Option<&mut dyn FnMut(usize) -> Result<(), RecordError>>,
) -> Result<usize, RecordError> {
    let mut maximum = None;
    for model in models {
        for (index, _) in &model.templates {
            if let Some(control) = control.as_deref_mut() {
                control(std::mem::size_of::<usize>())?;
            }
            maximum = Some(maximum.map_or(*index, |prior: usize| prior.max(*index)));
        }
    }
    maximum
        .and_then(|index| index.checked_add(1))
        .ok_or(RecordError::InvalidReport)
}

const fn minimum_model_bytes(input_count: usize) -> usize {
    std::mem::size_of::<CompiledModel>()
        .saturating_add(input_count.saturating_mul(std::mem::size_of::<CompiledInput>()))
}

pub(super) struct PlanCompiler {
    maximum_retained_bytes: usize,
    retained_bytes: usize,
    compiler_workspace_bytes: usize,
    shared_inputs: Vec<SharedInputExpectation>,
    compiled_models: Vec<CompiledModel>,
    layouts: Vec<PhysicalLayout>,
    layout_buckets: HashMap<u64, Vec<usize>>,
    shared_input_lookup: HashMap<usize, usize>,
    stats: RecordAssemblyPlanStats,
}

impl PlanCompiler {
    pub(super) fn new(model_count: usize, maximum_retained_bytes: usize) -> Self {
        Self {
            maximum_retained_bytes,
            retained_bytes: std::mem::size_of::<RecordAssemblyPlan>(),
            compiler_workspace_bytes: 0,
            shared_inputs: Vec::new(),
            compiled_models: Vec::new(),
            layouts: Vec::new(),
            layout_buckets: HashMap::new(),
            shared_input_lookup: HashMap::new(),
            stats: RecordAssemblyPlanStats {
                models: model_count,
                ..RecordAssemblyPlanStats::default()
            },
        }
    }

    pub(super) fn add_model(
        &mut self,
        model: RecordAssemblyHeaderModel,
        control: Option<&mut dyn FnMut(usize) -> Result<(), RecordError>>,
    ) -> Result<(), RecordError> {
        let RecordAssemblyHeaderModel {
            schema,
            limits,
            templates,
        } = model;
        validate_limits(limits)?;
        validate_schema(&schema, limits)?;
        let base_bytes = self
            .retained_bytes
            .saturating_add(self.compiler_workspace_bytes)
            .saturating_add(minimum_model_bytes(templates.len()));
        let mut budget = AssemblyPlanBudget::new(base_bytes, self.maximum_retained_bytes, control)?;
        let frames = indexed_templates(&schema, limits, templates, &mut budget)?;
        update_shared_expectations(
            &mut self.shared_inputs,
            &mut self.shared_input_lookup,
            &frames,
            &mut budget,
            &mut self.retained_bytes,
            &mut self.compiler_workspace_bytes,
        )?;

        let prepared = prepare_model_groups(
            &frames,
            schema.sequence_base,
            schema.terminal_sequence,
            limits,
            &mut budget,
        )?;
        let compiled_inputs = compile_inputs(&frames, &self.shared_input_lookup, &mut budget)?;
        let compiled_groups = self.compile_groups(prepared.groups, &frames, &mut budget)?;
        let model_bytes = std::mem::size_of::<CompiledModel>()
            .saturating_add(
                compiled_inputs
                    .len()
                    .saturating_mul(std::mem::size_of::<CompiledInput>()),
            )
            .saturating_add(compiled_groups.iter().fold(0_usize, |total, group| {
                total
                    .saturating_add(std::mem::size_of::<CompiledGroup>())
                    .saturating_add(receipt_retained_bytes(&group.receipt))
            }));
        self.compiled_models
            .try_reserve(1)
            .map_err(|_| RecordError::AllocationFailed)?;
        self.compiled_models.push(CompiledModel {
            schema,
            limits,
            inputs: compiled_inputs,
            groups: compiled_groups,
        });
        self.retained_bytes = self.retained_bytes.saturating_add(model_bytes);
        Ok(())
    }

    fn compile_groups(
        &mut self,
        groups: Vec<PreparedGroup>,
        frames: &[IndexedTemplate],
        budget: &mut AssemblyPlanBudget,
    ) -> Result<Vec<CompiledGroup>, RecordError> {
        let compiled_group_bytes = std::mem::size_of::<CompiledGroup>()
            .checked_mul(groups.len())
            .ok_or_else(|| budget.overflow_error())?;
        budget.charge_workspace(compiled_group_bytes)?;
        let mut compiled = Vec::new();
        compiled
            .try_reserve_exact(groups.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        for group in groups {
            budget.checkpoint(std::mem::size_of::<PreparedGroup>())?;
            let PreparedGroup {
                receipt,
                layout,
                output_length,
            } = group;
            let layout = globalize_layout(layout, frames, budget)?;
            let layout_id = self.intern_layout(layout, output_length, budget)?;
            compiled.push(CompiledGroup { receipt, layout_id });
            self.stats.groups = self.stats.groups.saturating_add(1);
        }
        Ok(compiled)
    }

    fn intern_layout(
        &mut self,
        parts: Vec<PhysicalPart>,
        output_length: usize,
        budget: &mut AssemblyPlanBudget,
    ) -> Result<usize, RecordError> {
        let parts_bytes = parts
            .len()
            .saturating_mul(std::mem::size_of::<PhysicalPart>());
        budget.checkpoint(parts_bytes)?;
        let hash = layout_hash(&parts);
        if let Some(layout_ids) = self.layout_buckets.get(&hash)
            && let Some(layout_id) = layout_ids.iter().copied().find(|layout_id| {
                self.layouts
                    .get(*layout_id)
                    .is_some_and(|layout| layout.parts == parts)
            })
        {
            self.stats.layout_reuses = self.stats.layout_reuses.saturating_add(1);
            return Ok(layout_id);
        }
        let layout_id = self.layouts.len();
        let new_bucket = !self.layout_buckets.contains_key(&hash);
        let bucket_workspace_bytes = std::mem::size_of::<usize>().saturating_add(if new_bucket {
            std::mem::size_of::<(u64, Vec<usize>)>()
                .saturating_add(4_usize.saturating_mul(std::mem::size_of::<usize>()))
        } else {
            0
        });
        // The layout enters the final plan; the bucket storage stays in the compiler
        let bucket_bytes =
            std::mem::size_of::<PhysicalLayout>().saturating_add(bucket_workspace_bytes);
        budget.charge_workspace(bucket_bytes)?;
        if new_bucket {
            self.layout_buckets
                .try_reserve(1)
                .map_err(|_| RecordError::AllocationFailed)?;
        }
        let bucket = self.layout_buckets.entry(hash).or_default();
        bucket
            .try_reserve(1)
            .map_err(|_| RecordError::AllocationFailed)?;
        self.layouts
            .try_reserve(1)
            .map_err(|_| RecordError::AllocationFailed)?;
        bucket.push(layout_id);
        self.layouts.push(PhysicalLayout {
            parts,
            output_length,
        });
        self.retained_bytes = self
            .retained_bytes
            .saturating_add(std::mem::size_of::<PhysicalLayout>())
            .saturating_add(parts_bytes);
        self.compiler_workspace_bytes = self
            .compiler_workspace_bytes
            .saturating_add(bucket_workspace_bytes);
        Ok(layout_id)
    }

    pub(super) fn finish(mut self, input_count: usize) -> RecordAssemblyPlan {
        self.stats.layouts = self.layouts.len();
        self.stats.retained_bytes = self.retained_bytes;
        RecordAssemblyPlan {
            input_count,
            inputs: self.shared_inputs,
            models: self.compiled_models,
            layouts: self.layouts,
            stats: self.stats,
        }
    }
}

fn compile_inputs(
    frames: &[IndexedTemplate],
    shared_input_lookup: &HashMap<usize, usize>,
    budget: &mut AssemblyPlanBudget<'_>,
) -> Result<Vec<CompiledInput>, RecordError> {
    let mut inputs = Vec::new();
    inputs
        .try_reserve_exact(frames.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for frame in frames {
        budget.checkpoint(std::mem::size_of::<CompiledInput>())?;
        let shared_input_index = shared_input_lookup
            .get(&frame.global_input_index)
            .copied()
            .ok_or(RecordError::InvalidReport)?;
        inputs.push(CompiledInput {
            global_input_index: frame.global_input_index,
            shared_input_index,
            expected_prefix_length: frame.preserved_header.len(),
        });
    }
    Ok(inputs)
}

struct IndexedTemplate {
    global_input_index: usize,
    input_length: usize,
    preserved_header: Vec<u8>,
    records: Vec<ParsedRecord>,
}

fn prepare_model_groups(
    frames: &[IndexedTemplate],
    sequence_base: u64,
    terminal_sequence: Option<u64>,
    limits: RecordLimits,
    budget: &mut AssemblyPlanBudget,
) -> Result<PreparedRecordGroups, RecordError> {
    let metadata_workspace = std::mem::size_of::<RecordMetadataInput<'_>>()
        .checked_mul(frames.len())
        .ok_or_else(|| budget.overflow_error())?;
    budget.charge_workspace(metadata_workspace)?;
    let mut metadata_inputs = Vec::new();
    metadata_inputs
        .try_reserve_exact(frames.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for (input_index, frame) in frames.iter().enumerate() {
        budget.checkpoint(std::mem::size_of::<RecordMetadataInput<'_>>())?;
        metadata_inputs.push(RecordMetadataInput {
            input_index,
            input_length: frame.input_length,
            records: &frame.records,
        });
    }
    let prepared = prepare_record_groups(
        &metadata_inputs,
        sequence_base,
        terminal_sequence,
        limits,
        budget,
    );
    drop(metadata_inputs);
    budget.release_workspace(metadata_workspace);
    prepared
}

fn indexed_templates(
    schema: &RecordSchema,
    limits: RecordLimits,
    templates: Vec<(usize, HeaderParseTemplate)>,
    budget: &mut AssemblyPlanBudget,
) -> Result<Vec<IndexedTemplate>, RecordError> {
    if templates.is_empty() {
        return Err(RecordError::InvalidReport);
    }
    let frame_storage = std::mem::size_of::<IndexedTemplate>()
        .checked_mul(templates.len())
        .ok_or_else(|| budget.overflow_error())?;
    let seen_input_storage = std::mem::size_of::<usize>()
        .checked_mul(templates.len())
        .and_then(|bytes| bytes.checked_mul(2))
        .ok_or_else(|| budget.overflow_error())?;
    let indexed_workspace = frame_storage
        .checked_add(seen_input_storage)
        .ok_or_else(|| budget.overflow_error())?;
    budget.charge_workspace(indexed_workspace)?;
    let mut seen_inputs = HashSet::new();
    seen_inputs
        .try_reserve(templates.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(templates.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for (input_index, template) in templates {
        budget.checkpoint(std::mem::size_of::<IndexedTemplate>())?;
        if !seen_inputs.insert(input_index) {
            return Err(RecordError::InvalidReport);
        }
        let parts = template.into_parts();
        if parts.schema != *schema || parts.limits != limits {
            return Err(RecordError::InvalidReport);
        }
        frames.push(IndexedTemplate {
            global_input_index: input_index,
            input_length: parts.input_length,
            preserved_header: parts.preserved_header,
            records: parts.records,
        });
    }
    budget.release_workspace(seen_input_storage);
    Ok(frames)
}

fn update_shared_expectations(
    shared: &mut Vec<SharedInputExpectation>,
    shared_lookup: &mut HashMap<usize, usize>,
    frames: &[IndexedTemplate],
    budget: &mut AssemblyPlanBudget,
    retained_bytes: &mut usize,
    compiler_workspace_bytes: &mut usize,
) -> Result<(), RecordError> {
    for frame in frames {
        budget.checkpoint(frame.preserved_header.len())?;
        let global_index = frame.global_input_index;
        if let Some(shared_index) = shared_lookup.get(&global_index).copied() {
            let expected = shared
                .get_mut(shared_index)
                .ok_or(RecordError::InvalidReport)?;
            if expected.length != frame.input_length {
                return Err(RecordError::InvalidReport);
            }
            let common_length = expected
                .preserved_prefix
                .len()
                .min(frame.preserved_header.len());
            let left = expected
                .preserved_prefix
                .get(..common_length)
                .ok_or(RecordError::InvalidReport)?;
            let right = frame
                .preserved_header
                .get(..common_length)
                .ok_or(RecordError::InvalidReport)?;
            for (first, second) in left.chunks(64 * 1024).zip(right.chunks(64 * 1024)) {
                budget.checkpoint(0)?;
                if first != second {
                    return Err(RecordError::InvalidReport);
                }
            }
            if frame.preserved_header.len() > expected.preserved_prefix.len() {
                let additional = frame
                    .preserved_header
                    .len()
                    .saturating_sub(expected.preserved_prefix.len());
                budget.charge_workspace(frame.preserved_header.len())?;
                expected.preserved_prefix = try_clone_bytes(&frame.preserved_header, budget)?;
                budget.release_workspace(frame.preserved_header.len());
                budget.retain(additional)?;
                *retained_bytes = (*retained_bytes).saturating_add(additional);
            }
        } else {
            let additional = std::mem::size_of::<SharedInputExpectation>()
                .saturating_add(frame.preserved_header.len());
            // The map remains live across models, so charge it before reserving an entry
            let lookup_workspace = std::mem::size_of::<(usize, usize)>()
                .saturating_add(4_usize.saturating_mul(std::mem::size_of::<usize>()));
            budget.retain(additional)?;
            budget.charge_workspace(lookup_workspace)?;
            shared
                .try_reserve(1)
                .map_err(|_| RecordError::AllocationFailed)?;
            shared_lookup
                .try_reserve(1)
                .map_err(|_| RecordError::AllocationFailed)?;
            *compiler_workspace_bytes =
                (*compiler_workspace_bytes).saturating_add(lookup_workspace);
            let shared_index = shared.len();
            shared.push(SharedInputExpectation {
                global_input_index: global_index,
                length: frame.input_length,
                preserved_prefix: try_clone_bytes(&frame.preserved_header, budget)?,
            });
            *retained_bytes = (*retained_bytes).saturating_add(additional);
            if shared_lookup.insert(global_index, shared_index).is_some() {
                return Err(RecordError::InvalidReport);
            }
        }
    }
    Ok(())
}

fn globalize_layout(
    mut layout: Vec<PhysicalPart>,
    frames: &[IndexedTemplate],
    budget: &mut AssemblyPlanBudget<'_>,
) -> Result<Vec<PhysicalPart>, RecordError> {
    for part in &mut layout {
        budget.checkpoint(std::mem::size_of::<PhysicalPart>())?;
        part.input_index = frames
            .get(part.input_index)
            .ok_or(RecordError::InvalidReport)?
            .global_input_index;
    }
    Ok(layout)
}

fn layout_hash(layout: &[PhysicalPart]) -> u64 {
    let mut hasher = DefaultHasher::new();
    layout.hash(&mut hasher);
    hasher.finish()
}

fn try_clone_bytes(
    bytes: &[u8],
    budget: &mut AssemblyPlanBudget<'_>,
) -> Result<Vec<u8>, RecordError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for chunk in bytes.chunks(64 * 1024) {
        budget.checkpoint(chunk.len())?;
        copy.extend_from_slice(chunk);
    }
    Ok(copy)
}

const fn receipt_retained_bytes(receipt: &RecordGroupReceipt) -> usize {
    receipt
        .identifier
        .len()
        .saturating_add(
            receipt
                .parts
                .len()
                .saturating_mul(std::mem::size_of::<RecordAssemblyPart>()),
        )
        .saturating_add(
            receipt
                .missing_sequences
                .len()
                .saturating_mul(std::mem::size_of::<u64>()),
        )
        .saturating_add(
            receipt
                .duplicate_sequences
                .len()
                .saturating_mul(std::mem::size_of::<u64>()),
        )
        .saturating_add(
            receipt
                .sequences_before_base
                .len()
                .saturating_mul(std::mem::size_of::<u64>()),
        )
        .saturating_add(
            receipt
                .sequences_after_terminal
                .len()
                .saturating_mul(std::mem::size_of::<u64>()),
        )
}
