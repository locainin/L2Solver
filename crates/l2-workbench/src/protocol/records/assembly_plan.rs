use super::{
    HeaderParseTemplate, RecordError, RecordGroupReceipt, RecordInput, RecordLimits, RecordSchema,
    assemble::PhysicalPart,
};
use std::fmt;

mod bound;
mod checkpoint;
mod compiler;

pub use bound::{BoundRecordAssemblyPlan, RecordAssemblyMaterializedLayout};
pub use checkpoint::RecordAssemblyPlanDescription;

use bound::{check_shared_inputs, ready_layouts, resolve_model_statuses};
use compiler::{PlanCompiler, cohort_input_count};

/// Header-derived parse templates for one semantic record interpretation
pub struct RecordAssemblyHeaderModel {
    schema: RecordSchema,
    limits: RecordLimits,
    templates: Vec<(usize, HeaderParseTemplate)>,
}

impl RecordAssemblyHeaderModel {
    /// Create a model from canonical header templates keyed by global cohort input index
    ///
    /// Template order defines this model's local input order and sequence tie order
    #[must_use]
    pub const fn new(
        schema: RecordSchema,
        limits: RecordLimits,
        templates: Vec<(usize, HeaderParseTemplate)>,
    ) -> Self {
        Self {
            schema,
            limits,
            templates,
        }
    }
}

impl fmt::Debug for RecordAssemblyHeaderModel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordAssemblyHeaderModel")
            .field("schema", &self.schema)
            .field("limits", &self.limits)
            .field("template_count", &self.templates.len())
            .finish()
    }
}

/// Status of one model after candidate headers and lengths are checked
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RecordAssemblyModelStatus {
    /// Every source frame matches the model's prepared input boundary
    Ready,
    /// A source frame length differs from the immutable prepared length
    InputLengthMismatch {
        /// Global cohort input index with the changed length
        input_index: usize,
    },
    /// A source frame differs inside bytes used by the model's parsed header
    PreservedHeaderMismatch {
        /// Global cohort input index with the changed header
        input_index: usize,
    },
}

/// Bounded work performed while compiling a shared physical assembly plan
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecordAssemblyPlanStats {
    /// Semantic record interpretations compiled
    pub models: usize,
    /// Semantic groups across all interpretations
    pub groups: usize,
    /// Distinct ordered payload-range recipes
    pub layouts: usize,
    /// Groups that reuse a layout already compiled for an earlier interpretation
    pub layout_reuses: usize,
    /// Conservative logical memory retained by the compiled plan
    pub retained_bytes: usize,
}

/// Work performed while binding and lazily materializing one candidate
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecordAssemblyBindStats {
    /// Preserved header bytes compared once for each referenced global cohort input
    pub prefix_bytes_checked: usize,
    /// Unique global input length and prefix checks performed
    pub shared_input_checks: usize,
    /// Per-model input checks needed after a shared input mismatch
    pub model_input_checks: usize,
    /// Model group references checked while exposing ready physical layouts
    pub layout_membership_checks: usize,
    /// Distinct physical layouts materialized so far
    pub materialized_layouts: usize,
    /// Payload bytes copied by materialization calls
    pub materialized_bytes: usize,
    /// Payload bytes hashed by materialization calls
    pub hashed_bytes: usize,
}

/// Immutable semantic models and their deduplicated physical payload layouts
pub struct RecordAssemblyPlan {
    input_count: usize,
    inputs: Vec<SharedInputExpectation>,
    models: Vec<CompiledModel>,
    layouts: Vec<PhysicalLayout>,
    stats: RecordAssemblyPlanStats,
}

impl fmt::Debug for RecordAssemblyPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordAssemblyPlan")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
struct SharedInputExpectation {
    global_input_index: usize,
    length: usize,
    preserved_prefix: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
struct CompiledInput {
    global_input_index: usize,
    shared_input_index: usize,
    expected_prefix_length: usize,
}

#[derive(Debug, Eq, PartialEq)]
struct CompiledModel {
    schema: RecordSchema,
    limits: RecordLimits,
    inputs: Vec<CompiledInput>,
    groups: Vec<CompiledGroup>,
}

#[derive(Debug, Eq, PartialEq)]
struct CompiledGroup {
    receipt: RecordGroupReceipt,
    layout_id: usize,
}

#[derive(Debug, Eq, PartialEq)]
struct PhysicalLayout {
    parts: Vec<PhysicalPart>,
    output_length: usize,
}

impl RecordAssemblyPlan {
    /// Compile header-derived models once and share equal byte layouts across them
    ///
    /// Models may use different ordered subsets of the cohort inputs. Each template index is
    /// global, while its order in the model defines local sequence tie order
    ///
    /// `maximum_retained_bytes` bounds both the compiled plan and temporary compilation
    /// workspace, so a model is rejected before its preparation allocations exceed the cap
    /// Workspace accounting estimates logical entries and buffers, excluding allocator metadata
    /// and capacity slack
    ///
    /// # Errors
    /// Rejects inconsistent input membership, templates, schemas, limits, or resource bounds
    pub fn compile_header_models(
        models: Vec<RecordAssemblyHeaderModel>,
        maximum_retained_bytes: usize,
    ) -> Result<Self, RecordError> {
        Self::compile_header_models_controlled(models, maximum_retained_bytes, None)
    }

    fn compile_header_models_controlled(
        models: Vec<RecordAssemblyHeaderModel>,
        maximum_retained_bytes: usize,
        mut control: Option<&mut dyn FnMut(usize) -> Result<(), RecordError>>,
    ) -> Result<Self, RecordError> {
        let input_count = cohort_input_count(&models, &mut control)?;
        let mut compiler = PlanCompiler::new(models.len(), maximum_retained_bytes);
        for model in models {
            if let Some(control) = &mut control {
                compiler.add_model(model, Some(&mut **control))?;
            } else {
                compiler.add_model(model, None)?;
            }
        }
        Ok(compiler.finish(input_count))
    }

    /// Return the number of semantic interpretations in the plan
    #[must_use]
    pub const fn model_count(&self) -> usize {
        self.models.len()
    }

    /// Return the number of distinct physical payload layouts
    #[must_use]
    pub const fn layout_count(&self) -> usize {
        self.layouts.len()
    }

    /// Return plan compilation and retained-memory counters
    #[must_use]
    pub const fn stats(&self) -> &RecordAssemblyPlanStats {
        &self.stats
    }

    /// Return the schema associated with one semantic model
    #[must_use]
    pub fn model_schema(&self, model_index: usize) -> Option<&RecordSchema> {
        self.models.get(model_index).map(|model| &model.schema)
    }

    /// Return a model-local input's global cohort index
    ///
    /// The local index follows the template order used to prepare receipt parts and sequence
    /// ties; it may differ from global cohort order
    #[must_use]
    pub fn model_input_global_index(
        &self,
        model_index: usize,
        local_input_index: usize,
    ) -> Option<usize> {
        self.models
            .get(model_index)?
            .inputs
            .get(local_input_index)
            .map(|input| input.global_input_index)
    }

    /// Return a conservative logical size for bounded cache accounting
    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.stats.retained_bytes
    }

    /// Check candidate input lengths and frozen header bytes once before any layout is copied
    ///
    /// # Errors
    /// Rejects a cohort too short to contain a referenced global index or allocation failure;
    /// model-specific mismatches are returned as status and do not invalidate other models
    pub fn bind<'plan, 'input>(
        &'plan self,
        inputs: &'plan [RecordInput<'input>],
    ) -> Result<BoundRecordAssemblyPlan<'plan, 'input>, RecordError> {
        if inputs.len() < self.input_count {
            return Err(RecordError::InvalidReport);
        }
        let mut stats = RecordAssemblyBindStats::default();
        let input_checks = check_shared_inputs(&self.inputs, inputs)?;
        stats.shared_input_checks = input_checks.checks;
        stats.prefix_bytes_checked = input_checks.prefix_bytes_checked;
        let (model_statuses, model_input_checks) = resolve_model_statuses(
            &self.models,
            &self.inputs,
            &input_checks.mismatches,
            input_checks.all_match,
        )?;
        stats.model_input_checks = model_input_checks;
        let (available_layouts, layout_membership_checks) = ready_layouts(
            &self.models,
            &model_statuses,
            self.layouts.len(),
            input_checks.all_match,
        )?;
        stats.layout_membership_checks = layout_membership_checks;
        let mut layout_digests = Vec::new();
        layout_digests
            .try_reserve_exact(self.layouts.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        layout_digests.resize_with(self.layouts.len(), || None);
        Ok(BoundRecordAssemblyPlan {
            plan: self,
            inputs,
            model_statuses,
            available_layouts,
            layout_digests,
            stats,
        })
    }
}
