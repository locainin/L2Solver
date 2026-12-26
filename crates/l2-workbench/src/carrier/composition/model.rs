use super::encode::validate_recipe;
use crate::{
    carrier::{
        BitOrder, NumericByteOrder,
        model::{Ambiguity, CarrierError, FieldWidth, OmissionReason, Rule},
    },
    derivation,
    evidence::SourceRange,
    hypothesis,
};
use serde::{Deserialize, Serialize};

/// Maximum number of caller-selected observations in one composition
pub const MAX_COMPOSITION_PARTS: usize = 4096;

/// Explicit byte, numeric, or bit representation for one projected value
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompositionEncoding {
    /// Copy the selected byte value as-is
    Bytes,
    /// Encode a complete unsigned number at an exact width and byte order
    Unsigned {
        width: FieldWidth,
        byte_order: NumericByteOrder,
    },
    /// Apply checked integer arithmetic to an explicit length value before encoding it
    LengthArithmetic {
        operation: LengthArithmetic,
        operand: u64,
        width: FieldWidth,
        byte_order: NumericByteOrder,
    },
    /// Pack a logical bit sequence in an explicit output order
    Bits {
        order: BitOrder,
        padding: PartialBytePadding,
    },
}

/// Checked integer operation for a whole-message or explicit length-field value
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LengthArithmetic {
    Add,
    Subtract,
    Multiply,
    Divide,
}

/// Explicit handling for a final partial output byte
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialBytePadding {
    /// Reject a bit sequence whose length is not divisible by eight
    Reject,
    /// Set every unused output bit to zero
    ZeroFill,
    /// Set every unused output bit to one
    OneFill,
}

/// One exact value selected from an extraction observation
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompositionField {
    /// Exact projected sample bytes
    Bytes,
    /// Full unsigned length, order, or numeric value
    Unsigned,
    /// Logical source bits in their extracted order
    Bits,
    /// Original bytes of one DNS label
    DnsRaw,
    /// Caller-selected DNS label comparison bytes
    DnsComparison,
    /// One zero-or-one byte for each ASCII letter's case
    Capitalization,
    /// Exact tick delta from an adjacent measured interval
    TimingDeltaTicks,
    /// Caller-provided sequence value for the earlier event
    TimingFromSequence,
    /// Caller-provided sequence value for the later event
    TimingToSequence,
    /// Exact source ticks for the earlier event
    TimingFromTicks,
    /// Exact source ticks for the later event
    TimingToTicks,
}

/// One caller-selected observation and its complete output encoding
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionPart {
    /// Exact caller sample identifiers in observation order
    pub sample_ids: Vec<u64>,
    /// Extraction rule, including its offsets and source bit order
    pub rule: Rule,
    /// Component selector for repeated values such as DNS labels
    pub component_index: Option<usize>,
    /// Value within the matching observation
    pub field: CompositionField,
    /// Explicit conversion from the selected value to output bytes
    pub encoding: CompositionEncoding,
}

/// Ordered, replayable recipe for assembling selected carrier values
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionRecipe {
    /// Caller-selected projected values in output order
    pub parts: Vec<CompositionPart>,
}

/// Result for one selected part, including exact source provenance
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompositionPartStatus {
    /// One exact observation was encoded
    Encoded,
    /// No matching observation was retained
    Missing { omission: Option<OmissionReason> },
    /// The observation exists but its selected field has no exact value
    Unresolved { omission: Option<OmissionReason> },
    /// Source or event attribution has multiple caller-retained candidates
    Ambiguous,
}

/// Provenance and output position for one recipe part
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionPartReceipt {
    /// Zero-based recipe part position
    pub part_index: usize,
    /// Exact extraction observation, if one was retained
    pub observation_id: Option<u64>,
    /// Source ranges that support the selected value
    pub ranges: Vec<SourceRange>,
    /// Identity uncertainty retained from extraction
    pub ambiguity: Option<Ambiguity>,
    /// Whether a value was selected, omitted, or unresolved
    pub status: CompositionPartStatus,
    /// Logical bit count before explicit final-byte padding
    pub logical_bit_length: Option<usize>,
    /// Encoded byte count, even when another part prevents composition
    pub encoded_length: Option<usize>,
    /// Output offset, present only when the whole recipe is complete
    pub composed_offset: Option<usize>,
}

/// Replay recipe, per-part provenance, and digest for composed bytes
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionReceipt {
    /// Exact caller composition recipe
    pub recipe: CompositionRecipe,
    /// Whether the source extraction report was complete
    pub extraction_complete: bool,
    /// True only when extraction and every selected part are complete
    pub complete: bool,
    /// Per-part source provenance and encoded output spans
    pub parts: Vec<CompositionPartReceipt>,
    /// Encoded output size, absent when composition is incomplete
    pub output_length: Option<usize>,
    /// Content digest for the fully composed byte stream
    pub output_sha256: Option<String>,
}

/// In-memory composed bytes with a serializable provenance receipt
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompositionOutcome {
    /// Audit record for the selected and encoded observations
    pub(super) receipt: CompositionReceipt,
    pub(super) bytes: Option<Vec<u8>>,
}

impl CompositionOutcome {
    /// Return the immutable receipt bound to these composed bytes
    #[must_use]
    pub const fn receipt(&self) -> &CompositionReceipt {
        &self.receipt
    }

    /// Return composed bytes only when every selected part resolved
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        self.bytes.as_deref()
    }
}

impl CompositionRecipe {
    /// Validate selector bounds and every explicit field-to-encoding pair
    ///
    /// # Errors
    /// Rejects empty selectors, too many parts, or incompatible rule and encoding choices
    pub fn validate(&self) -> Result<(), CarrierError> {
        validate_recipe(self)
    }
}

/// Search result bound to the exact composition recipe and source ranges
#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComposedSearchOutcome {
    /// Composition input and exact source provenance
    pub composition: CompositionReceipt,
    /// Candidate recipes and independent checks run on composed bytes
    pub search: hypothesis::SearchReport,
}

/// Derivation result bound to the exact composition recipe and source ranges
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComposedDerivationOutcome {
    /// Composition input and exact source provenance
    pub composition: CompositionReceipt,
    /// Complete caller-specified operation sequence and constraints
    pub recipe: derivation::Recipe,
    /// Exact result of applying the recipe to composed bytes
    pub derivation: derivation::DerivationReport,
}
