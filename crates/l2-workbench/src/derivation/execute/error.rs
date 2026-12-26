use crate::derivation::OperandLocation;
use crate::job::MemoryError;
use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerivationError {
    InputTooLong {
        length: usize,
        limit: usize,
    },
    TooManySteps {
        count: usize,
        limit: usize,
    },
    TooManyConstraints {
        count: usize,
        limit: usize,
    },
    RecipeParametersTooLarge {
        limit: usize,
    },
    InvalidLimits,
    AllocationFailed,
    EvidenceCaseRequired {
        location: OperandLocation,
    },
    SelectedInputRequired {
        location: OperandLocation,
    },
    SelectedInputNodeMissing {
        node_id: u64,
    },
    SelectedInputBlobMissing {
        node_id: u64,
    },
    OperandNodeMissing {
        location: OperandLocation,
        node_id: u64,
    },
    OperandBlobMissing {
        location: OperandLocation,
        node_id: u64,
    },
    OperandRangeOverflow {
        location: OperandLocation,
        offset: u64,
        length: u64,
    },
    OperandRangeOutOfBounds {
        location: OperandLocation,
        offset: u64,
        length: u64,
        blob_length: usize,
    },
}

impl fmt::Display for DerivationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong { length, limit } => {
                write!(formatter, "input length {length} exceeds {limit} bytes")
            }
            Self::TooManySteps { count, limit } => {
                write!(formatter, "recipe has {count} steps; maximum is {limit}")
            }
            Self::TooManyConstraints { count, limit } => {
                write!(
                    formatter,
                    "recipe has {count} constraints; maximum is {limit}"
                )
            }
            Self::RecipeParametersTooLarge { limit } => {
                write!(formatter, "recipe parameters exceed {limit} bytes")
            }
            Self::InvalidLimits => formatter.write_str("derivation budgets must be positive"),
            Self::AllocationFailed => {
                formatter.write_str("derivation could not allocate the configured result")
            }
            Self::EvidenceCaseRequired { location } => write!(
                formatter,
                "derivation {} contains a node-range operand and requires an evidence case",
                format_operand_location(*location),
            ),
            Self::SelectedInputRequired { location } => write!(
                formatter,
                "derivation {} contains a selected-input-relative operand and requires a selected input node and evidence case",
                format_operand_location(*location),
            ),
            Self::SelectedInputNodeMissing { node_id } => {
                write!(formatter, "selected input node {node_id} is missing")
            }
            Self::SelectedInputBlobMissing { node_id } => write!(
                formatter,
                "selected input node {node_id} has no retained blob"
            ),
            Self::OperandNodeMissing { location, node_id } => write!(
                formatter,
                "derivation {} references missing operand node {node_id}",
                format_operand_location(*location),
            ),
            Self::OperandBlobMissing { location, node_id } => write!(
                formatter,
                "derivation {} operand node {node_id} has no retained blob",
                format_operand_location(*location),
            ),
            Self::OperandRangeOverflow {
                location,
                offset,
                length,
            } => write!(
                formatter,
                "derivation {} operand range {offset}+{length} overflows",
                format_operand_location(*location),
            ),
            Self::OperandRangeOutOfBounds {
                location,
                offset,
                length,
                blob_length,
            } => write!(
                formatter,
                "derivation {} operand range {offset}+{length} exceeds retained blob length {blob_length}",
                format_operand_location(*location),
            ),
        }
    }
}

impl Error for DerivationError {}

#[derive(Debug)]
pub enum AdmittedDerivationError {
    Derivation(DerivationError),
    Memory(MemoryError),
    UnsupportedOperation,
}

impl fmt::Display for AdmittedDerivationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Derivation(error) => write!(formatter, "derivation failed: {error}"),
            Self::Memory(error) => write!(formatter, "derivation admission failed: {error}"),
            Self::UnsupportedOperation => formatter.write_str("unsupported admitted recipe"),
        }
    }
}

impl Error for AdmittedDerivationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Derivation(error) => Some(error),
            Self::Memory(error) => Some(error),
            Self::UnsupportedOperation => None,
        }
    }
}

pub(super) enum EngineError<E> {
    Derivation(DerivationError),
    Admission(E),
}

fn format_operand_location(location: OperandLocation) -> String {
    match location {
        OperandLocation::Step { step_index } => format!("step {step_index}"),
        OperandLocation::Constraint { constraint_index } => {
            format!("constraint {constraint_index}")
        }
    }
}
