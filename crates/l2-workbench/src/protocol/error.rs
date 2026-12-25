use super::ProtocolError;
use std::{error::Error, fmt};

impl fmt::Display for ProtocolError {
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive Display formatting keeps every ProtocolError variant compiler-checked in one match"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientSamples { count } => write!(
                f,
                "protocol analysis needs at least four samples; received {count}"
            ),
            Self::InsufficientRuns { count } => write!(
                f,
                "framing bootstrap needs at least one contiguous run; received {count}"
            ),
            Self::TooManySamples { count, maximum } => {
                write!(f, "protocol sample count {count} exceeds {maximum}")
            }
            Self::TooManyCandidates { count, maximum } => {
                write!(f, "protocol candidate count {count} exceeds {maximum}")
            }
            Self::IncompleteContext { sample } => write!(
                f,
                "sample {sample} lacks the complete context supplied by other samples"
            ),
            Self::InsufficientSessionGroups { count } => write!(
                f,
                "protocol holdout needs at least two complete sessions; received {count}"
            ),
            Self::InvalidContext { sample } => write!(
                f,
                "sample {sample} has an invalid source, scope, or session context"
            ),
            Self::InvalidSourceIdentity => {
                f.write_str("reconstructed framing needs a nonempty matching source identity")
            }
            Self::InvalidBoundaryRange {
                start,
                end,
                run_length,
            } => write!(
                f,
                "source mapping interval {start}..{end} is outside the reconstructed run of length {run_length}"
            ),
            Self::MessageTooLarge {
                sample,
                length,
                maximum,
            } => write!(
                f,
                "sample {sample} has {length} bytes; maximum is {maximum}"
            ),
            Self::TotalBytesTooLarge { total, maximum } => {
                write!(f, "protocol analysis budget {total} exceeds {maximum}")
            }
            Self::RunTooLarge {
                sample,
                length,
                maximum,
            } => write!(
                f,
                "run sample {sample} has {length} bytes; scan limit is {maximum}"
            ),
            Self::InvalidSampleId { sample } => {
                write!(f, "sample identifier {sample} is zero or repeated")
            }
            Self::InvalidFieldWidth { width, maximum } => {
                write!(f, "field width {width} must be between 1 and {maximum}")
            }
            Self::InvalidFieldRange {
                offset,
                width,
                maximum,
            } => write!(
                f,
                "field {offset}+{width} exceeds the message boundary {maximum}"
            ),
            Self::InvalidLimits => f.write_str("protocol budgets must be positive"),
            Self::AllocationFailed => {
                f.write_str("protocol report could not allocate retained candidate ranges")
            }
            Self::NoFramingCandidates => f.write_str("at least one framing candidate is required"),
            Self::InvalidFramingCandidate => {
                f.write_str("framing candidates must be valid and distinct")
            }
            Self::ParserFinalized => f.write_str("stream message parser is finalized"),
            Self::InvalidParserState => {
                f.write_str("stream message parser checkpoint is inconsistent")
            }
            Self::OutOfOrderChunk {
                offset,
                next_offset,
            } => write!(
                f,
                "stream chunk starts at {offset}; expected offset {next_offset}"
            ),
            Self::IncompleteSourceMap => {
                f.write_str("source ranges do not cover every supplied stream byte")
            }
            Self::StreamOffsetOverflow => {
                f.write_str("stream offset or length cannot be represented")
            }
        }
    }
}

impl Error for ProtocolError {}
