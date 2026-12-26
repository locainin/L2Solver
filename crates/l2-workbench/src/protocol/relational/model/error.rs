use std::{error::Error, fmt};

/// Search or evaluator failure from callback-based candidate retention
#[derive(Debug)]
#[non_exhaustive]
pub enum RelationalEvaluationError<E> {
    /// Candidate discovery or canonical replay failed
    Search(RelationalTransformError),
    /// The caller-provided evaluator failed
    Evaluator(E),
    /// The evaluator reported more work than remained in the shared search budget
    EvaluatorWorkLimit { requested: usize, remaining: usize },
}

impl<E> fmt::Display for RelationalEvaluationError<E>
where
    E: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Search(error) => write!(formatter, "relational search: {error}"),
            Self::Evaluator(error) => write!(formatter, "relational candidate evaluation: {error}"),
            Self::EvaluatorWorkLimit {
                requested,
                remaining,
            } => write!(
                formatter,
                "relational candidate evaluator used {requested} work bytes; {remaining} remained"
            ),
        }
    }
}

impl<E> Error for RelationalEvaluationError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Search(error) => Some(error),
            Self::Evaluator(error) => Some(error),
            Self::EvaluatorWorkLimit { .. } => None,
        }
    }
}

impl<E> From<RelationalTransformError> for RelationalEvaluationError<E> {
    fn from(error: RelationalTransformError) -> Self {
        Self::Search(error)
    }
}

/// Invalid sample, search plan, parser policy, or derivation execution
#[derive(Debug)]
pub enum RelationalTransformError {
    /// The selected search plan violates one of its explicit constraints
    InvalidPlan(&'static str),
    /// The input cohort violates one of its explicit constraints
    InvalidInput(&'static str),
    /// A sample is larger than the configured per-message bound
    RecordTooLarge {
        sample: u64,
        length: usize,
        maximum: usize,
    },
    /// Aggregate message bytes exceed the configured input bound
    TotalBytesTooLarge { total: usize, maximum: usize },
    /// The input contains more complete sessions than the configured bound
    TooManySessions { count: usize, maximum: usize },
    /// The input contains too many messages for one session
    TooManyRecords {
        session: u64,
        count: usize,
        maximum: usize,
    },
    /// A bounded allocation failed before a candidate report could be retained
    AllocationFailed,
    /// The canonical derivation executor rejected its explicit operation
    Derivation(crate::derivation::DerivationError),
    /// A frozen rule no longer satisfies its locators, transform, or parser
    RuleContradicted(String),
    /// Replay stopped because its caller supplied work allowance was insufficient
    RuleWorkLimit,
    /// The shared recovery job was cancelled or could not record progress
    Job(crate::job::JobError),
}

impl fmt::Display for RelationalTransformError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(message) | Self::InvalidInput(message) => {
                formatter.write_str(message)
            }
            Self::RecordTooLarge {
                sample,
                length,
                maximum,
            } => write!(
                formatter,
                "sample {sample} has {length} bytes; maximum is {maximum}"
            ),
            Self::TotalBytesTooLarge { total, maximum } => {
                write!(
                    formatter,
                    "relational input has {total} bytes; maximum is {maximum}"
                )
            }
            Self::TooManySessions { count, maximum } => {
                write!(
                    formatter,
                    "relational input has {count} sessions; maximum is {maximum}"
                )
            }
            Self::TooManyRecords {
                session,
                count,
                maximum,
            } => write!(
                formatter,
                "session {session} has {count} records; maximum is {maximum}"
            ),
            Self::AllocationFailed => {
                formatter.write_str("relational discovery could not reserve bounded storage")
            }
            Self::Derivation(error) => write!(formatter, "relational derivation: {error}"),
            Self::RuleContradicted(reason) => {
                write!(formatter, "relational rule contradicted: {reason}")
            }
            Self::RuleWorkLimit => {
                formatter.write_str("relational rule replay exceeded its work allowance")
            }
            Self::Job(error) => write!(formatter, "relational recovery job failed: {error}"),
        }
    }
}

impl Error for RelationalTransformError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Derivation(error) => Some(error),
            Self::Job(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::derivation::DerivationError> for RelationalTransformError {
    fn from(error: crate::derivation::DerivationError) -> Self {
        Self::Derivation(error)
    }
}

impl From<crate::job::JobError> for RelationalTransformError {
    fn from(error: crate::job::JobError) -> Self {
        Self::Job(error)
    }
}
