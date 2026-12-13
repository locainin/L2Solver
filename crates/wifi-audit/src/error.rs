use core::fmt;

/// Invalid wireless policy or assessment input
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditError {
    InvalidPolicy(&'static str),
    PolicyLimit {
        field: &'static str,
        count: usize,
        maximum: usize,
    },
    AssessmentLimit {
        field: &'static str,
        count: usize,
        maximum: usize,
    },
    UnknownActiveCheck(String),
    DuplicateActiveCheck(&'static str),
    InvalidActiveObservation(&'static str),
    ActiveBudgetExceeded {
        check: &'static str,
        field: &'static str,
        actual: u64,
        limit: u64,
    },
    InsufficientActiveAgents {
        check: &'static str,
        actual: u8,
        required: u8,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => write!(formatter, "invalid wireless policy: {reason}"),
            Self::PolicyLimit {
                field,
                count,
                maximum,
            } => write!(
                formatter,
                "wireless policy {field} count {count} exceeds limit {maximum}"
            ),
            Self::AssessmentLimit {
                field,
                count,
                maximum,
            } => write!(
                formatter,
                "wireless assessment {field} count {count} exceeds limit {maximum}"
            ),
            Self::UnknownActiveCheck(id) => {
                write!(formatter, "unknown active wireless check: {id}")
            }
            Self::DuplicateActiveCheck(id) => {
                write!(formatter, "duplicate active wireless check: {id}")
            }
            Self::InvalidActiveObservation(reason) => {
                write!(formatter, "invalid active wireless observation: {reason}")
            }
            Self::ActiveBudgetExceeded {
                check,
                field,
                actual,
                limit,
            } => write!(
                formatter,
                "active wireless check {check} {field} {actual} exceeds budget {limit}"
            ),
            Self::InsufficientActiveAgents {
                check,
                actual,
                required,
            } => write!(
                formatter,
                "active wireless check {check} used {actual} agents, requiring at least {required}"
            ),
        }
    }
}

impl std::error::Error for AuditError {}
