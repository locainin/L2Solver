use super::super::super::model::{
    RelationalFalsification, RelationalSessionCheck, RelationalTransformError,
};
use super::super::input::SessionGroup;
use super::failed_check;

pub(super) enum LocateFailure {
    SeedMessageCount {
        seed_sample: Option<u64>,
        observed: usize,
    },
    MissingSeedLength {
        seed_sample: u64,
    },
    SeedLengthExceedsLimit {
        seed_sample: u64,
        length: usize,
        limit: usize,
    },
    SeedLengthMismatch {
        seed_sample: u64,
        expected: usize,
        observed: Option<u64>,
    },
    SeedRangeOverflow {
        seed_sample: u64,
    },
    SeedRangeUnavailable {
        seed_sample: u64,
    },
    NoPayloadMessages {
        seed_sample: u64,
    },
    PayloadRangeUnavailable {
        seed_sample: u64,
        payload_samples: Vec<u64>,
    },
    EmptyPayloadRange {
        seed_sample: u64,
        payload_samples: Vec<u64>,
    },
    PayloadLengthExceedsLimit {
        seed_sample: u64,
        payload_samples: Vec<u64>,
        length: usize,
        limit: usize,
    },
    PayloadLengthMismatch {
        seed_sample: u64,
        payload_samples: Vec<u64>,
        expected: usize,
        observed: Option<u64>,
    },
}

impl LocateFailure {
    pub(super) fn into_contradiction(self) -> RelationalTransformError {
        let message = match self {
            Self::SeedMessageCount { observed, .. } => {
                format!("seed locator selected {observed} messages")
            }
            Self::MissingSeedLength { .. } => "seed locator has no fixed seed length".to_owned(),
            Self::SeedLengthExceedsLimit { length, limit, .. } => {
                format!("seed length {length} exceeds replay limit {limit}")
            }
            Self::SeedLengthMismatch {
                expected, observed, ..
            } => format!("seed length field decoded to {observed:?}, expected {expected}"),
            Self::SeedRangeOverflow { .. } => "seed range overflowed".to_owned(),
            Self::SeedRangeUnavailable { .. } => "located seed range is unavailable".to_owned(),
            Self::NoPayloadMessages { .. } => "payload locator selected no messages".to_owned(),
            Self::PayloadRangeUnavailable { .. } => {
                "located payload range is unavailable".to_owned()
            }
            Self::EmptyPayloadRange { .. } => "located payload range is empty".to_owned(),
            Self::PayloadLengthExceedsLimit { length, limit, .. } => {
                format!("payload length {length} exceeds replay limit {limit}")
            }
            Self::PayloadLengthMismatch {
                expected, observed, ..
            } => format!("payload length field decoded to {observed:?}, expected {expected}"),
        };
        RelationalTransformError::RuleContradicted(message)
    }

    pub(super) fn into_session_check(self, group: &SessionGroup) -> RelationalSessionCheck {
        match self {
            Self::SeedMessageCount {
                seed_sample,
                observed,
            } => failed_check(
                group,
                seed_sample,
                Vec::new(),
                RelationalFalsification::SeedMessageCount { observed },
            ),
            Self::MissingSeedLength { seed_sample }
            | Self::SeedLengthExceedsLimit { seed_sample, .. }
            | Self::SeedRangeOverflow { seed_sample }
            | Self::SeedRangeUnavailable { seed_sample } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::SeedRangeUnavailable,
            ),
            Self::SeedLengthMismatch {
                seed_sample,
                expected,
                observed,
            } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::SeedLengthMismatch { expected, observed },
            ),
            Self::NoPayloadMessages { seed_sample } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::NoPayloadMessages,
            ),
            Self::PayloadRangeUnavailable {
                seed_sample,
                payload_samples,
            }
            | Self::EmptyPayloadRange {
                seed_sample,
                payload_samples,
            }
            | Self::PayloadLengthExceedsLimit {
                seed_sample,
                payload_samples,
                ..
            } => failed_check(
                group,
                Some(seed_sample),
                payload_samples,
                RelationalFalsification::EmptyPayloadRange,
            ),
            Self::PayloadLengthMismatch {
                seed_sample,
                payload_samples,
                expected,
                observed,
            } => failed_check(
                group,
                Some(seed_sample),
                payload_samples,
                RelationalFalsification::PayloadLengthMismatch { expected, observed },
            ),
        }
    }
}
