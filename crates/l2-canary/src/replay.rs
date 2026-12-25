use std::collections::HashMap;

use crate::{CanaryIdentity, MAX_REPLAY_IDENTITIES, ReplayError, VerifiedCanary};

/// Bounded sequence tracking for authenticated canaries
///
/// The guard accepts only the opaque result of [`crate::verify`]
/// It stores identities and the newest sequence without payloads or secrets
#[derive(Clone, Debug, Default)]
pub struct ReplayGuard {
    entries: HashMap<CanaryIdentity, u64>,
}

impl ReplayGuard {
    /// Create an empty guard
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a sequence only when it increases for its identity tuple
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::NonIncreasing`] for a replay or stale sequence,
    /// or [`ReplayError::IdentityLimit`] when the bounded table is full
    pub fn accept(&mut self, canary: &VerifiedCanary) -> Result<(), ReplayError> {
        let identity = canary.identity();
        let sequence = canary.sequence();
        if let Some(previous) = self.entries.get_mut(&identity) {
            if sequence <= *previous {
                return Err(ReplayError::NonIncreasing {
                    previous: *previous,
                    sequence,
                });
            }
            *previous = sequence;
            return Ok(());
        }
        if self.entries.len() >= MAX_REPLAY_IDENTITIES {
            return Err(ReplayError::IdentityLimit {
                max: MAX_REPLAY_IDENTITIES,
            });
        }
        self.entries.insert(identity, sequence);
        Ok(())
    }

    /// Number of identity tuples currently retained
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no identity tuples have been accepted
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
