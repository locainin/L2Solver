//! Source-backed comparisons of caller-modeled neighbor snapshots

use std::fmt;

use crate::{RunId, neighbor::state::VerifiedStateRecord};

use super::{ArpAnnouncementKind, ArpScope};

/// A modeled snapshot pair failed a scope, source, or time check
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ArpSnapshotError {
    /// A record does not name the expected run
    RunMismatch,
    /// A record does not match the scope's observer, subject, or attachment
    ScopeMismatch,
    /// A source reports incomplete collection or lost records
    IncompleteSource,
    /// Local timestamps from different clock domains cannot be ordered
    ClockDomainMismatch,
    /// The first snapshot is not strictly earlier than the second
    InvalidTimeOrder,
}

impl fmt::Display for ArpSnapshotError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::RunMismatch => "state record run does not match",
            Self::ScopeMismatch => "state record does not match the ARP scope",
            Self::IncompleteSource => "state source is incomplete or lossy",
            Self::ClockDomainMismatch => "state record clock domains do not match",
            Self::InvalidTimeOrder => "state records are not strictly ordered",
        })
    }
}

impl std::error::Error for ArpSnapshotError {}

/// How the later modeled binding relates to the earlier snapshot and sender
///
/// These labels compare claims only and do not establish a cause or verdict
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModeledBindingRelation {
    /// The same present binding appears in both snapshots
    Unchanged,
    /// The binding changed to the distinct conflict sender's MAC
    MatchingConflict,
    /// The later snapshot explicitly claims no entry
    Absent,
    /// The later binding is present but matches neither preceding case
    OtherBinding,
}

/// Two checked, source-resolved claims compared without inferring causation
///
/// A source digest identifies exact bytes, not the source's author. Both
/// records remain unauthenticated caller claims, and their ordering does not
/// establish that a stimulus occurred between them. This value cannot prove
/// network activity, acceptance, rejection, or a protection verdict
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeledArpSnapshots {
    scope: ArpScope,
    before: VerifiedStateRecord,
    after: VerifiedStateRecord,
}

impl ModeledArpSnapshots {
    /// Check two source-resolved snapshots against one modeled ARP scope
    ///
    /// Both records must name the expected run and the scope's observer,
    /// observer interface, subject, and subject address. The expected run is
    /// caller context; the scope itself does not bind a run. Sources must claim
    /// complete, loss-free collection, and both timestamps must use one clock
    /// with the first strictly earlier than the second
    ///
    /// # Errors
    /// Rejects mismatched run or scope claims, incomplete or lossy sources,
    /// mixed clock domains, and equal or reversed timestamps
    pub fn new(
        run: RunId,
        scope: ArpScope,
        before: VerifiedStateRecord,
        after: VerifiedStateRecord,
    ) -> Result<Self, ArpSnapshotError> {
        for source_record in [before, after] {
            let record = source_record.record();
            if record.run_id != run {
                return Err(ArpSnapshotError::RunMismatch);
            }
            // The observer's attachment and subject's address define the claim
            if record.observer != scope.observer().id()
                || record.interface != scope.observer().interface()
                || record.subject != scope.subject().id()
                || record.address != scope.subject().binding().address()
            {
                return Err(ArpSnapshotError::ScopeMismatch);
            }
            let quality = source_record.quality();
            if !quality.complete || quality.dropped_records != 0 {
                return Err(ArpSnapshotError::IncompleteSource);
            }
        }
        let first = before.record().observed_at;
        let second = after.record().observed_at;
        // Ticks are comparable only when both sources name the same clock
        if first.domain() != second.domain() {
            return Err(ArpSnapshotError::ClockDomainMismatch);
        }
        if first.ticks() >= second.ticks() {
            return Err(ArpSnapshotError::InvalidTimeOrder);
        }
        Ok(Self {
            scope,
            before,
            after,
        })
    }

    /// Return the scope used to check the records
    #[must_use]
    pub const fn scope(self) -> ArpScope {
        self.scope
    }

    /// Return the first source-resolved modeled claim and its reference
    #[must_use]
    pub const fn before(self) -> VerifiedStateRecord {
        self.before
    }

    /// Return the second source-resolved modeled claim and its reference
    #[must_use]
    pub const fn after(self) -> VerifiedStateRecord {
        self.after
    }

    /// Compare the claimed bindings without interpreting their cause
    ///
    /// Absence takes precedence over equality, and unchanged present bindings
    /// take precedence over a sender MAC that was already present
    #[must_use]
    pub fn relation(self) -> ModeledBindingRelation {
        let Some(binding) = self.after.record().binding else {
            return ModeledBindingRelation::Absent;
        };
        // A preexisting sender binding remains unchanged rather than newly matching
        if self.before.record().binding == Some(binding) {
            ModeledBindingRelation::Unchanged
        } else if self.scope.kind() == ArpAnnouncementKind::Conflict
            && binding == self.scope.sender().binding().mac()
        {
            ModeledBindingRelation::MatchingConflict
        } else {
            ModeledBindingRelation::OtherBinding
        }
    }
}
