//! Shared progress and cancellation state for one recovery job

pub mod cache;
pub mod checkpoint_bytes;
pub mod checkpoint_relational_output;

mod cache_fallback;
mod json_memory;
mod memory;
mod model;
mod recovery_transition;
mod resource_plan;

pub use cache_fallback::{
    CacheFallbackKind, CacheFallbackRecord, CacheFallbackSummary, CacheStage,
};
pub use json_memory::{JsonMemoryAdmission, JsonMemoryError, admit_json};
pub(crate) use memory::LeaseAllocError;
pub use memory::{
    BufferedCase, BufferedCaseSnapshot, CgroupMemoryEvents, CgroupMemorySnapshot, MemoryBudget,
    MemoryClass, MemoryError, MemoryLease, MemorySnapshot, MemoryWorkingSet, ProcessWorkingSet,
    SystemMemorySnapshot, WorkingSetSnapshot,
};
pub use model::{
    Counter, Job, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState,
    WorkSnapshot,
};

pub use recovery_transition::{
    MAX_RECOVERY_FUNNEL_INPUTS, RecoveryArtifactSample, RecoveryCandidateSample,
    RecoveryCohortReason, RecoveryCohortSample, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
    RecoveryPublicationSample, RecoveryPublicationSourceBasis, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionRecord, RecoveryTransitionSample,
    RecoveryTransitionSourceRange, RecoveryTransitionStage, RecoveryTransitionSummary,
};

pub use resource_plan::{
    HostCapacity, InputSize, ObjectLimitMode, ResourceLimits, ResourcePlan, ResourcePlanError,
    workspace_capacity,
};

pub(super) fn deserialize_bounded_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
    overflow_error: &'static str,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    deserialize_bounded_list::<D, T, MAX>(deserializer, None, overflow_error, None, |_, _| false)
}

pub(super) fn deserialize_bounded_unique_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
    expecting: &'static str,
    duplicate_error: &'static str,
    overflow_error: &'static str,
    is_duplicate: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    deserialize_bounded_list::<D, T, MAX>(
        deserializer,
        Some(expecting),
        overflow_error,
        Some(duplicate_error),
        is_duplicate,
    )
}

fn deserialize_bounded_list<'de, D, T, const MAX: usize>(
    deserializer: D,
    expecting: Option<&'static str>,
    overflow_error: &'static str,
    duplicate_error: Option<&'static str>,
    is_duplicate: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct BoundedSeqVisitor<T, F, const N: usize> {
        expecting: Option<&'static str>,
        overflow_error: &'static str,
        duplicate_error: Option<&'static str>,
        is_duplicate: F,
        marker: std::marker::PhantomData<T>,
    }

    impl<'de, T, F, const N: usize> serde::de::Visitor<'de> for BoundedSeqVisitor<T, F, N>
    where
        T: serde::Deserialize<'de>,
        F: FnMut(&T, &T) -> bool,
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if let Some(description) = self.expecting {
                formatter.write_str(description)
            } else {
                write!(formatter, "at most {N} entries")
            }
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            mut self,
            mut sequence: A,
        ) -> Result<Vec<T>, A::Error> {
            let mut values = Vec::new();
            values
                .try_reserve(sequence.size_hint().unwrap_or_default().min(N))
                .map_err(serde::de::Error::custom)?;
            while values.len() < N {
                let Some(value) = sequence.next_element()? else {
                    return Ok(values);
                };
                if let Some(duplicate_error) = self.duplicate_error
                    && values
                        .iter()
                        .any(|existing| (self.is_duplicate)(existing, &value))
                {
                    return Err(serde::de::Error::custom(duplicate_error));
                }
                values.push(value);
            }
            if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom(self.overflow_error));
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(BoundedSeqVisitor::<T, _, MAX> {
        expecting,
        overflow_error,
        duplicate_error,
        is_duplicate,
        marker: std::marker::PhantomData,
    })
}
