//! Bound replay histories to one exact cohort and its ordered source records

use super::{
    HistorySampleIdentity, RelationalCohortKey, RelationalDiscoveryContext, RelationalLane,
    history_input_matches, history_input_signature,
};
use l2_workbench::{
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
    protocol::RelationalReplayHistory,
};

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_relational/history.rs"]
mod tests;

#[derive(Default, serde::Serialize)]
pub(super) struct RelationalReplayHistories {
    slots: Vec<HistorySlot>,
    // Restored slots drop before their shared checkpoint capacity charge
    #[serde(skip)]
    memory: Option<MemoryLease>,
}

fn history_capacity_charge(maximum_bytes: usize) -> Option<u64> {
    u64::try_from(maximum_bytes.checked_mul(2)?).ok()
}

impl<'de> serde::Deserialize<'de> for RelationalReplayHistories {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Saved {
            slots: Box<[HistorySlot]>,
        }
        let saved = Saved::deserialize(deserializer)?;
        // Restoring JSON must not add spare slots that consume the saved search allowance
        Ok(Self {
            slots: saved.slots.into_vec(),
            memory: None,
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct HistorySlot {
    key: RelationalCohortKey,
    signature: Box<[HistorySampleIdentity]>,
    history: RelationalReplayHistory,
}

impl RelationalReplayHistories {
    pub(super) fn can_record_context(
        &mut self,
        context: &RelationalDiscoveryContext,
        maximum_slots: usize,
        total_bytes: usize,
    ) -> bool {
        if context.lane == RelationalLane::Incremental {
            return self.has_context(context);
        }
        if self.new_context_fits(context, maximum_slots, total_bytes) {
            return true;
        }
        // A new normal snapshot replaces the old cohort even when it cannot fit
        if let Some(index) = self.slots.iter().position(|slot| slot.key == context.key) {
            self.slots.swap_remove(index);
        }
        self.release_empty_capacity();
        false
    }

    pub(super) fn has_context(&self, context: &RelationalDiscoveryContext) -> bool {
        self.matching_index(context).is_some()
    }

    pub(super) fn retained_within(&self, maximum_bytes: usize) -> bool {
        self.retained_bytes()
            .is_some_and(|bytes| bytes <= maximum_bytes)
    }

    pub(super) fn admit_capacity(
        &mut self,
        memory: &MemoryBudget,
        maximum_bytes: usize,
    ) -> Result<bool, MemoryError> {
        if self.memory.is_some() {
            return Ok(true);
        }
        let Some(bytes) = history_capacity_charge(maximum_bytes) else {
            return Ok(false);
        };
        self.memory = Some(memory.try_reserve(MemoryClass::Executor, bytes)?);
        Ok(true)
    }

    pub(super) fn retain_memory(
        &mut self,
        memory: Option<MemoryLease>,
        maximum_bytes: usize,
    ) -> bool {
        // Bind the charge before validation so every rejection keeps safe drop order
        self.memory = memory;
        self.retained_within(maximum_bytes)
    }

    pub(super) fn take_for_context(
        &mut self,
        context: &RelationalDiscoveryContext,
        maximum_slots: usize,
        total_bytes: usize,
    ) -> Option<RelationalReplayHistory> {
        self.for_context(context, maximum_slots, total_bytes)
            .map(|history| std::mem::replace(history, RelationalReplayHistory::new(0)))
    }

    pub(super) fn take_restored_context(
        &self,
        context: &RelationalDiscoveryContext,
        total_bytes: usize,
        history: RelationalReplayHistory,
    ) -> Result<RelationalReplayHistory, l2_workbench::recovery::RecoveryError> {
        let index = self
            .resumable_index(context, total_bytes, &history)
            .ok_or(l2_workbench::recovery::RecoveryError::InvalidCheckpoint)?;
        let slot = self
            .slots
            .get(index)
            .ok_or(l2_workbench::recovery::RecoveryError::InvalidCheckpoint)?;
        if slot.history.maximum_bytes() != 0 || slot.history.storage_bytes() != 0 {
            return Err(l2_workbench::recovery::RecoveryError::InvalidCheckpoint);
        }
        Ok(history)
    }

    pub(super) fn return_context(
        &mut self,
        context: &RelationalDiscoveryContext,
        history: RelationalReplayHistory,
    ) -> Result<(), l2_workbench::recovery::RecoveryError> {
        let index = self
            .matching_index(context)
            .ok_or(l2_workbench::recovery::RecoveryError::InvalidCheckpoint)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(l2_workbench::recovery::RecoveryError::InvalidCheckpoint)?;
        if slot.history.maximum_bytes() != 0 || slot.history.storage_bytes() != 0 {
            return Err(l2_workbench::recovery::RecoveryError::InvalidCheckpoint);
        }
        slot.history = history;
        Ok(())
    }

    pub(super) fn for_context(
        &mut self,
        context: &RelationalDiscoveryContext,
        maximum_slots: usize,
        total_bytes: usize,
    ) -> Option<&mut RelationalReplayHistory> {
        if context.lane == RelationalLane::Incremental {
            let index = self.matching_index(context)?;
            return self.limit_slot(index, total_bytes);
        }
        let Some(index) = self.insert_context(context, maximum_slots, total_bytes) else {
            self.release_empty_capacity();
            return None;
        };
        self.limit_slot(index, total_bytes)
    }

    fn insert_context(
        &mut self,
        context: &RelationalDiscoveryContext,
        maximum_slots: usize,
        total_bytes: usize,
    ) -> Option<usize> {
        // A new normal snapshot replaces earlier results for the same cohort
        let index = self.slots.iter().position(|slot| slot.key == context.key);
        if let Some(index) = index {
            self.slots.swap_remove(index);
        }
        if self.slots.len() >= maximum_slots {
            return None;
        }
        let next_slot_bytes = std::mem::size_of::<HistorySlot>().checked_mul(2)?;
        let used = self.retained_bytes()?;
        if self.slots.len() == self.slots.capacity()
            && used.checked_add(next_slot_bytes)? > total_bytes
        {
            return None;
        }
        self.slots.try_reserve_exact(1).ok()?;
        let used = self.retained_bytes()?;
        let key_bytes = key_bytes(&context.key)?;
        let signature_limit = signature_limit(used, key_bytes, total_bytes)?;
        let signature = history_input_signature(&context.key, &context.samples, signature_limit)?;
        let slot = HistorySlot {
            key: context.key.clone(),
            signature: signature.into_boxed_slice(),
            history: RelationalReplayHistory::new(0),
        };
        let index = self.slots.len();
        self.slots.push(slot);
        if self.retained_bytes().is_none_or(|used| used > total_bytes) {
            self.slots.pop();
            return None;
        }
        Some(index)
    }

    pub(super) fn published_history(
        &mut self,
        context: &RelationalDiscoveryContext,
        total_bytes: usize,
    ) -> Option<&mut RelationalReplayHistory> {
        let index = self.matching_index(context)?;
        self.limit_slot(index, total_bytes)
    }

    fn resumable_index(
        &self,
        context: &RelationalDiscoveryContext,
        total_bytes: usize,
        candidate: &RelationalReplayHistory,
    ) -> Option<usize> {
        let index = self.matching_index(context)?;
        let slot = self.slots.get(index)?;
        let current = slot.history.storage_bytes();
        let other = self
            .retained_bytes()?
            .checked_sub(current.checked_add(current / 4)?)?;
        let maximum = candidate.maximum_bytes();
        let reserved = maximum.checked_add(maximum / 4)?;
        if other.checked_add(reserved)? > total_bytes {
            return None;
        }
        // Keep the saved ceiling: changing it changes later replay-history omissions
        Some(index)
    }

    pub(super) fn discard_context(&mut self, context: &RelationalDiscoveryContext) {
        if let Some(index) = self.matching_index(context) {
            self.slots.swap_remove(index);
        }
        self.release_empty_capacity();
    }

    pub(super) fn release_empty_capacity(&mut self) {
        if self.slots.is_empty() {
            // Free the empty slot buffer before releasing the capacity charge
            self.slots = Vec::new();
            self.memory = None;
        }
    }

    fn matching_index(&self, context: &RelationalDiscoveryContext) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.key == context.key
                && history_input_matches(&context.key, &context.samples, &slot.signature)
        })
    }

    fn limit_slot(
        &mut self,
        index: usize,
        total_bytes: usize,
    ) -> Option<&mut RelationalReplayHistory> {
        let available = total_bytes.checked_sub(self.retained_bytes()?)?;
        let history = &mut self.slots.get_mut(index)?.history;
        // A quarter of retained heap storage covers small-allocation overhead
        let extra = available.checked_div(5)?.checked_mul(4)?;
        let limit = history.storage_bytes().checked_add(extra)?;
        history.set_max_bytes(limit).then_some(history)
    }

    fn retained_bytes(&self) -> Option<usize> {
        let slots = self
            .slots
            .capacity()
            .checked_mul(std::mem::size_of::<HistorySlot>())?
            .checked_mul(2)?;
        self.slots
            .iter()
            .try_fold(slots, |total, slot| total.checked_add(slot_bytes(slot)?))
    }

    fn new_context_fits(
        &self,
        context: &RelationalDiscoveryContext,
        maximum_slots: usize,
        total_bytes: usize,
    ) -> bool {
        let minimum = || {
            let replaced = self.slots.iter().find(|slot| slot.key == context.key);
            let remaining_slots = self.slots.len() - usize::from(replaced.is_some());
            if remaining_slots >= maximum_slots {
                return None;
            }
            let removed = match replaced {
                Some(slot) => slot_bytes(slot)?,
                None => 0,
            };
            // The retained total already includes the replaced slot
            let mut retained = self.retained_bytes()? - removed;
            if remaining_slots == self.slots.capacity() {
                retained =
                    retained.checked_add(std::mem::size_of::<HistorySlot>().checked_mul(2)?)?;
            }
            let key = key_bytes(&context.key)?;
            let signature = context
                .samples
                .len()
                .checked_mul(std::mem::size_of::<HistorySampleIdentity>())?;
            if signature > signature_limit(retained, key, total_bytes)? {
                return None;
            }
            let retained = retained
                .checked_add(key.checked_mul(2)?)?
                .checked_add(signature)?
                .checked_add(signature / 4)?;
            Some(retained)
        };
        minimum().is_some_and(|bytes| bytes <= total_bytes)
            && context
                .samples
                .iter()
                .all(|sample| super::history_sample_identity(&context.key, sample).is_some())
    }
}

fn slot_bytes(slot: &HistorySlot) -> Option<usize> {
    let keys = slot
        .key
        .source_id
        .capacity()
        .checked_add(slot.key.scope_json.capacity())?
        .checked_add(slot.key.endpoints_json.capacity())?
        .checked_add(slot.key.framing_rule_json.capacity())?
        .checked_add(slot.key.schema_json.capacity())?
        .checked_mul(2)?;
    let signature = slot
        .signature
        .len()
        .checked_mul(std::mem::size_of::<HistorySampleIdentity>())?;
    let history = slot.history.storage_bytes();
    keys.checked_add(signature)?
        .checked_add(signature / 4)?
        .checked_add(history)?
        .checked_add(history / 4)
}

fn key_bytes(key: &RelationalCohortKey) -> Option<usize> {
    key.source_id
        .len()
        .checked_add(key.scope_json.len())?
        .checked_add(key.endpoints_json.len())?
        .checked_add(key.framing_rule_json.len())?
        .checked_add(key.schema_json.len())
}

fn signature_limit(used: usize, key: usize, total: usize) -> Option<usize> {
    // Leave space for owned key buffers and allocator bookkeeping
    let overhead = std::mem::size_of::<HistorySlot>().checked_add(key.checked_mul(2)?)?;
    total.checked_sub(used)?.checked_sub(overhead)
}
