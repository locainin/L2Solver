//! Shared checked-sizing and vector-growth helpers for `MemoryLease`

use super::{MemoryError, MemoryLease};
use std::mem::size_of;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseAllocError {
    Memory(MemoryError),
    Overflow,
    Allocation,
}

impl From<MemoryError> for LeaseAllocError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

pub fn checked_u64(bytes: usize) -> Result<u64, LeaseAllocError> {
    u64::try_from(bytes).map_err(|_| LeaseAllocError::Overflow)
}

pub fn array_bytes<T>(capacity: usize) -> Result<u64, LeaseAllocError> {
    capacity
        .checked_mul(size_of::<T>())
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or(LeaseAllocError::Overflow)
}

impl MemoryLease {
    /// Add `bytes` to this lease with overflow checking
    pub(crate) fn reserve_usize(&mut self, bytes: usize) -> Result<(), LeaseAllocError> {
        let next = self
            .bytes()
            .checked_add(checked_u64(bytes)?)
            .ok_or(LeaseAllocError::Overflow)?;
        self.try_resize(next).map_err(LeaseAllocError::Memory)
    }

    /// Reserve a sibling lease sized in `usize` bytes
    pub(crate) fn sibling_usize(&self, bytes: usize) -> Result<Self, LeaseAllocError> {
        self.try_sibling(checked_u64(bytes)?)
            .map_err(LeaseAllocError::Memory)
    }

    /// Resize this lease to an exact `usize` byte count
    pub(crate) fn resize_usize(&mut self, bytes: usize) -> Result<(), LeaseAllocError> {
        self.try_resize(checked_u64(bytes)?)
            .map_err(LeaseAllocError::Memory)
    }

    /// Release `bytes` from this lease with underflow checking
    pub(crate) fn release_usize(&mut self, bytes: usize) -> Result<(), LeaseAllocError> {
        let remaining = self
            .bytes()
            .checked_sub(checked_u64(bytes)?)
            .ok_or(LeaseAllocError::Overflow)?;
        self.try_resize(remaining).map_err(LeaseAllocError::Memory)
    }

    /// Grow `values` geometrically to hold at least `required` elements while both buffers stay charged
    pub(crate) fn grow_vec<T>(
        &mut self,
        values: &mut Vec<T>,
        required: usize,
    ) -> Result<(), LeaseAllocError> {
        if required <= values.capacity() {
            return Ok(());
        }
        let wanted = values.capacity().saturating_mul(2).max(4).max(required);
        self.grow_vec_exact(values, wanted)
    }

    /// Reallocate `values` to at least `wanted` elements while both buffers remain charged
    pub(crate) fn grow_vec_exact<T>(
        &mut self,
        values: &mut Vec<T>,
        wanted: usize,
    ) -> Result<(), LeaseAllocError> {
        if wanted <= values.capacity() {
            return Ok(());
        }
        let old_bytes = array_bytes::<T>(values.capacity())?;
        let proposed = array_bytes::<T>(wanted)?;
        let mut pending = self.try_sibling(proposed)?;
        let mut grown = Vec::new();
        grown
            .try_reserve_exact(wanted)
            .map_err(|_| LeaseAllocError::Allocation)?;
        let actual = array_bytes::<T>(grown.capacity())?;
        pending.try_resize(actual)?;
        // Move records only after the replacement capacity has a live charge
        grown.append(values);
        let previous = std::mem::replace(values, grown);
        drop(previous);
        self.absorb(pending);
        let remaining = self
            .bytes()
            .checked_sub(old_bytes)
            .ok_or(LeaseAllocError::Overflow)?;
        self.try_resize(remaining).map_err(LeaseAllocError::Memory)
    }
}
