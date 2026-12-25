//! Shared admission for analyzer-owned buffers and report metadata

use super::{AnalyzerError, RegionCueOrigin};
use crate::job::{LeaseAllocError, MemoryLease};
use std::fmt;

#[cfg(test)]
#[path = "../../../tests/artifact/analyzer_memory_internal.rs"]
mod tests;

pub(super) type Charge = Option<MemoryLease>;

const fn map_lease_error(error: LeaseAllocError) -> AnalyzerError {
    match error {
        LeaseAllocError::Memory(error) => AnalyzerError::Memory(error),
        LeaseAllocError::Overflow | LeaseAllocError::Allocation => AnalyzerError::AllocationFailure,
    }
}

pub(super) fn sibling(parent: &Charge, bytes: usize) -> Result<Charge, AnalyzerError> {
    parent
        .as_ref()
        .map(|lease| lease.sibling_usize(bytes).map_err(map_lease_error))
        .transpose()
}

pub(super) fn grow(lease: &mut Charge, bytes: usize) -> Result<(), AnalyzerError> {
    if let Some(lease) = lease {
        lease.reserve_usize(bytes).map_err(map_lease_error)?;
    }
    Ok(())
}

pub(super) fn resize(lease: &mut Charge, bytes: usize) -> Result<(), AnalyzerError> {
    if let Some(lease) = lease {
        lease.resize_usize(bytes).map_err(map_lease_error)?;
    }
    Ok(())
}

pub(super) fn split(lease: &mut Charge, bytes: usize) -> Result<Charge, AnalyzerError> {
    lease
        .as_mut()
        .map(|lease| {
            let bytes = u64::try_from(bytes).map_err(|_| AnalyzerError::AllocationFailure)?;
            lease
                .split_off(bytes)
                .ok_or(AnalyzerError::AllocationFailure)
        })
        .transpose()
}

pub(super) fn absorb(parent: &mut Charge, child: Charge) {
    if let (Some(parent), Some(child)) = (parent.as_mut(), child) {
        parent.absorb(child);
    }
}

pub(super) struct Bytes {
    pub bytes: Vec<u8>,
    pub memory: Charge,
}

// Only inline values are charged here, so cloning must not allocate nested buffers
fn copy_slice<T: Clone>(
    source: &[T],
    template: &Charge,
) -> Result<(Vec<T>, Charge), AnalyzerError> {
    let size = std::mem::size_of::<T>();
    let requested = source
        .len()
        .checked_mul(size)
        .ok_or(AnalyzerError::AllocationFailure)?;
    let mut memory = sibling(template, requested)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(source.len())
        .map_err(|_| AnalyzerError::AllocationFailure)?;
    let actual = values
        .capacity()
        .checked_mul(size)
        .ok_or(AnalyzerError::AllocationFailure)?;
    resize(&mut memory, actual)?;
    values.extend_from_slice(source);
    Ok((values, memory))
}

pub(super) fn copy_bytes(source: &[u8], template: &Charge) -> Result<Bytes, AnalyzerError> {
    let (bytes, memory) = copy_slice(source, template)?;
    Ok(Bytes { bytes, memory })
}

pub(super) fn copy_cues(
    source: &[RegionCueOrigin],
    template: &Charge,
) -> Result<(Vec<RegionCueOrigin>, Charge), AnalyzerError> {
    copy_slice(source, template)
}

pub(super) fn copy_string(source: &str, parent: &mut Charge) -> Result<String, AnalyzerError> {
    if let Some(parent) = parent {
        crate::artifact::lease::copy_string(source, parent).map_err(map_lease_error)
    } else {
        let mut value = String::new();
        value
            .try_reserve_exact(source.len())
            .map_err(|_| AnalyzerError::AllocationFailure)?;
        value.push_str(source);
        Ok(value)
    }
}

pub(super) fn digest(source: &[u8], parent: &mut Charge) -> Result<String, AnalyzerError> {
    // A digest has 64 hexadecimal bytes and formatting can overlap growing buffers
    let mut memory = sibling(parent, 128)?;
    let value = crate::sha256(source);
    resize(&mut memory, value.capacity())?;
    absorb(parent, memory);
    Ok(value)
}

pub(super) fn format_message(
    arguments: fmt::Arguments<'_>,
    parent: &mut Charge,
) -> Result<String, AnalyzerError> {
    let mut text = BudgetedText {
        value: String::new(),
        memory: sibling(parent, 0)?,
        error: None,
    };
    if fmt::write(&mut text, arguments).is_err() {
        return Err(text
            .error
            .take()
            .unwrap_or(AnalyzerError::AllocationFailure));
    }
    absorb(parent, text.memory);
    Ok(text.value)
}

struct BudgetedText {
    value: String,
    memory: Charge,
    error: Option<AnalyzerError>,
}

impl BudgetedText {
    fn append(&mut self, text: &str) -> Result<(), AnalyzerError> {
        let required = self
            .value
            .len()
            .checked_add(text.len())
            .ok_or(AnalyzerError::AllocationFailure)?;
        if required > self.value.capacity() {
            let capacity = self
                .value
                .capacity()
                .checked_mul(2)
                .ok_or(AnalyzerError::AllocationFailure)?
                .max(32)
                .max(required);
            let mut next_memory = sibling(&self.memory, capacity)?;
            let mut next = String::new();
            next.try_reserve_exact(capacity)
                .map_err(|_| AnalyzerError::AllocationFailure)?;
            resize(&mut next_memory, next.capacity())?;
            next.push_str(&self.value);
            let previous = std::mem::replace(&mut self.value, next);
            let previous_capacity = previous.capacity();
            drop(previous);
            absorb(&mut self.memory, next_memory);
            drop(split(&mut self.memory, previous_capacity)?);
        }
        self.value.push_str(text);
        Ok(())
    }
}

impl fmt::Write for BudgetedText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if let Err(error) = self.append(text) {
            self.error = Some(error);
            return Err(fmt::Error);
        }
        Ok(())
    }
}

pub(super) fn reserve_one<T>(
    values: &mut Vec<T>,
    parent: &mut Charge,
) -> Result<(), AnalyzerError> {
    if values.len() < values.capacity() {
        return Ok(());
    }
    if let Some(parent) = parent {
        let required = values
            .len()
            .checked_add(1)
            .ok_or(AnalyzerError::AllocationFailure)?;
        parent.grow_vec(values, required).map_err(map_lease_error)
    } else {
        values
            .try_reserve(1)
            .map_err(|_| AnalyzerError::AllocationFailure)
    }
}
