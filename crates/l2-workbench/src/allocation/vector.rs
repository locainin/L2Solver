//! Reserve a replacement vector while the old allocation remains live

use crate::job::{LeaseAllocError, MemoryError, MemoryLease};
use std::convert::Infallible;

pub trait VectorAdmission {
    type Error;

    fn reserve_one<T>(&mut self, values: &mut Vec<T>) -> Result<(), Self::Error>;
}

pub struct Unrestricted;

impl VectorAdmission for Unrestricted {
    type Error = Infallible;

    fn reserve_one<T>(&mut self, _values: &mut Vec<T>) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub struct Metered<'a>(pub &'a mut MemoryLease);

impl VectorAdmission for Metered<'_> {
    type Error = VectorAllocationError;

    fn reserve_one<T>(&mut self, values: &mut Vec<T>) -> Result<(), Self::Error> {
        reserve_one_with_memory(values, self.0)
    }
}

#[derive(Debug)]
pub enum VectorAllocationError {
    Memory(MemoryError),
    Allocation,
}

impl From<MemoryError> for VectorAllocationError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

pub fn reserve_one_with_memory<T>(
    values: &mut Vec<T>,
    parent: &mut MemoryLease,
) -> Result<(), VectorAllocationError> {
    let required = values
        .len()
        .checked_add(1)
        .ok_or(VectorAllocationError::Allocation)?;
    parent
        .grow_vec(values, required)
        .map_err(|error| match error {
            LeaseAllocError::Memory(error) => VectorAllocationError::Memory(error),
            LeaseAllocError::Overflow | LeaseAllocError::Allocation => {
                VectorAllocationError::Allocation
            }
        })
}
