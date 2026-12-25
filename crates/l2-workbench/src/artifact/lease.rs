//! Shared metered string, byte-buffer, and capped-vector helpers over `MemoryLease`

use crate::job::{LeaseAllocError, MemoryLease};

/// Allocate an empty `String` with at least `capacity` bytes charged to `lease`
pub(in crate::artifact) fn alloc_string(
    capacity: usize,
    lease: &mut MemoryLease,
) -> Result<String, LeaseAllocError> {
    let mut pending = lease.sibling_usize(capacity)?;
    let mut value = String::new();
    value
        .try_reserve_exact(capacity)
        .map_err(|_| LeaseAllocError::Allocation)?;
    pending.resize_usize(value.capacity())?;
    lease.absorb(pending);
    Ok(value)
}

/// Copy `source` into a `String` charged to `lease`
pub(in crate::artifact) fn copy_string(
    source: &str,
    lease: &mut MemoryLease,
) -> Result<String, LeaseAllocError> {
    let mut value = alloc_string(source.len(), lease)?;
    value.push_str(source);
    Ok(value)
}

/// Copy `source` into a `Vec<u8>` charged to `lease`
pub(in crate::artifact) fn copy_bytes(
    source: &[u8],
    lease: &mut MemoryLease,
) -> Result<Vec<u8>, LeaseAllocError> {
    let mut pending = lease.sibling_usize(source.len())?;
    let mut value = Vec::new();
    value
        .try_reserve_exact(source.len())
        .map_err(|_| LeaseAllocError::Allocation)?;
    pending.resize_usize(value.capacity())?;
    value.extend_from_slice(source);
    lease.absorb(pending);
    Ok(value)
}

/// Grow `values` geometrically up to `maximum` while charging both buffers during reallocation
pub(in crate::artifact) fn grow_vec_capped<T>(
    values: &mut Vec<T>,
    maximum: usize,
    lease: Option<&mut MemoryLease>,
) -> Result<(), LeaseAllocError> {
    if values.len() < values.capacity() {
        return Ok(());
    }
    let required = values
        .len()
        .checked_add(1)
        .ok_or(LeaseAllocError::Overflow)?;
    let wanted = values
        .capacity()
        .saturating_mul(2)
        .max(4)
        .min(maximum)
        .max(required);
    grow_vec_exact_opt(values, wanted, lease)
}

/// Grow `values` to hold at least `wanted` elements, charging peak reallocation when metered
pub(in crate::artifact) fn grow_vec_exact_opt<T>(
    values: &mut Vec<T>,
    wanted: usize,
    lease: Option<&mut MemoryLease>,
) -> Result<(), LeaseAllocError> {
    if wanted <= values.capacity() {
        return Ok(());
    }
    if let Some(lease) = lease {
        lease.grow_vec_exact(values, wanted)
    } else {
        values
            .try_reserve_exact(wanted - values.len())
            .map_err(|_| LeaseAllocError::Allocation)
    }
}
