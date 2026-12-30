//! Bounded temporary reference tracking for Case validation

use super::{EvidenceError, memory::CaseMemory};
use crate::job::MemoryLease;

pub(super) struct BlobReferences {
    seen: Vec<u8>,
    blobs: usize,
    count: usize,
    _memory: Option<MemoryLease>,
}

impl BlobReferences {
    pub(super) fn new(count: usize, memory: Option<&CaseMemory>) -> Result<Self, EvidenceError> {
        // The live Case may have spent most of its budget just before a
        // rollback. Validation needs one bit per blob to detect orphans
        let bytes = count.div_ceil(8);
        let requested = u64::try_from(bytes).map_err(|_| EvidenceError::ArithmeticOverflow {
            field: "blob reference tracking",
        })?;
        let mut lease = memory
            .map(|memory| memory.try_scratch(requested))
            .transpose()?;
        let mut seen = Vec::new();
        seen.try_reserve_exact(bytes)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "blob reference tracking",
            })?;
        if let Some(lease) = &mut lease {
            let capacity =
                u64::try_from(seen.capacity()).map_err(|_| EvidenceError::ArithmeticOverflow {
                    field: "blob reference tracking",
                })?;
            lease.try_resize(capacity).map_err(EvidenceError::Memory)?;
        }
        seen.resize(bytes, 0);
        Ok(Self {
            seen,
            blobs: count,
            count: 0,
            _memory: lease,
        })
    }

    pub(super) fn insert(&mut self, index: usize) -> Result<(), EvidenceError> {
        let byte = self
            .seen
            .get_mut(index / 8)
            .filter(|_| index < self.blobs)
            .ok_or(EvidenceError::InconsistentResourceCount {
                field: "blob index",
            })?;
        let bit = 1 << (index % 8);
        if *byte & bit == 0 {
            *byte |= bit;
            self.count += 1;
        }
        Ok(())
    }

    pub(super) const fn len(&self) -> usize {
        self.count
    }
}
