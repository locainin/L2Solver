//! Shared admission for live publication encoding buffers

use crate::job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease};
use std::{
    cell::{Cell, RefCell},
    io,
};

// Reuse an admitted high-water mark for sibling JSON fields only. Large objects
// release their leases promptly so one receipt cannot monopolize the job budget
const REUSABLE_BYTES: u64 = 64 * 1024;

// Retain a warm lease across consecutive blobs inside a chunk worker
pub(super) struct Scratch {
    live: Cell<u64>,
    lease: RefCell<Option<MemoryLease>>,
    failure: Cell<Option<MemoryError>>,
    reusable_cap: Cell<u64>,
}

impl Scratch {
    pub(super) fn new(budget: Option<&MemoryBudget>) -> io::Result<Self> {
        let lease = budget
            .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
            .transpose()
            .map_err(io::Error::other)?;
        Ok(Self {
            live: Cell::new(0),
            lease: RefCell::new(lease),
            failure: Cell::new(None),
            reusable_cap: Cell::new(REUSABLE_BYTES),
        })
    }

    /// Allow a worker processing a bounded batch to retain up to `cap` bytes between blobs
    /// without re-acquiring the global `MemoryBudget` mutex on every blob
    pub(super) fn with_reusable_cap(budget: Option<&MemoryBudget>, cap: u64) -> io::Result<Self> {
        let scratch = Self::new(budget)?;
        scratch.reusable_cap.set(cap);
        Ok(scratch)
    }

    /// Release any cached reusable capacity back to the shared budget
    pub(super) fn flush_reusable(&self) -> io::Result<()> {
        let mut lease = self.lease.borrow_mut();
        let Some(lease) = lease.as_mut() else {
            return Ok(());
        };
        let live = self.live.get();
        if lease.bytes() > live
            && let Err(error) = lease.try_resize(live)
        {
            self.failure.set(Some(error));
            return Err(io::Error::other(error));
        }
        Ok(())
    }

    pub(super) const fn empty_charge(&self) -> Charge<'_> {
        Charge {
            scratch: self,
            bytes: 0,
            reusable: false,
        }
    }

    pub(super) fn claim(&self, bytes: u64) -> io::Result<Charge<'_>> {
        self.grow(bytes)?;
        Ok(Charge {
            scratch: self,
            bytes,
            reusable: false,
        })
    }

    pub(super) fn claim_field(&self, bytes: u64) -> io::Result<Charge<'_>> {
        let mut charge = self.claim(bytes)?;
        charge.reusable = true;
        Ok(charge)
    }

    pub(super) fn grow(&self, bytes: u64) -> io::Result<()> {
        let mut lease = self.lease.borrow_mut();
        let Some(lease) = lease.as_mut() else {
            return Ok(());
        };
        let total = self
            .live
            .get()
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("publication scratch count overflow"))?;
        if total > lease.bytes()
            && let Err(error) = lease.try_resize(total)
        {
            self.failure.set(Some(error));
            return Err(io::Error::other(error));
        }
        self.live.set(total);
        Ok(())
    }

    fn release(&self, bytes: u64, reusable: bool) {
        let mut lease = self.lease.borrow_mut();
        let Some(lease) = lease.as_mut() else {
            return;
        };
        let live = self.live.get() - bytes;
        self.live.set(live);
        let cap = self.reusable_cap.get();
        // Retain up to `cap` across sibling fields or bounded worker chunks to avoid mutex churn
        if cap > REUSABLE_BYTES && lease.bytes() - live <= cap {
            return;
        }
        // The enclosing parser charge flushes spare capacity on success or error
        if reusable && live != 0 && lease.bytes() - live <= REUSABLE_BYTES {
            return;
        }
        if let Err(error) = lease.try_resize(live) {
            self.failure.set(Some(error));
        }
    }

    pub(super) fn error(
        &self,
        error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> io::Error {
        self.failure
            .get()
            .map_or_else(|| io::Error::other(error), io::Error::other)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.failure
            .get()
            .map_or(Ok(()), |error| Err(io::Error::other(error)))
    }
}

pub(super) struct Charge<'a> {
    scratch: &'a Scratch,
    bytes: u64,
    reusable: bool,
}

impl Charge<'_> {
    pub(super) fn grow(&mut self, bytes: u64) -> io::Result<()> {
        self.scratch.grow(bytes)?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("publication scratch count overflow"))?;
        Ok(())
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.scratch.release(self.bytes, self.reusable);
    }
}
