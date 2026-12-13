use std::io::{self, Write};

use serde::Serialize;
use serde_json::Value;

use crate::{
    job::{MemoryBudget, MemoryClass, MemoryLease},
    serialization::BoundedWriter,
};

use super::error::{CacheError, Result};

// JSON containers and owned strings can be much larger than their encoded bytes
// This is a conservative logical allowance, not an allocator or process RSS measurement
const JSON_BYTES_FACTOR: u64 = 128;
const ENTRY_FIXED_BYTES: u64 = 256;
const TRANSIENT_FIXED_BYTES: u64 = 64 * 1024;

pub(super) fn metadata_charge(encoded_bytes: u64) -> Result<u64> {
    encoded_bytes
        .checked_mul(JSON_BYTES_FACTOR)
        .and_then(|bytes| bytes.checked_add(ENTRY_FIXED_BYTES))
        .ok_or(CacheError::SizeOverflow)
}

pub(super) fn lookup_transient_charge(
    metadata: u64,
    manifest: u64,
    stage: u64,
    path: u64,
) -> Result<u64> {
    manifest
        .checked_mul(JSON_BYTES_FACTOR)
        .and_then(|bytes| bytes.checked_add(metadata.checked_mul(2)?))
        .and_then(|bytes| bytes.checked_add(stage.checked_mul(2)?))
        .and_then(|bytes| bytes.checked_add(path.checked_mul(2)?))
        .and_then(|bytes| bytes.checked_add(TRANSIENT_FIXED_BYTES))
        .ok_or(CacheError::SizeOverflow)
}

pub(super) fn serialized_charge(encoded_bytes: u64) -> Result<u64> {
    encoded_bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(256))
        .ok_or(CacheError::SizeOverflow)
}

pub(super) fn checkpoint_charge(encoded_bytes: u64) -> Result<u64> {
    encoded_bytes
        .checked_mul(JSON_BYTES_FACTOR)
        .and_then(|bytes| bytes.checked_add(TRANSIENT_FIXED_BYTES))
        .ok_or(CacheError::SizeOverflow)
}

pub(super) fn reserve(budget: Option<&MemoryBudget>, bytes: u64) -> Result<Option<MemoryLease>> {
    budget
        .map(|budget| {
            budget
                .try_reserve(MemoryClass::Cache, bytes)
                .map_err(CacheError::from)
        })
        .transpose()
}

pub(super) fn encode_json<T, F>(
    value: &T,
    budget: Option<&MemoryBudget>,
    limit: Option<u64>,
    charge: F,
) -> Result<(String, Option<MemoryLease>)>
where
    T: Serialize + ?Sized,
    F: Fn(u64) -> Result<u64>,
{
    let mut lease = None;
    let json = encode_json_with_lease(value, budget, limit, charge, &mut lease, 0)?;
    Ok((json, lease))
}

pub(super) fn encode_metadata(
    budget: Option<&MemoryBudget>,
    metadata: &Value,
    limit: usize,
    retained: &mut Option<MemoryLease>,
) -> Result<(String, Option<MemoryLease>)> {
    if retained
        .as_ref()
        .is_some_and(|lease| !lease.matches_budget(budget, MemoryClass::Cache))
    {
        return Err(CacheError::InvalidInput(
            "metadata reservation belongs to another budget or class",
        ));
    }
    let limit_u64 = u64::try_from(limit).map_err(|_| CacheError::SizeOverflow)?;
    let active_budget = retained
        .as_ref()
        .map(|lease| lease.budget().clone())
        .or_else(|| budget.cloned());
    let min_retained = retained.as_ref().map_or(0, MemoryLease::bytes);
    let json = encode_json_with_lease(
        metadata,
        active_budget.as_ref(),
        Some(limit_u64),
        metadata_charge,
        retained,
        min_retained,
    )?;
    let encoded = u64::try_from(json.len()).map_err(|_| CacheError::SizeOverflow)?;
    let transient = lookup_transient_charge(encoded, 0, 0, 0)?;
    // A scoped retained lease can spend its worker's already-admitted future credit
    let transient_lease = retained
        .as_ref()
        .map(|lease| lease.try_sibling(transient).map_err(CacheError::from))
        .transpose()?;
    Ok((json, transient_lease))
}

fn encode_json_with_lease<T, F>(
    value: &T,
    budget: Option<&MemoryBudget>,
    limit: Option<u64>,
    charge: F,
    lease: &mut Option<MemoryLease>,
    min_retained: u64,
) -> Result<String>
where
    T: Serialize + ?Sized,
    F: Fn(u64) -> Result<u64>,
{
    let mut writer = AdmittedJsonWriter {
        bytes: Vec::new(),
        limit,
        budget,
        lease,
        min_retained,
        charge: &charge,
        admitted_bytes: 0,
        error: None,
    };
    let result = serde_json::to_writer(&mut writer, value);
    if let Some(error) = writer.error {
        return Err(error);
    }
    result?;
    let final_len = u64::try_from(writer.bytes.len()).map_err(|_| CacheError::SizeOverflow)?;
    if let Some(budget) = budget {
        let final_charge = charge(final_len)?.max(min_retained);
        if let Some(existing) = writer.lease.as_mut() {
            existing.try_resize(final_charge)?;
        } else {
            *writer.lease = Some(budget.try_reserve(MemoryClass::Cache, final_charge)?);
        }
    }
    String::from_utf8(writer.bytes)
        .map_err(|_| CacheError::InvalidInput("encoded JSON is not UTF-8"))
}

struct AdmittedJsonWriter<'a, F> {
    bytes: Vec<u8>,
    limit: Option<u64>,
    budget: Option<&'a MemoryBudget>,
    lease: &'a mut Option<MemoryLease>,
    min_retained: u64,
    charge: &'a F,
    admitted_bytes: u64,
    error: Option<CacheError>,
}

impl<F: Fn(u64) -> Result<u64>> AdmittedJsonWriter<'_, F> {
    fn fail(&mut self, error: CacheError, message: &'static str) -> io::Error {
        self.error = Some(error);
        io::Error::other(message)
    }

    fn admit_growth(&mut self, budget: &MemoryBudget, next_len: u64) -> io::Result<()> {
        let min_charge = match (self.charge)(next_len) {
            Ok(charge) => charge.max(self.min_retained),
            Err(error) => return Err(self.fail(error, "JSON charge overflow")),
        };
        let mut preferred_len = self.admitted_bytes.saturating_mul(2).max(256).max(next_len);
        if let Some(limit) = self.limit {
            preferred_len = preferred_len.min(limit);
        }
        let pref_charge = (self.charge)(preferred_len)
            .unwrap_or(min_charge)
            .max(self.min_retained);
        if self.lease.is_none() {
            match budget.try_reserve(MemoryClass::Cache, 0) {
                Ok(fresh) => *self.lease = Some(fresh),
                Err(error) => return Err(self.fail(error.into(), "JSON memory admission failed")),
            }
        }
        if let Some(lease) = self.lease.as_mut() {
            if let Err(error) = lease.try_grow_at_least(min_charge, pref_charge) {
                return Err(self.fail(error.into(), "JSON memory limit exceeded"));
            }
            self.admitted_bytes = if lease.bytes() >= pref_charge {
                preferred_len
            } else {
                next_len
            };
        }
        Ok(())
    }
}

impl<F: Fn(u64) -> Result<u64>> Write for AdmittedJsonWriter<'_, F> {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if chunk.is_empty() {
            return Ok(0);
        }
        let Some(next_len) = u64::try_from(self.bytes.len())
            .ok()
            .and_then(|len| len.checked_add(u64::try_from(chunk.len()).ok()?))
        else {
            return Err(self.fail(CacheError::SizeOverflow, "JSON size overflow"));
        };
        if let Some(limit) = self.limit
            && next_len > limit
        {
            return Err(self.fail(
                CacheError::MetadataTooLarge {
                    limit_bytes: usize::try_from(limit).unwrap_or(usize::MAX),
                    actual_bytes: usize::try_from(next_len).unwrap_or(usize::MAX),
                },
                "JSON exceeds size limit",
            ));
        }
        if let Some(budget) = self.budget
            && next_len > self.admitted_bytes
        {
            self.admit_growth(budget, next_len)?;
        }
        if self.bytes.try_reserve(chunk.len()).is_err() {
            return Err(self.fail(CacheError::SizeOverflow, "JSON buffer allocation failed"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn json_size_bounded<T: Serialize + ?Sized>(value: &T, limit: u64) -> Result<u64> {
    // Stop traversing metadata as soon as its encoded size cannot fit
    let mut counter = BoundedWriter::counter(Some(limit));
    let result = serde_json::to_writer(&mut counter, value);
    if counter.overflowed() {
        return Err(CacheError::SizeOverflow);
    }
    if counter.exceeded() {
        return Err(CacheError::MetadataTooLarge {
            limit_bytes: usize::try_from(limit).unwrap_or(usize::MAX),
            actual_bytes: usize::try_from(counter.attempted()).unwrap_or(usize::MAX),
        });
    }
    result?;
    Ok(counter.written())
}
