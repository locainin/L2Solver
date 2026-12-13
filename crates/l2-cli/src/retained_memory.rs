//! Admit retained vectors and strings before allocating their storage

use l2_workbench::job::MemoryLease;
use std::{collections::TryReserveError, error::Error};

pub fn grow_vec_optional<T>(
    values: &mut Vec<T>,
    memory: &mut Option<MemoryLease>,
    additional: usize,
) -> Result<(), Box<dyn Error>> {
    if let Some(memory) = memory {
        grow_vec(values, memory, additional)
    } else {
        values.try_reserve(additional)?;
        Ok(())
    }
}

pub fn copy_optional(
    value: &str,
    memory: &mut Option<MemoryLease>,
) -> Result<String, Box<dyn Error>> {
    if let Some(memory) = memory {
        copy_message(value, memory)
    } else {
        let mut copy = String::new();
        copy.try_reserve_exact(value.len())?;
        copy.push_str(value);
        Ok(copy)
    }
}

pub fn grow_vec_exact_optional<T>(
    values: &mut Vec<T>,
    memory: &mut Option<MemoryLease>,
    additional: usize,
) -> Result<(), Box<dyn Error>> {
    if let Some(memory) = memory {
        grow_vec_exact(values, memory, additional)
    } else {
        values.try_reserve_exact(additional)?;
        Ok(())
    }
}

pub fn charge(memory: &mut MemoryLease, bytes: usize) -> Result<(), Box<dyn Error>> {
    let total = memory
        .bytes()
        .checked_add(u64::try_from(bytes)?)
        .ok_or("retained memory size overflows")?;
    memory.try_resize(total)?;
    Ok(())
}

pub fn grow_vec<T>(
    values: &mut Vec<T>,
    memory: &mut MemoryLease,
    additional: usize,
) -> Result<(), Box<dyn Error>> {
    grow_vec_with(values, memory, additional, |cap, needed| {
        cap.saturating_mul(2).max(4).max(needed)
    })
}

pub fn grow_vec_exact<T>(
    values: &mut Vec<T>,
    memory: &mut MemoryLease,
    additional: usize,
) -> Result<(), Box<dyn Error>> {
    grow_vec_with(values, memory, additional, |_, needed| needed)
}

fn grow_vec_with<T>(
    values: &mut Vec<T>,
    memory: &mut MemoryLease,
    additional: usize,
    target_capacity: impl FnOnce(usize, usize) -> usize,
) -> Result<(), Box<dyn Error>> {
    let needed = values
        .len()
        .checked_add(additional)
        .ok_or("retained vector size overflows")?;
    if needed <= values.capacity() {
        return Ok(());
    }
    let old = values
        .capacity()
        .checked_mul(std::mem::size_of::<T>())
        .ok_or("retained vector capacity overflows")?;
    let wanted = target_capacity(values.capacity(), needed);
    let requested = wanted
        .checked_mul(std::mem::size_of::<T>())
        .ok_or("retained vector capacity overflows")?;
    let (mut next, admitted) = admit_buffer(
        memory,
        requested,
        || {
            let mut next = Vec::new();
            next.try_reserve_exact(wanted)?;
            let bytes = next.capacity().checked_mul(std::mem::size_of::<T>());
            Ok((next, bytes))
        },
        "retained vector memory overflows",
    )?;
    next.append(values);
    *values = next;
    release_old(
        memory,
        admitted,
        old,
        "retained vector charge is inconsistent",
    )
}

pub fn grow_string(
    value: &mut String,
    memory: &mut MemoryLease,
    wanted: usize,
    overflow_message: &'static str,
    charge_message: &'static str,
) -> Result<(), Box<dyn Error>> {
    let old = value.capacity();
    let (mut next, admitted) = admit_buffer(
        memory,
        wanted,
        || {
            let mut next = String::new();
            next.try_reserve_exact(wanted)?;
            let bytes = Some(next.capacity());
            Ok((next, bytes))
        },
        overflow_message,
    )?;
    next.push_str(value);
    let previous = std::mem::replace(value, next);
    drop(previous);
    release_old(memory, admitted, old, charge_message)
}

pub fn copy_message(value: &str, memory: &mut MemoryLease) -> Result<String, Box<dyn Error>> {
    let (mut copy, _) = admit_buffer(
        memory,
        value.len(),
        || {
            let mut copy = String::new();
            copy.try_reserve_exact(value.len())?;
            let bytes = Some(copy.capacity());
            Ok((copy, bytes))
        },
        "retained string memory overflows",
    )?;
    copy.push_str(value);
    Ok(copy)
}

fn admit_buffer<C>(
    memory: &mut MemoryLease,
    requested: usize,
    reserve: impl FnOnce() -> Result<(C, Option<usize>), TryReserveError>,
    overflow_message: &'static str,
) -> Result<(C, u64), Box<dyn Error>> {
    let before = memory.bytes();
    // The new allocation is admitted while the old buffer is still live
    charge(memory, requested)?;
    let (buffer, actual_bytes) = match reserve() {
        Ok(result) => result,
        Err(error) => {
            memory.try_resize(before)?;
            return Err(Box::new(error));
        }
    };
    let Some(admitted) = actual_bytes
        .and_then(|bytes| u64::try_from(bytes).ok())
        .and_then(|bytes| before.checked_add(bytes))
    else {
        drop(buffer);
        memory.try_resize(before)?;
        return Err(overflow_message.into());
    };
    if let Err(error) = memory.try_resize(admitted) {
        drop(buffer);
        memory.try_resize(before)?;
        return Err(Box::new(error));
    }
    Ok((buffer, admitted))
}

fn release_old(
    memory: &mut MemoryLease,
    admitted: u64,
    old: usize,
    message: &'static str,
) -> Result<(), Box<dyn Error>> {
    let remaining = admitted.checked_sub(u64::try_from(old)?).ok_or(message)?;
    memory.try_resize(remaining)?;
    Ok(())
}
