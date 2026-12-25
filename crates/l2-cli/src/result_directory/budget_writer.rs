//! Streaming zero-allocation JSON structural and byte-budget validator

use super::bounded::{
    JOB_SNAPSHOT_LIMITS, MAX_JOB_SNAPSHOT_DEPTH, MAX_JOB_SNAPSHOT_ENCODED_BYTES, ValueLimits,
};
use l2_workbench::job::{JobSnapshot, MemoryBudget};
use std::{error::Error, io};

pub(super) fn job_snapshot_fits(
    snapshot: &JobSnapshot,
    _memory: Option<&MemoryBudget>,
) -> Result<bool, Box<dyn Error>> {
    // Stream serialized JSON directly into a zero-alloc structural and byte counter
    let mut counter = JsonBudgetWriter::new(JOB_SNAPSHOT_LIMITS, MAX_JOB_SNAPSHOT_ENCODED_BYTES);
    match serde_json::to_writer(&mut counter, snapshot) {
        Ok(()) => Ok(!counter.limit_reached),
        Err(error) if error.is_io() && counter.limit_reached => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
enum ContainerState {
    Array { items: usize, expect_value: bool },
    Object { items: usize, expect_key: bool },
}

enum StringState {
    Outside,
    Inside {
        len: usize,
        escaped: bool,
        unicode_digits: u8,
        unicode_value: u16,
        pending_high_surrogate: bool,
    },
}

struct JsonBudgetWriter {
    limits: ValueLimits,
    max_encoded_bytes: usize,
    encoded_bytes: usize,
    nodes: usize,
    string_bytes: usize,
    limit_reached: bool,
    in_primitive: bool,
    string: StringState,
    stack: [ContainerState; MAX_JOB_SNAPSHOT_DEPTH + 1],
    depth: usize,
}

impl JsonBudgetWriter {
    const fn new(limits: ValueLimits, max_encoded_bytes: usize) -> Self {
        Self {
            limits,
            max_encoded_bytes,
            encoded_bytes: 0,
            nodes: 0,
            string_bytes: 0,
            limit_reached: false,
            in_primitive: false,
            string: StringState::Outside,
            stack: [ContainerState::Array {
                items: 0,
                expect_value: false,
            }; MAX_JOB_SNAPSHOT_DEPTH + 1],
            depth: 0,
        }
    }

    fn fail_limit(&mut self) -> io::Error {
        self.limit_reached = true;
        io::Error::other("job snapshot budget exceeded")
    }

    fn record_node(&mut self) -> io::Result<()> {
        if self.depth > self.limits.depth {
            return Err(self.fail_limit());
        }
        let Some(nodes) = self.nodes.checked_add(1) else {
            return Err(self.fail_limit());
        };
        if nodes > self.limits.nodes {
            return Err(self.fail_limit());
        }
        self.nodes = nodes;
        Ok(())
    }

    fn record_string(&mut self, length: usize) -> io::Result<()> {
        self.record_node()?;
        if length > self.limits.string_bytes {
            return Err(self.fail_limit());
        }
        let Some(total) = self.string_bytes.checked_add(length) else {
            return Err(self.fail_limit());
        };
        if total > self.limits.total_string_bytes {
            return Err(self.fail_limit());
        }
        self.string_bytes = total;
        Ok(())
    }

    fn record_item_start(&mut self) -> io::Result<()> {
        let Some(top) = self
            .depth
            .checked_sub(1)
            .and_then(|i| self.stack.get_mut(i))
        else {
            return Ok(());
        };
        match top {
            ContainerState::Array {
                items,
                expect_value,
            } if *expect_value => {
                *expect_value = false;
                *items += 1;
                if *items > self.limits.items {
                    return Err(self.fail_limit());
                }
            }
            ContainerState::Object { items, expect_key } if *expect_key => {
                *expect_key = false;
                *items += 1;
                if *items > self.limits.items {
                    return Err(self.fail_limit());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn push_container(&mut self, container: ContainerState) -> io::Result<()> {
        self.record_item_start()?;
        self.record_node()?;
        let Some(slot) = self.stack.get_mut(self.depth) else {
            return Err(self.fail_limit());
        };
        *slot = container;
        self.depth += 1;
        Ok(())
    }

    fn feed_string_byte(&mut self, byte: u8) -> io::Result<()> {
        let StringState::Inside {
            ref mut len,
            ref mut escaped,
            ref mut unicode_digits,
            ref mut unicode_value,
            ref mut pending_high_surrogate,
        } = self.string
        else {
            return Ok(());
        };
        if *unicode_digits > 0 {
            let nibble = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a' + 10),
                b'A'..=b'F' => u16::from(byte - b'A' + 10),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid hex")),
            };
            *unicode_value = (*unicode_value << 4) | nibble;
            *unicode_digits -= 1;
            if *unicode_digits == 0 {
                let code = *unicode_value;
                if *pending_high_surrogate {
                    *pending_high_surrogate = false;
                    *len += 4;
                } else if (0xD800..=0xDBFF).contains(&code) {
                    *pending_high_surrogate = true;
                } else if code <= 0x7F {
                    *len += 1;
                } else if code <= 0x7FF {
                    *len += 2;
                } else {
                    *len += 3;
                }
            }
            return Ok(());
        }
        if *escaped {
            *escaped = false;
            if byte == b'u' {
                *unicode_digits = 4;
                *unicode_value = 0;
            } else {
                *len += 1;
            }
            return Ok(());
        }
        match byte {
            b'\\' => *escaped = true,
            b'"' => {
                let string_len = *len;
                self.string = StringState::Outside;
                self.record_string(string_len)?;
            }
            _ => *len += 1,
        }
        Ok(())
    }

    fn feed_byte(&mut self, byte: u8) -> io::Result<()> {
        if matches!(self.string, StringState::Inside { .. }) {
            return self.feed_string_byte(byte);
        }
        match byte {
            b'"' => {
                self.in_primitive = false;
                self.record_item_start()?;
                self.string = StringState::Inside {
                    len: 0,
                    escaped: false,
                    unicode_digits: 0,
                    unicode_value: 0,
                    pending_high_surrogate: false,
                };
            }
            b'{' => {
                self.in_primitive = false;
                self.push_container(ContainerState::Object {
                    items: 0,
                    expect_key: true,
                })?;
            }
            b'[' => {
                self.in_primitive = false;
                self.push_container(ContainerState::Array {
                    items: 0,
                    expect_value: true,
                })?;
            }
            b'}' | b']' => {
                self.in_primitive = false;
                self.depth = self.depth.saturating_sub(1);
            }
            b',' => {
                self.in_primitive = false;
                if let Some(top) = self
                    .depth
                    .checked_sub(1)
                    .and_then(|i| self.stack.get_mut(i))
                {
                    match top {
                        ContainerState::Array { expect_value, .. } => *expect_value = true,
                        ContainerState::Object { expect_key, .. } => *expect_key = true,
                    }
                }
            }
            b':' | b' ' | b'\n' | b'\r' | b'\t' => {
                self.in_primitive = false;
            }
            _ if !self.in_primitive => {
                self.in_primitive = true;
                self.record_item_start()?;
                self.record_node()?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl io::Write for JsonBudgetWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(next) = self.encoded_bytes.checked_add(buf.len()) else {
            return Err(self.fail_limit());
        };
        if next > self.max_encoded_bytes {
            return Err(self.fail_limit());
        }
        self.encoded_bytes = next;
        for &byte in buf {
            self.feed_byte(byte)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod streaming_budget_tests {
    use super::super::bounded::MAX_JOB_SNAPSHOT_STRING_BYTES;
    use super::*;
    use l2_workbench::job::Job;

    #[test]
    fn streaming_job_snapshot_fits_matches_deserializer_limits() -> Result<(), Box<dyn Error>> {
        let job = Job::new("normal job");
        let snapshot = job.snapshot()?;
        assert!(job_snapshot_fits(&snapshot, None)?);

        // Oversized string field (> 4 KiB) must be rejected without allocating a Value DOM
        let mut oversized = snapshot;
        oversized.label = "x".repeat(MAX_JOB_SNAPSHOT_STRING_BYTES + 1);
        assert!(!job_snapshot_fits(&oversized, None)?);
        Ok(())
    }
}
