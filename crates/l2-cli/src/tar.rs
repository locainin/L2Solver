//! Read-only POSIX ustar member selection

type Result<T> = std::result::Result<T, Box<dyn Error>>;
use serde_json::{Value, json};
use std::{error::Error, fmt};

const BLOCK: usize = 512;

// Only a rejected archive is a recoverable finding. Storage failures from
// the caller must propagate without changing their error type
#[derive(Debug)]
pub struct InvalidTar(Box<dyn Error>);

impl fmt::Display for InvalidTar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl Error for InvalidTar {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

struct Entry<'a> {
    index: usize,
    offset: usize,
    header: &'a [u8; BLOCK],
    bytes: &'a [u8],
    padding: &'a [u8],
}

pub fn members(data: &[u8], mut emit: impl FnMut(&[u8], Value) -> Result<()>) -> Result<()> {
    // Validate the immutable archive before exposing even the first block. A
    // second walk needs only one descriptor regardless of the number of files
    walk(data, |entry| entry.validate()).map_err(InvalidTar)?;
    walk(data, |entry| {
        if !entry.directory() {
            emit(
                entry.bytes,
                json!({
                    "member_index": entry.index,
                    "header_offset": entry.offset,
                    "data_offset": entry.offset + BLOCK,
                    "length": entry.bytes.len(),
                    "name": entry.name()?,
                }),
            )?;
        }
        Ok(())
    })
}

fn walk(data: &[u8], mut visit: impl FnMut(Entry<'_>) -> Result<()>) -> Result<()> {
    if !data.len().is_multiple_of(BLOCK) {
        return Err("partial TAR block".into());
    }
    let mut remaining = data;
    let mut index = 0;
    loop {
        let (header, payload) = remaining
            .split_first_chunk::<BLOCK>()
            .ok_or("missing TAR terminator")?;
        if header.iter().all(|&byte| byte == 0) {
            if payload.len() < BLOCK || payload.iter().any(|&byte| byte != 0) {
                return Err("invalid TAR terminator or trailing data".into());
            }
            return Ok(());
        }
        // Each record consumes a whole header even if its file is empty
        let size = usize::try_from(octal(&header[124..136])?)?;
        let padded = size
            .checked_next_multiple_of(BLOCK)
            .ok_or("TAR size overflow")?;
        let (blocks, tail) = payload
            .split_at_checked(padded)
            .ok_or("truncated TAR member")?;
        let (bytes, padding) = blocks.split_at(size);
        visit(Entry {
            index,
            offset: data.len() - remaining.len(),
            header,
            bytes,
            padding,
        })?;
        remaining = tail;
        index += 1;
    }
}

impl Entry<'_> {
    const fn directory(&self) -> bool {
        self.header[156] == b'5'
    }

    fn validate(&self) -> Result<()> {
        let h = self.header;
        if &h[257..265] != b"ustar\x0000" {
            return Err("expected a POSIX ustar header".into());
        }
        // The checksum is the unsigned byte sum with the checksum field blanked
        let sum = h[..148]
            .iter()
            .chain(&h[156..])
            .map(|&b| u64::from(b))
            .sum::<u64>();
        if octal(&h[148..156])? != sum + 8 * u64::from(b' ') {
            return Err("TAR header checksum mismatch".into());
        }
        for field in [&h[100..108], &h[108..116], &h[116..124], &h[136..148]] {
            octal(field)?;
        }
        if !matches!(h[156], 0 | b'0' | b'5') || h[157..257].iter().any(|&b| b != 0) {
            return Err("unsupported TAR link, extension or member type".into());
        }
        if self.directory() && !self.bytes.is_empty() {
            return Err("TAR directory contains a payload".into());
        }
        if self.padding.iter().any(|&b| b != 0) {
            return Err("nonzero TAR member padding".into());
        }
        let name = self.name()?;
        let path = if self.directory() {
            name.strip_suffix('/').unwrap_or(&name)
        } else {
            &name
        };
        if path.contains(['\\', ':'])
            || path.chars().any(char::is_control)
            || path.split('/').any(|s| matches!(s, "" | ".."))
            || (!self.directory() && path.rsplit('/').next() == Some("."))
        {
            return Err("unsafe TAR member name".into());
        }
        Ok(())
    }

    fn name(&self) -> Result<String> {
        let prefix = text(&self.header[345..500])?;
        let name = text(&self.header[..100])?;
        if name.is_empty() {
            return Err("missing TAR member name".into());
        }
        Ok(if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        })
    }
}

fn text(field: &[u8]) -> Result<&str> {
    let raw = std::str::from_utf8(field)?.trim_end_matches('\0');
    if raw.contains('\0') {
        return Err("data after TAR name terminator".into());
    }
    Ok(raw)
}

fn octal(field: &[u8]) -> Result<u64> {
    let digits = std::str::from_utf8(field)?
        .trim_start_matches(' ')
        .trim_end_matches(['\0', ' ']);
    if !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err("invalid TAR octal field".into());
    }
    Ok(u64::from_str_radix(digits, 8)?)
}

#[cfg(test)]
#[path = "../tests/tar/members.rs"]
pub mod tests;
