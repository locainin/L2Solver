pub mod common;

use common::pcapng::{LE, TestResult, section_header_without_options};
use l2_pcap::{MAX_BLOCK_LENGTH, MAX_INPUT_BYTES, PcapNgReader};
use std::io::{self, Read};

fn to_usize(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|error| io::Error::other(error.to_string()))
}

fn to_u64(value: usize) -> io::Result<u64> {
    u64::try_from(value).map_err(|error| io::Error::other(error.to_string()))
}

fn copy_segment(dst: &mut [u8], src: &[u8], src_offset: usize) -> io::Result<usize> {
    let available = src.len().saturating_sub(src_offset);
    let count = available.min(dst.len());
    let from = src
        .get(src_offset..src_offset + count)
        .ok_or_else(|| io::Error::other("PCAPNG budget source range"))?;
    let to = dst
        .get_mut(..count)
        .ok_or_else(|| io::Error::other("PCAPNG budget target range"))?;
    to.copy_from_slice(from);
    Ok(count)
}

struct ExactBudgetCapture {
    position: u64,
    section: Vec<u8>,
    full_region: u64,
    final_block_length: u64,
}

impl ExactBudgetCapture {
    fn new() -> Self {
        let section = section_header_without_options(LE, -1);
        let remaining =
            MAX_INPUT_BYTES.saturating_sub(u64::try_from(section.len()).unwrap_or(u64::MAX));
        let block_len = u64::try_from(MAX_BLOCK_LENGTH).unwrap_or(u64::MAX);
        let full_region = (remaining / block_len).saturating_mul(block_len);
        Self {
            position: 0,
            section,
            full_region,
            final_block_length: remaining.saturating_sub(full_region),
        }
    }

    fn write_block_range(dst: &mut [u8], block_len: u64, mut offset: u64) -> io::Result<()> {
        let len_bytes = u32::try_from(block_len)
            .map_err(|error| io::Error::other(error.to_string()))?
            .to_le_bytes();
        let mut header = [0; 8];
        header[..4].copy_from_slice(&0x8000_0001_u32.to_le_bytes());
        header[4..].copy_from_slice(&len_bytes);

        let mut written = 0;
        let body_end = block_len.saturating_sub(4);
        while written < dst.len() {
            let tail = dst
                .get_mut(written..)
                .ok_or_else(|| io::Error::other("destination range"))?;
            let count = if offset < 8 {
                copy_segment(tail, &header, to_usize(offset)?)?
            } else if offset < body_end {
                let count = to_usize(body_end - offset)?.min(tail.len());
                tail.get_mut(..count)
                    .ok_or_else(|| io::Error::other("body range"))?
                    .fill(0);
                count
            } else {
                copy_segment(tail, &len_bytes, to_usize(offset - body_end)?)?
            };
            written += count;
            offset += to_u64(count)?;
        }
        Ok(())
    }
}

impl Read for ExactBudgetCapture {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = to_usize(
            MAX_INPUT_BYTES
                .saturating_sub(self.position)
                .min(to_u64(buffer.len())?),
        )?;
        let section_len = to_u64(self.section.len())?;
        let full_len = to_u64(MAX_BLOCK_LENGTH)?;
        let mut written = 0;
        while written < count {
            let tail = buffer
                .get_mut(written..count)
                .ok_or_else(|| io::Error::other("target range"))?;
            let step = if self.position < section_len {
                copy_segment(tail, &self.section, to_usize(self.position)?)?
            } else {
                let relative = self.position - section_len;
                let (block_len, block_offset) = if relative < self.full_region {
                    (full_len, relative % full_len)
                } else {
                    (self.final_block_length, relative - self.full_region)
                };
                let step = to_usize(block_len.saturating_sub(block_offset))?.min(tail.len());
                let chunk = tail
                    .get_mut(..step)
                    .ok_or_else(|| io::Error::other("chunk range"))?;
                Self::write_block_range(chunk, block_len, block_offset)?;
                step
            };
            self.position += to_u64(step)?;
            written += step;
        }
        Ok(count)
    }
}

#[test]
fn accepts_exact_input_boundary() -> TestResult {
    let mut reader = PcapNgReader::new(ExactBudgetCapture::new())?;
    assert!(reader.next_packet()?.is_none());
    assert!(matches!(reader.next_packet(), Ok(None)));
    Ok(())
}
