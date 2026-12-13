use std::io::{self, Read};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// Test builders keep byte-order details beside the cases that exercise them
#[derive(Clone, Copy)]
pub enum ByteOrder {
    Little,
    Big,
}

pub const LE: ByteOrder = ByteOrder::Little;
pub const BE: ByteOrder = ByteOrder::Big;

#[derive(Clone, Copy)]
pub struct CaptureConfig {
    pub order: ByteOrder,
    pub nanoseconds: bool,
    pub snaplen: u32,
    pub network: u32,
}

#[derive(Clone, Copy)]
pub struct PacketConfig<'a> {
    pub seconds: u32,
    pub fraction: u32,
    pub bytes: &'a [u8],
    pub original_len: u32,
}

pub fn push_u16(out: &mut Vec<u8>, value: u16, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    out.extend_from_slice(&bytes);
}

pub fn push_u32(out: &mut Vec<u8>, value: u32, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    out.extend_from_slice(&bytes);
}

#[must_use]
pub fn global_header(order: ByteOrder, nanoseconds: bool, snaplen: u32, network: u32) -> Vec<u8> {
    let magic = match (order, nanoseconds) {
        (ByteOrder::Little, false) => [0xd4, 0xc3, 0xb2, 0xa1],
        (ByteOrder::Big, false) => [0xa1, 0xb2, 0xc3, 0xd4],
        (ByteOrder::Little, true) => [0x4d, 0x3c, 0xb2, 0xa1],
        (ByteOrder::Big, true) => [0xa1, 0xb2, 0x3c, 0x4d],
    };
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&magic);
    push_u16(&mut out, 2, order);
    push_u16(&mut out, 4, order);
    // Reserved fields must be ignored by the reader
    push_u32(&mut out, 0x1122_3344, order);
    push_u32(&mut out, 0x5566_7788, order);
    push_u32(&mut out, snaplen, order);
    push_u32(&mut out, network, order);
    out
}

#[must_use]
pub fn record_header(
    order: ByteOrder,
    seconds: u32,
    fraction: u32,
    captured_len: u32,
    original_len: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    for value in [seconds, fraction, captured_len, original_len] {
        push_u32(&mut out, value, order);
    }
    out
}

/// # Panics
///
/// Panics when the fixture payload length does not fit in a 32-bit capture length
#[must_use]
pub fn one_packet(capture: CaptureConfig, packet: PacketConfig<'_>) -> Vec<u8> {
    assert!(
        u32::try_from(packet.bytes.len()).is_ok(),
        "fixture length must fit in u32"
    );
    let captured_len = u32::try_from(packet.bytes.len()).unwrap_or_default();
    let mut out = global_header(
        capture.order,
        capture.nanoseconds,
        capture.snaplen,
        capture.network,
    );
    out.extend_from_slice(&record_header(
        capture.order,
        packet.seconds,
        packet.fraction,
        captured_len,
        packet.original_len,
    ));
    out.extend_from_slice(packet.bytes);
    out
}

/// Build a little-endian microsecond PCAP capture containing one packet at t=1.0s
#[must_use]
pub fn le_packet(snaplen: u32, network: u32, bytes: &[u8], original_len: u32) -> Vec<u8> {
    one_packet(
        CaptureConfig {
            order: LE,
            nanoseconds: false,
            snaplen,
            network,
        },
        PacketConfig {
            seconds: 1,
            fraction: 0,
            bytes,
            original_len,
        },
    )
}

#[must_use]
pub fn prefix(bytes: &[u8], length: usize) -> &[u8] {
    bytes.get(..length).unwrap_or_default()
}

/// Replace one equal-length range in a byte fixture
///
/// # Errors
///
/// Returns an error when the range is out of bounds or its length differs from the replacement
pub fn replace_bytes(
    bytes: &mut [u8],
    start: usize,
    end: usize,
    replacement: &[u8],
) -> Result<(), &'static str> {
    let dst = bytes
        .get_mut(start..end)
        .ok_or("fixture range is out of bounds")?;
    if dst.len() != replacement.len() {
        return Err("fixture replacement length differs from its range");
    }
    dst.copy_from_slice(replacement);
    Ok(())
}

fn to_usize(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|error| io::Error::other(error.to_string()))
}

fn copy_slice(dst: &mut [u8], src: &[u8], offset: usize) -> io::Result<usize> {
    let count = dst.len().min(src.len().saturating_sub(offset));
    let from = src
        .get(offset..offset + count)
        .ok_or_else(|| io::Error::other("fixture source range"))?;
    let to = dst
        .get_mut(..count)
        .ok_or_else(|| io::Error::other("fixture target range"))?;
    to.copy_from_slice(from);
    Ok(count)
}

// Generate the large boundary input without keeping a multi-megabyte fixture
pub struct BoundaryCapture {
    pub position: u64,
    pub total: u64,
    pub full_record_total: u64,
    pub full_region: u64,
    pub final_captured: u32,
}

impl BoundaryCapture {
    #[must_use]
    pub fn new(extra_byte: bool) -> Self {
        let full_record_total = u64::from(l2_pcap::MAX_FRAME_LENGTH) + 16;
        let available = l2_pcap::MAX_INPUT_BYTES - 24;
        let full_region = (available / full_record_total) * full_record_total;
        let final_captured = u32::try_from(available - full_region - 16).unwrap_or_default();
        Self {
            position: 0,
            total: l2_pcap::MAX_INPUT_BYTES + u64::from(extra_byte),
            full_record_total,
            full_region,
            final_captured,
        }
    }

    #[must_use]
    pub fn record_header(captured: u32) -> [u8; 16] {
        let mut header = [0; 16];
        let bytes = captured.to_le_bytes();
        header[8..12].copy_from_slice(&bytes);
        header[12..16].copy_from_slice(&bytes);
        header
    }
}

impl Read for BoundaryCapture {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        const GLOBAL: [u8; 24] = [
            0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        let requested =
            u64::try_from(buffer.len()).map_err(|error| io::Error::other(error.to_string()))?;
        let count = to_usize(self.total.saturating_sub(self.position).min(requested))?;
        let mut written = 0;
        while written < count {
            let tail = buffer
                .get_mut(written..count)
                .ok_or_else(|| io::Error::other("destination range"))?;
            let step = if self.position >= l2_pcap::MAX_INPUT_BYTES {
                // The optional byte is only exposed after the accepted budget
                tail.fill(0);
                tail.len()
            } else if self.position < 24 {
                copy_slice(tail, &GLOBAL, to_usize(self.position)?)?
            } else {
                let relative = self.position - 24;
                let (rec_offset, captured) = if relative < self.full_region {
                    (relative % self.full_record_total, l2_pcap::MAX_FRAME_LENGTH)
                } else {
                    (relative - self.full_region, self.final_captured)
                };
                if rec_offset < 16 {
                    copy_slice(tail, &Self::record_header(captured), to_usize(rec_offset)?)?
                } else {
                    let step = tail
                        .len()
                        .min(to_usize(u64::from(captured) + 16 - rec_offset)?);
                    tail.get_mut(..step)
                        .ok_or_else(|| io::Error::other("payload range"))?
                        .fill(0);
                    step
                }
            };
            let delta = u64::try_from(step).map_err(|error| io::Error::other(error.to_string()))?;
            self.position = self
                .position
                .checked_add(delta)
                .ok_or_else(|| io::Error::other("position overflow"))?;
            written += step;
        }
        Ok(count)
    }
}
