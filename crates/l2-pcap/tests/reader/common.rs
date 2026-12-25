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
