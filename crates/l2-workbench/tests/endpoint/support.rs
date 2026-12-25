use std::{
    fmt::{self, Write as _},
    ops::Range,
};

// Self-contained alias so both l2-workbench tests and fuzz/src/endpoint_seeds.rs can include this file
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
pub const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
pub const ALT_CLIENT_IP: [u8; 4] = [203, 0, 113, 10];
pub const ALT_SERVER_IP: [u8; 4] = [203, 0, 113, 20];
pub const IPV6_CLIENT: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const IPV6_SERVER: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub const UDP_FLOW: &str = "192.0.2.10:40000->198.51.100.20:53";
pub const ALT_UDP_FLOW: &str = "203.0.113.10:41000->203.0.113.20:53";

/// Build one valid generic USN V2 or V3 record
pub fn usn_record(v3: bool, usn: u64, name: &str) -> Result<Vec<u8>, FixtureError> {
    let encoded = utf16le(name);
    let (shift, header_len) = if v3 { (16, 76) } else { (0, 60) };
    let mut rec = vec![0_u8; header_len + encoded.len()];
    let rec_len = u32::try_from(rec.len())?;
    put_u32(&mut rec, 0, rec_len)?;
    put_u16(&mut rec, 4, if v3 { 3 } else { 2 })?;
    if v3 {
        put_bytes(&mut rec, 8, &17_u128.to_le_bytes())?;
        put_bytes(&mut rec, 24, &8_u128.to_le_bytes())?;
    } else {
        put_u64s(&mut rec, 8, &[17, 8])?;
    }
    put_u64s(&mut rec, 24 + shift, &[usn, 100])?;
    put_u32(&mut rec, 40 + shift, 0x0000_8000)?;
    put_u32(&mut rec, 52 + shift, 0x20)?;
    put_u16(&mut rec, 56 + shift, u16::try_from(encoded.len())?)?;
    put_u16(&mut rec, 58 + shift, u16::try_from(header_len)?)?;
    put_bytes(&mut rec, header_len, &encoded)?;
    Ok(rec)
}

/// Build one valid generic MFT FILE record
pub fn mft_record(si_creation_time: u64) -> Result<Vec<u8>, FixtureError> {
    let mut rec = vec![0_u8; 1024];
    put_bytes(&mut rec, 0, b"FILE")?;
    for (o, v) in [(4, 48_u16), (6, 3), (16, 1), (20, 56), (22, 1)] {
        put_u16(&mut rec, o, v)?;
    }
    for (o, v) in [
        (48, 0xaaaa),
        (50, 0x1111),
        (52, 0x2222),
        (510, 0xaaaa),
        (1022, 0xaaaa),
    ] {
        put_u16(&mut rec, o, v)?;
    }
    for (o, v) in [(24, 240_u32), (28, 1024), (44, 1), (236, u32::MAX)] {
        put_u32(&mut rec, o, v)?;
    }
    // $STANDARD_INFORMATION (0x10) at 56, then $FILE_NAME (0x30) at 128
    put_attr(&mut rec, 56, 0x10, 72, 48)?;
    put_u64s(&mut rec, 80, &[si_creation_time, 200, 300, 400])?;
    let name = "alpha.bin";
    let encoded = utf16le(name);
    put_attr(&mut rec, 128, 0x30, 90 + encoded.len(), 66 + encoded.len())?;
    put_u64s(&mut rec, 152, &[0, 100, 200, 300, 400])?;
    put_bytes(
        &mut rec,
        216,
        &[u8::try_from(name.encode_utf16().count())?, 1],
    )?;
    put_bytes(&mut rec, 218, &encoded)?;
    Ok(rec)
}

/// Build one generic Sysmon XML event
pub fn sysmon_event_xml() -> String {
    "<Events><Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-Sysmon\"/><EventID>2</EventID><EventRecordID>18</EventRecordID><TimeCreated SystemTime=\"2025-01-02T00:00:00.0000000Z\"/></System><EventData><Data Name=\"UtcTime\">2025-01-02T00:00:00.0000000Z</Data><Data Name=\"ProcessGuid\">{A}</Data><Data Name=\"ProcessId\">12</Data><Data Name=\"Image\">worker.exe</Data><Data Name=\"TargetFilename\">C:\\Temp\\alpha.bin</Data><Data Name=\"PreviousCreationUtcTime\">2025-01-01T00:00:00.0000000Z</Data><Data Name=\"CreationUtcTime\">2025-01-02T00:00:00.0000000Z</Data></EventData></Event></Events>".to_owned()
}

/// Build one generic EVTX file envelope with a single record
pub fn evtx_file() -> Result<Vec<u8>, FixtureError> {
    let mut f = vec![0_u8; 4096 + 65_536];
    put_bytes(&mut f, 0, b"ElfFile\0")?;
    put_bytes(&mut f, 4096, b"ElfChnk\0")?;
    put_bytes(&mut f, 4608, b"**\0\0")?;
    for (o, v) in [(36, 1_u16), (38, 3), (40, 4096), (42, 1)] {
        put_u16(&mut f, o, v)?;
    }
    for (o, v) in [
        (32, 128),
        (4136, 128),
        (4140, 512),
        (4144, 544),
        (4612, 32),
        (4636, 32),
    ] {
        put_u32(&mut f, o, v)?;
    }
    put_u64s(&mut f, 4120, &[7, 7])?;
    put_u64s(&mut f, 4616, &[7, 13])?;
    let rec_crc = crc32fast::hash(
        f.get(4608..4640)
            .ok_or(FixtureError("EVTX slice missing"))?,
    );
    // Write the event records CRC before computing the chunk header CRC covering bytes 4096..4216
    put_u32(&mut f, 4148, rec_crc)?;
    let slice = |r: Range<usize>| f.get(r).ok_or(FixtureError("EVTX slice missing"));
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(slice(4096..4216)?);
    hasher.update(slice(4224..4608)?);
    let (chunk_crc, hdr_crc) = (hasher.finalize(), crc32fast::hash(slice(0..120)?));
    for (o, v) in [(4220, chunk_crc), (124, hdr_crc)] {
        put_u32(&mut f, o, v)?;
    }
    Ok(f)
}

/// Hex-escape bytes in strace `-xx` format
pub fn hex_escape(payload: &[u8]) -> String {
    let mut out = String::with_capacity(payload.len().saturating_mul(4));
    for byte in payload {
        let _ = write!(out, "\\x{byte:02x}");
    }
    out
}

/// Build one complete outbound UDP strace line
pub fn strace_sendto_line(endpoints: &str, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let esc = hex_escape(payload);
    format!("412 sendto(5<UDP:[{endpoints}]>, \"{esc}\", {n}, 0, NULL, 0) = {n}\n").into_bytes()
}

pub fn put_u16(b: &mut [u8], off: usize, v: u16) -> Result<(), FixtureError> {
    put_bytes(b, off, &v.to_le_bytes())
}

pub fn put_u32(b: &mut [u8], off: usize, v: u32) -> Result<(), FixtureError> {
    put_bytes(b, off, &v.to_le_bytes())
}

pub fn put_u64(b: &mut [u8], off: usize, v: u64) -> Result<(), FixtureError> {
    put_bytes(b, off, &v.to_le_bytes())
}

fn put_attr(
    b: &mut [u8],
    off: usize,
    kind: u32,
    len: usize,
    vlen: usize,
) -> Result<(), FixtureError> {
    put_u32(b, off, kind)?;
    put_u32(b, off + 4, u32::try_from(len)?)?;
    put_u32(b, off + 16, u32::try_from(vlen)?)?;
    put_u16(b, off + 20, 24)
}

fn put_u64s(b: &mut [u8], off: usize, values: &[u64]) -> Result<(), FixtureError> {
    for (i, &v) in values.iter().enumerate() {
        put_u64(b, off + i * 8, v)?;
    }
    Ok(())
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put_bytes(bytes: &mut [u8], offset: usize, value: &[u8]) -> Result<(), FixtureError> {
    let end = offset
        .checked_add(value.len())
        .ok_or(FixtureError("range overflow"))?;
    bytes
        .get_mut(offset..end)
        .ok_or(FixtureError("range outside buffer"))?
        .copy_from_slice(value);
    Ok(())
}

#[derive(Debug)]
pub struct FixtureError(pub &'static str);

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for FixtureError {}

impl From<std::num::TryFromIntError> for FixtureError {
    fn from(_: std::num::TryFromIntError) -> Self {
        Self("fixture integer is out of range")
    }
}
