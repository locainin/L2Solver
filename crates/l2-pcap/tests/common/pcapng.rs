#[path = "pcapng_records.rs"]
mod records;

pub use records::{
    ByteOrder, block, enhanced_packet_without_options, interface_without_options,
    section_header_without_options,
};
use records::{epb_body, extend_padded, idb_body, shb_body};

use l2_capture::CapturedFrame;
use l2_pcap::{CollectionSummary, Error, PcapNgReader};
use std::io::{Cursor, Read};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub type Opt<'a> = (u16, &'a [u8]);

pub const LE: ByteOrder = ByteOrder::Little;
pub const BE: ByteOrder = ByteOrder::Big;

// Preserve section order when joining variable-length fixture records
#[must_use]
pub fn concat(records: &[Vec<u8>]) -> Vec<u8> {
    records.concat()
}

#[must_use]
pub fn option(o: ByteOrder, code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len() + 3);
    out.extend(o.u16(code));
    out.extend(o.u16(u16::try_from(value.len()).unwrap_or_default()));
    extend_padded(&mut out, value);
    out
}

#[must_use]
pub fn options(o: ByteOrder, values: &[Opt<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, value) in values {
        out.extend_from_slice(&option(o, *code, value));
    }
    out.extend_from_slice(&option(o, 0, &[]));
    out
}

fn block_with_opts(o: ByteOrder, ty: u32, mut body: Vec<u8>, opts: &[Opt<'_>]) -> Vec<u8> {
    body.extend_from_slice(&options(o, opts));
    block(o, ty, &body)
}

#[must_use]
pub fn section_header(o: ByteOrder, len: i64) -> Vec<u8> {
    section_header_with_options(o, len, &[])
}

#[must_use]
pub fn section_header_with_options(o: ByteOrder, len: i64, opts: &[Opt<'_>]) -> Vec<u8> {
    block_with_opts(o, 0x0a0d_0d0a, shb_body(o, len), opts)
}

#[must_use]
pub fn interface(o: ByteOrder, snaplen: u32, opts: &[Opt<'_>]) -> Vec<u8> {
    interface_with_link(o, 1, snaplen, opts)
}

#[must_use]
pub fn interface_with_link(o: ByteOrder, link: u16, snaplen: u32, opts: &[Opt<'_>]) -> Vec<u8> {
    block_with_opts(o, 1, idb_body(o, link, snaplen), opts)
}

#[must_use]
pub fn enhanced_packet(
    o: ByteOrder,
    id: u32,
    ts: u64,
    bytes: &[u8],
    orig: u32,
    opts: &[Opt<'_>],
) -> Vec<u8> {
    block_with_opts(o, 6, epb_body(o, id, ts, bytes, orig), opts)
}

#[must_use]
pub fn packet_block_raw(
    o: ByteOrder,
    id: u16,
    drops: u16,
    ts: u64,
    bytes: &[u8],
    (cap_len, orig): (u32, u32),
    opts: Option<&[Opt<'_>]>,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(20 + bytes.len() + 3);
    b.extend(o.u16(id));
    b.extend(o.u16(drops));
    b.extend(o.u32(u32::try_from(ts >> 32).unwrap_or_default()));
    b.extend(o.u32(u32::try_from(ts & u64::from(u32::MAX)).unwrap_or_default()));
    b.extend(o.u32(cap_len));
    b.extend(o.u32(orig));
    extend_padded(&mut b, bytes);
    if let Some(opts) = opts {
        b.extend_from_slice(&options(o, opts));
    }
    block(o, 2, &b)
}

#[must_use]
pub fn packet_block(
    o: ByteOrder,
    id: u16,
    drops: u16,
    ts: u64,
    bytes: &[u8],
    orig: u32,
    opts: &[Opt<'_>],
) -> Vec<u8> {
    let cap = u32::try_from(bytes.len()).unwrap_or_default();
    packet_block_raw(o, id, drops, ts, bytes, (cap, orig), Some(opts))
}

#[must_use]
pub fn simple_packet(o: ByteOrder, bytes: &[u8], orig: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + bytes.len() + 3);
    b.extend(o.u32(orig));
    extend_padded(&mut b, bytes);
    block(o, 3, &b)
}

#[must_use]
pub fn statistics(o: ByteOrder, id: u32, opts: &[Opt<'_>]) -> Vec<u8> {
    let mut b = Vec::with_capacity(12);
    b.extend(o.u32(id));
    b.extend(o.u32(0));
    b.extend(o.u32(1));
    block_with_opts(o, 5, b, opts)
}

#[must_use]
pub fn cap(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks.iter().map(Vec::len).sum());
    for part in blocks {
        out.extend_from_slice(part);
    }
    out
}

#[must_use]
pub fn shb_idb(o: ByteOrder, snaplen: u32, opts: &[Opt<'_>]) -> Vec<u8> {
    cap(&[section_header(o, -1), interface(o, snaplen, opts)])
}

/// # Errors
///
/// Returns any reader construction error
pub fn open(bytes: Vec<u8>) -> Result<PcapNgReader<Cursor<Vec<u8>>>, Error> {
    PcapNgReader::new(Cursor::new(bytes))
}

/// # Errors
///
/// Returns the underlying reader error or `Error::ReaderTerminated` on EOF
pub fn first_frame(reader: &mut PcapNgReader<impl Read>) -> Result<CapturedFrame, Error> {
    reader.next_packet()?.ok_or(Error::ReaderTerminated)
}

/// # Errors
///
/// Returns any reader construction or packet-decoding error
pub fn read_one(capture: Vec<u8>) -> Result<CapturedFrame, Error> {
    first_frame(&mut open(capture)?)
}

/// # Errors
///
/// Returns any reader construction or packet-decoding error
pub fn next_res(capture: Vec<u8>) -> Result<Option<CapturedFrame>, Error> {
    open(capture)?.next_packet()
}

/// # Errors
///
/// Returns any reader construction or packet-decoding error
pub fn drain_summary(capture: Vec<u8>) -> Result<CollectionSummary, Error> {
    let mut reader = open(capture)?;
    while reader.next_packet()?.is_some() {}
    Ok(reader.collection_summary())
}
