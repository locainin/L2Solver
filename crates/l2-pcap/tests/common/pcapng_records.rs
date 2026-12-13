// Minimal wire records keep limit tests independent of option and metadata fixtures
#[derive(Clone, Copy)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    #[must_use]
    pub const fn u16(self, v: u16) -> [u8; 2] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    #[must_use]
    pub const fn u32(self, v: u32) -> [u8; 4] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    #[must_use]
    pub const fn u64(self, v: u64) -> [u8; 8] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }
}

pub fn extend_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    out.resize(out.len() + (4 - bytes.len() % 4) % 4, 0);
}

#[must_use]
pub fn shb_body(o: ByteOrder, len: i64) -> Vec<u8> {
    let mut b = Vec::with_capacity(16);
    b.extend(o.u32(0x1a2b_3c4d));
    b.extend(o.u16(1));
    b.extend(o.u16(0));
    b.extend(o.u64(u64::from_ne_bytes(len.to_ne_bytes())));
    b
}

#[must_use]
pub fn section_header_without_options(o: ByteOrder, len: i64) -> Vec<u8> {
    block(o, 0x0a0d_0d0a, &shb_body(o, len))
}

#[must_use]
pub fn idb_body(o: ByteOrder, link: u16, snaplen: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend(o.u16(link));
    b.extend(o.u16(0));
    b.extend(o.u32(snaplen));
    b
}

#[must_use]
pub fn interface_without_options(o: ByteOrder, snaplen: u32) -> Vec<u8> {
    block(o, 1, &idb_body(o, 1, snaplen))
}

#[must_use]
pub fn epb_body(o: ByteOrder, id: u32, ts: u64, bytes: &[u8], orig: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(20 + bytes.len() + 3);
    b.extend(o.u32(id));
    b.extend(o.u32(u32::try_from(ts >> 32).unwrap_or_default()));
    b.extend(o.u32(u32::try_from(ts & u64::from(u32::MAX)).unwrap_or_default()));
    b.extend(o.u32(u32::try_from(bytes.len()).unwrap_or_default()));
    b.extend(o.u32(orig));
    // Packet alignment belongs to the block body even when no options follow
    extend_padded(&mut b, bytes);
    b
}

#[must_use]
pub fn enhanced_packet_without_options(
    o: ByteOrder,
    id: u32,
    ts: u64,
    bytes: &[u8],
    orig: u32,
) -> Vec<u8> {
    block(o, 6, &epb_body(o, id, ts, bytes, orig))
}

#[must_use]
pub fn block(o: ByteOrder, block_type: u32, body: &[u8]) -> Vec<u8> {
    let total = u32::try_from(body.len() + 12).unwrap_or_default();
    let mut out = Vec::with_capacity(usize::try_from(total).unwrap_or_default());
    out.extend(o.u32(block_type));
    out.extend(o.u32(total));
    out.extend_from_slice(body);
    out.extend(o.u32(total));
    out
}
