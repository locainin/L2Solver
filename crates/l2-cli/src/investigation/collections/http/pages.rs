//! Bound each HTTP receipt independently of the number of chunks in a response

use super::{ByteRange, Connection, Part, Result, Stream, issue, parts, record};
use serde_json::{Value, json};

const RANGES: usize = 4096;
const WITNESSES: usize = 8192;

// A physical delivery can repeat through retransmissions. Bound total work
// separately from receipt size to avoid a product of dense spans and repeats
const MAX_WITNESSES: usize = 1 << 20;

pub(super) struct Delivery<'a> {
    pub stream: &'a Stream,
    pub key: &'a str,
    pub name: &'a str,
    pub source: Value,
    pub total: usize,
}

impl Delivery<'_> {
    // Source and body cursors advance together. Each page enters the same
    // ordered range assembly as an ordinary HTTP partial response
    pub(super) fn record(
        &self,
        db: &Connection,
        wire: &[u8],
        spans: &[ByteRange],
        mut start: usize,
    ) -> Result<()> {
        let mut sorted: Vec<_> = self.stream.origins.iter().collect();
        sorted.sort_by_key(|o| o.offset);
        let mut origins = sorted.as_slice();
        let mut packets = Vec::new();
        let mut bytes = Vec::new();
        let mut first = 0;
        let mut used = 0;
        for (index, range) in spans.iter().enumerate() {
            while let Some((head, rest)) = origins.split_first() {
                if head.offset.saturating_add(head.length) > range.offset {
                    break;
                }
                origins = rest;
            }
            let end = range
                .offset
                .checked_add(range.length)
                .ok_or("HTTP span overflow")?;
            let witnesses = origins.iter().copied().take_while(|o| o.offset < end);
            let before = packets.len();
            parts::packet_span(*range, witnesses, &mut packets)?;
            used += packets.len() - before;
            if used > MAX_WITNESSES || packets.len() - before > WITNESSES {
                return issue(
                    db,
                    "http",
                    json!({"key":self.key,"reason":"packet_witness_limit",
                    "flow": self.source.get("flow"),"start":start,"observed":used,
                    "limit":MAX_WITNESSES,"page_limit":WITNESSES}),
                );
            }
            if packets.len() > WITNESSES || index - first == RANGES {
                let page = spans.get(first..index).ok_or("missing HTTP page")?;
                self.page(
                    db,
                    start,
                    &bytes,
                    page,
                    packets.get(..before).ok_or("missing packet page")?,
                )?;
                start += bytes.len();
                first = index;
                bytes.clear();
                packets.drain(..before);
            }
            let data = range.slice(wire).ok_or("invalid HTTP body range")?;
            bytes.try_reserve(data.len())?;
            bytes.extend_from_slice(data);
        }
        self.page(
            db,
            start,
            &bytes,
            spans.get(first..).ok_or("invalid HTTP page")?,
            &packets,
        )
    }

    fn page(
        &self,
        db: &Connection,
        start: usize,
        bytes: &[u8],
        ranges: &[ByteRange],
        packets: &[[usize; 4]],
    ) -> Result<()> {
        let mut link = self.source.clone();
        let metadata = link.as_object_mut().ok_or("invalid HTTP source receipt")?;
        metadata.insert("ranges".into(), json!(ranges));
        metadata.insert("packets".into(), json!(packets));
        record(
            db,
            "http",
            self.key,
            self.name,
            &Part {
                start,
                total: self.total,
                data: bytes,
            },
            &link,
        )
    }
}
