//! Single-pass flat-arena JSON parser and direct canonical/schema emitter
//!
//! Validates JSON strictly per RFC 8259 / `serde_json` in one linear pass,
//! reuses all arena buffers across receipts to avoid allocator page churn,
//! and emits canonical JSON and schema-encoded JSON directly into byte buffers

use super::{
    canonical_json::MAX_DEPTH,
    schema::{MAX_SCHEMA_BYTES, MAX_SCHEMA_FIELDS, MAX_SCHEMA_SOURCE_DEPTH, MAX_SCHEMAS},
    scratch::{Charge, Scratch},
};
use std::{
    collections::{HashMap, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    io,
};

#[derive(Clone, Copy)]
enum KeyRef {
    // Plain unescaped key slice in the input (inner bytes without quotes)
    Borrowed {
        start: u32,
        len: u32,
    },
    // Unescaped key stored in `arena.decoded_keys` (decoded UTF-8) + JSON-quoted slice in `arena.escaped_out`
    Escaped {
        decoded_start: u32,
        decoded_len: u32,
        quoted_start: u32,
        quoted_len: u32,
    },
}

#[derive(Clone, Copy)]
enum ArenaNode {
    Null,
    False,
    True,
    // Already-canonical raw JSON slice in input bytes (quoted plain string or canonical int)
    InputRaw {
        start: u32,
        len: u32,
    },
    // Already-canonical JSON slice in `arena.escaped_out` (escaped string or normalized number)
    ArenaRaw {
        start: u32,
        len: u32,
    },
    Array {
        start: u32,
        len: u32,
    },
    Object {
        start: u32,
        len: u32,
        // Resolved during schema collection; u16::MAX means inline fallback
        schema_id: u16,
    },
}

const NO_SCHEMA: u16 = u16::MAX;

/// Reusable single-pass JSON arena shared across receipts on one thread
pub(super) struct JsonArena<'budget> {
    storage: Charge<'budget>,
    nodes: Vec<ArenaNode>,
    members: Vec<(KeyRef, u32)>,
    elements: Vec<u32>,
    temp_members: Vec<(KeyRef, u32)>,
    temp_elements: Vec<u32>,
    decoded_keys: Vec<u8>,
    escaped_out: Vec<u8>,
    max_depth: usize,
    root: u32,
    // Reusable schema-collection buffers
    schema_shapes: Vec<(u32, u32)>,
    schema_keys: Vec<KeyRef>,
    schema_lookup: HashMap<u64, Vec<u16>>,
}

// Admit capacity increases before allocation. Clearing a reused vector keeps its charge
#[inline]
fn reserve<T>(values: &mut Vec<T>, additional: usize, storage: &mut Charge<'_>) -> io::Result<()> {
    let capacity = values.capacity();
    if additional <= capacity - values.len() {
        return Ok(());
    }
    grow_storage(values, additional, storage)
}

// Reused buffers normally have enough space for the next receipt
#[cold]
fn grow_storage<T>(
    values: &mut Vec<T>,
    additional: usize,
    storage: &mut Charge<'_>,
) -> io::Result<()> {
    let capacity = values.capacity();
    let overflow = || io::Error::other("receipt arena capacity overflow");
    let needed = values.len().checked_add(additional).ok_or_else(overflow)?;
    let target = needed.max(capacity.saturating_mul(2)).max(4);
    let bytes = (target - capacity)
        .checked_mul(size_of::<T>())
        .ok_or_else(overflow)?;
    storage.grow(u64::try_from(bytes).map_err(io::Error::other)?)?;
    values
        .try_reserve_exact(target - values.len())
        .map_err(io::Error::other)
}

impl<'budget> JsonArena<'budget> {
    pub(super) fn new(scratch: &'budget Scratch) -> Self {
        Self {
            storage: scratch.empty_charge(),
            nodes: Vec::new(),
            members: Vec::new(),
            elements: Vec::new(),
            temp_members: Vec::new(),
            temp_elements: Vec::new(),
            decoded_keys: Vec::new(),
            escaped_out: Vec::new(),
            max_depth: 0,
            root: 0,
            schema_shapes: Vec::new(),
            schema_keys: Vec::new(),
            schema_lookup: HashMap::new(),
        }
    }

    pub(super) const fn within_schema_depth(&self) -> bool {
        self.max_depth <= MAX_SCHEMA_SOURCE_DEPTH
    }

    /// Parse and strictly validate one JSON document in a single linear pass
    pub(super) fn parse(&mut self, bytes: &[u8], scratch: &Scratch) -> io::Result<()> {
        self.nodes.clear();
        self.members.clear();
        self.elements.clear();
        self.temp_members.clear();
        self.temp_elements.clear();
        self.decoded_keys.clear();
        self.escaped_out.clear();
        self.max_depth = 0;

        let text = std::str::from_utf8(bytes)
            .map_err(|_| io::Error::other("receipt JSON is not valid UTF-8"))?;
        // Hold the base workspace charge during parsing so sibling fields reuse capacity
        let mut workspace = scratch.claim(256)?;
        let mut parser = Parser {
            arena: self,
            bytes,
            text,
            pos: 0,
            scratch,
        };
        parser.skip_ws();
        if parser.pos >= bytes.len() {
            return Err(io::Error::other("empty receipt JSON"));
        }
        let root = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != bytes.len() {
            return Err(io::Error::other("trailing bytes after receipt JSON"));
        }
        let max_depth = u64::try_from(self.max_depth).map_err(io::Error::other)?;
        // Enforce the exact workspace admission bound for the parsed nesting depth
        let total_cost = max_depth * max_depth * 4 + (max_depth + 1) * 256;
        if let Some(extra) = total_cost.checked_sub(256)
            && extra > 0
        {
            workspace.grow(extra)?;
        }
        self.root = root;
        Ok(())
    }

    /// Emit canonical JSON directly into `out` without Serde visitor overhead
    pub(super) fn write_canonical(&self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.write_canonical_node(self.root, bytes, out)
    }

    fn write_canonical_node(&self, index: u32, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let node = *self
            .nodes
            .get(index as usize)
            .ok_or_else(|| io::Error::other("invalid arena node"))?;
        match node {
            ArenaNode::Null => out.extend_from_slice(b"null"),
            ArenaNode::False => out.extend_from_slice(b"false"),
            ArenaNode::True => out.extend_from_slice(b"true"),
            ArenaNode::InputRaw { start, len } => {
                let slice = slice_bytes(bytes, start, len)?;
                out.extend_from_slice(slice);
            }
            ArenaNode::ArenaRaw { start, len } => {
                let slice = slice_bytes(&self.escaped_out, start, len)?;
                out.extend_from_slice(slice);
            }
            ArenaNode::Array { start, len } => {
                out.push(b'[');
                let slice = slice_elems(&self.elements, start, len)?;
                for (i, &child) in slice.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    self.write_canonical_node(child, bytes, out)?;
                }
                out.push(b']');
            }
            ArenaNode::Object { start, len, .. } => {
                out.push(b'{');
                let slice = slice_members(&self.members, start, len)?;
                for (i, &(key, child)) in slice.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    self.write_quoted_key(key, bytes, out)?;
                    out.push(b':');
                    self.write_canonical_node(child, bytes, out)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }

    /// Collect schemas and emit `{"schemas":[...],"root":...}` directly into `out`
    pub(super) fn write_schema(
        &mut self,
        bytes: &[u8],
        scratch: &Scratch,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.schema_shapes.clear();
        self.schema_keys.clear();
        self.schema_lookup.clear();
        let mut schema_bytes = 0usize;
        let mut charge = scratch.claim(0)?;
        self.collect_schemas(self.root, bytes, &mut schema_bytes, &mut charge)?;

        out.extend_from_slice(b"{\"schemas\":[");
        for (i, &(start, len)) in self.schema_shapes.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            out.push(b'[');
            let keys = slice_keys(&self.schema_keys, start, len)?;
            for (j, &key) in keys.iter().enumerate() {
                if j != 0 {
                    out.push(b',');
                }
                self.write_quoted_key(key, bytes, out)?;
            }
            out.push(b']');
        }
        out.extend_from_slice(b"],\"root\":");
        self.write_encoded_node(self.root, bytes, out)?;
        out.push(b'}');
        Ok(())
    }

    fn collect_schemas(
        &mut self,
        index: u32,
        bytes: &[u8],
        schema_bytes: &mut usize,
        charge: &mut super::scratch::Charge<'_>,
    ) -> io::Result<()> {
        let node = *self
            .nodes
            .get(index as usize)
            .ok_or_else(|| io::Error::other("invalid arena node"))?;
        match node {
            ArenaNode::Object { start, len, .. } => {
                let schema_id = self.register_shape(start, len, bytes, schema_bytes, charge)?;
                if let Some(ArenaNode::Object {
                    schema_id: slot, ..
                }) = self.nodes.get_mut(index as usize)
                {
                    *slot = schema_id;
                }
                let end = (start as usize)
                    .checked_add(len as usize)
                    .ok_or_else(|| io::Error::other("member range overflow"))?;
                for pos in (start as usize)..end {
                    let child = self
                        .members
                        .get(pos)
                        .ok_or_else(|| io::Error::other("invalid member index"))?
                        .1;
                    self.collect_schemas(child, bytes, schema_bytes, charge)?;
                }
            }
            ArenaNode::Array { start, len } => {
                let end = (start as usize)
                    .checked_add(len as usize)
                    .ok_or_else(|| io::Error::other("element range overflow"))?;
                for pos in (start as usize)..end {
                    let child = *self
                        .elements
                        .get(pos)
                        .ok_or_else(|| io::Error::other("invalid element index"))?;
                    self.collect_schemas(child, bytes, schema_bytes, charge)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn register_shape(
        &mut self,
        start: u32,
        len: u32,
        bytes: &[u8],
        schema_bytes: &mut usize,
        charge: &mut super::scratch::Charge<'_>,
    ) -> io::Result<u16> {
        let count = len as usize;
        if count > MAX_SCHEMA_FIELDS {
            return Ok(NO_SCHEMA);
        }
        let hash = self.hash_member_keys(start, len, bytes)?;
        if let Some(existing) = self.find_shape(start, len, hash, bytes)? {
            return Ok(existing);
        }
        if self.schema_shapes.len() >= MAX_SCHEMAS {
            return Ok(NO_SCHEMA);
        }
        let slice = slice_members(&self.members, start, len)?;
        let mut total_key_bytes = 0usize;
        for &(key, _) in slice {
            let key_len = match key {
                KeyRef::Borrowed { len, .. } => len as usize,
                KeyRef::Escaped { decoded_len, .. } => decoded_len as usize,
            };
            total_key_bytes = total_key_bytes
                .checked_add(key_len)
                .ok_or_else(|| io::Error::other("receipt schema size overflow"))?;
        }
        let next_bytes = schema_bytes
            .checked_add(total_key_bytes)
            .ok_or_else(|| io::Error::other("receipt schema size overflow"))?;
        if next_bytes > MAX_SCHEMA_BYTES {
            return Ok(NO_SCHEMA);
        }
        let cost = u64::try_from(count)
            .ok()
            .and_then(|n| n.checked_mul(128))
            .and_then(|n| {
                u64::try_from(total_key_bytes)
                    .ok()
                    .and_then(|b| n.checked_add(b))
            })
            .and_then(|n| n.checked_add(512))
            .ok_or_else(|| io::Error::other("receipt schema size overflow"))?;
        charge.grow(cost)?;

        let id = u16::try_from(self.schema_shapes.len()).map_err(io::Error::other)?;
        let key_start = u32::try_from(self.schema_keys.len()).map_err(io::Error::other)?;
        let end = (start as usize)
            .checked_add(count)
            .ok_or_else(|| io::Error::other("member range overflow"))?;
        reserve(&mut self.schema_keys, count, &mut self.storage)?;
        reserve(&mut self.schema_shapes, 1, &mut self.storage)?;
        for pos in (start as usize)..end {
            let key = self
                .members
                .get(pos)
                .ok_or_else(|| io::Error::other("invalid member index"))?
                .0;
            self.schema_keys.push(key);
        }
        self.schema_shapes.push((key_start, len));
        self.schema_lookup.entry(hash).or_default().push(id);
        *schema_bytes = next_bytes;
        Ok(id)
    }

    fn hash_member_keys(&self, start: u32, len: u32, bytes: &[u8]) -> io::Result<u64> {
        let mut hasher = DefaultHasher::new();
        for &(key, _) in slice_members(&self.members, start, len)? {
            // Input bytes were already UTF-8 validated in `parse`; hash raw UTF-8 bytes directly
            self.key_bytes(key, bytes)?.hash(&mut hasher);
        }
        Ok(hasher.finish())
    }

    fn find_shape(&self, start: u32, len: u32, hash: u64, bytes: &[u8]) -> io::Result<Option<u16>> {
        let Some(bucket) = self.schema_lookup.get(&hash) else {
            return Ok(None);
        };
        let target = slice_members(&self.members, start, len)?;
        for &id in bucket {
            let Some(&(s_start, s_len)) = self.schema_shapes.get(usize::from(id)) else {
                continue;
            };
            if s_len != len {
                continue;
            }
            let shape = slice_keys(&self.schema_keys, s_start, s_len)?;
            let mut matched = true;
            for (&a, &(b, _)) in shape.iter().zip(target.iter()) {
                if self.key_bytes(a, bytes)? != self.key_bytes(b, bytes)? {
                    matched = false;
                    break;
                }
            }
            if matched {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    fn write_encoded_node(&self, index: u32, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let node = *self
            .nodes
            .get(index as usize)
            .ok_or_else(|| io::Error::other("invalid arena node"))?;
        match node {
            ArenaNode::Null => out.extend_from_slice(b"null"),
            ArenaNode::False => out.extend_from_slice(b"false"),
            ArenaNode::True => out.extend_from_slice(b"true"),
            ArenaNode::InputRaw { start, len } => {
                out.extend_from_slice(slice_bytes(bytes, start, len)?);
            }
            ArenaNode::ArenaRaw { start, len } => {
                out.extend_from_slice(slice_bytes(&self.escaped_out, start, len)?);
            }
            ArenaNode::Array { start, len } => {
                out.extend_from_slice(b"[0,[");
                for (i, &child) in slice_elems(&self.elements, start, len)?.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    self.write_encoded_node(child, bytes, out)?;
                }
                out.extend_from_slice(b"]]");
            }
            ArenaNode::Object {
                start,
                len,
                schema_id,
            } => {
                let slice = slice_members(&self.members, start, len)?;
                if schema_id == NO_SCHEMA {
                    out.extend_from_slice(b"[2,[");
                    for (i, &(key, child)) in slice.iter().enumerate() {
                        if i != 0 {
                            out.push(b',');
                        }
                        out.push(b'[');
                        self.write_quoted_key(key, bytes, out)?;
                        out.push(b',');
                        self.write_encoded_node(child, bytes, out)?;
                        out.push(b']');
                    }
                } else {
                    out.extend_from_slice(b"[1,");
                    write_u16(schema_id, out);
                    out.extend_from_slice(b",[");
                    for (i, &(_, child)) in slice.iter().enumerate() {
                        if i != 0 {
                            out.push(b',');
                        }
                        self.write_encoded_node(child, bytes, out)?;
                    }
                }
                out.extend_from_slice(b"]]");
            }
        }
        Ok(())
    }

    fn key_bytes<'a>(&'a self, key: KeyRef, bytes: &'a [u8]) -> io::Result<&'a [u8]> {
        match key {
            KeyRef::Borrowed { start, len } => slice_bytes(bytes, start, len),
            KeyRef::Escaped {
                decoded_start,
                decoded_len,
                ..
            } => {
                let s = decoded_start as usize;
                let e = s
                    .checked_add(decoded_len as usize)
                    .ok_or_else(|| io::Error::other("key range overflow"))?;
                self.decoded_keys
                    .get(s..e)
                    .ok_or_else(|| io::Error::other("invalid decoded key slice"))
            }
        }
    }

    fn write_quoted_key(&self, key: KeyRef, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        match key {
            KeyRef::Borrowed { start, len } => {
                // Input bytes immediately before `start` and after `start+len` are `"`
                let quote_start = start
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("invalid key quote"))?;
                let quote_len = len
                    .checked_add(2)
                    .ok_or_else(|| io::Error::other("key length overflow"))?;
                out.extend_from_slice(slice_bytes(bytes, quote_start, quote_len)?);
            }
            KeyRef::Escaped {
                quoted_start,
                quoted_len,
                ..
            } => {
                out.extend_from_slice(slice_bytes(&self.escaped_out, quoted_start, quoted_len)?);
            }
        }
        Ok(())
    }
}

struct Parser<'a, 'b, 'budget> {
    arena: &'a mut JsonArena<'budget>,
    bytes: &'b [u8],
    text: &'b str,
    pos: usize,
    scratch: &'a Scratch,
}

impl Parser<'_, '_, '_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> io::Result<u32> {
        if depth > MAX_DEPTH {
            return Err(io::Error::other("receipt nesting exceeds its limit"));
        }
        let &byte = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| io::Error::other("unexpected end of receipt JSON"))?;
        match byte {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string_value(),
            b't' => self.parse_literal(b"true", ArenaNode::True),
            b'f' => self.parse_literal(b"false", ArenaNode::False),
            b'n' => self.parse_literal(b"null", ArenaNode::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(io::Error::other("unexpected token in receipt JSON")),
        }
    }

    fn push_node(&mut self, node: ArenaNode) -> io::Result<u32> {
        let index = u32::try_from(self.arena.nodes.len()).map_err(io::Error::other)?;
        reserve(&mut self.arena.nodes, 1, &mut self.arena.storage)?;
        self.arena.nodes.push(node);
        Ok(index)
    }

    fn parse_literal(&mut self, expected: &[u8], node: ArenaNode) -> io::Result<u32> {
        let end = self
            .pos
            .checked_add(expected.len())
            .ok_or_else(|| io::Error::other("JSON offset overflow"))?;
        if self.bytes.get(self.pos..end) != Some(expected) {
            return Err(io::Error::other("invalid JSON literal"));
        }
        self.pos = end;
        self.push_node(node)
    }

    fn parse_string_value(&mut self) -> io::Result<u32> {
        let start = self.pos;
        let inner_start = start + 1;
        let tail = self
            .bytes
            .get(inner_start..)
            .ok_or_else(|| io::Error::other("unterminated JSON string"))?;
        let offset = memchr::memchr2(b'"', b'\\', tail)
            .ok_or_else(|| io::Error::other("unterminated JSON string"))?;
        let inner = tail
            .get(..offset)
            .ok_or_else(|| io::Error::other("invalid JSON string slice"))?;
        if inner.iter().any(|&b| b < 0x20) {
            return Err(io::Error::other(
                "unescaped control character in JSON string",
            ));
        }
        let hit = inner_start + offset;
        if self.bytes.get(hit) == Some(&b'\\') {
            return self.parse_escaped_string_value(start);
        }
        self.pos = hit + 1;
        let s = u32::try_from(start).map_err(io::Error::other)?;
        let len = u32::try_from(self.pos - start).map_err(io::Error::other)?;
        self.push_node(ArenaNode::InputRaw { start: s, len })
    }

    fn parse_escaped_string_value(&mut self, start: usize) -> io::Result<u32> {
        let tail = self
            .text
            .get(start..)
            .ok_or_else(|| io::Error::other("invalid string offset"))?;
        let mut stream = serde_json::Deserializer::from_str(tail).into_iter::<String>();
        let decoded = stream
            .next()
            .ok_or_else(|| io::Error::other("invalid escaped JSON string"))?
            .map_err(io::Error::other)?;
        let raw_len = stream.byte_offset();
        let cost = u64::try_from(raw_len)
            .ok()
            .and_then(|v| v.checked_mul(2))
            .and_then(|v| v.checked_add(256))
            .ok_or_else(|| io::Error::other("receipt string size overflow"))?;
        let _charge = self.scratch.claim_field(cost)?;
        let out_start = u32::try_from(self.arena.escaped_out.len()).map_err(io::Error::other)?;
        reserve(
            &mut self.arena.escaped_out,
            raw_len,
            &mut self.arena.storage,
        )?;
        serde_json::to_writer(&mut self.arena.escaped_out, &decoded).map_err(io::Error::other)?;
        let out_len = u32::try_from(self.arena.escaped_out.len() - out_start as usize)
            .map_err(io::Error::other)?;
        self.pos = start + raw_len;
        self.push_node(ArenaNode::ArenaRaw {
            start: out_start,
            len: out_len,
        })
    }

    fn parse_key(&mut self) -> io::Result<KeyRef> {
        let start = self.pos;
        if self.bytes.get(start) != Some(&b'"') {
            return Err(io::Error::other("expected JSON object key"));
        }
        let inner_start = start + 1;
        let tail = self
            .bytes
            .get(inner_start..)
            .ok_or_else(|| io::Error::other("unterminated JSON key"))?;
        let offset = memchr::memchr2(b'"', b'\\', tail)
            .ok_or_else(|| io::Error::other("unterminated JSON key"))?;
        let inner = tail
            .get(..offset)
            .ok_or_else(|| io::Error::other("invalid JSON key slice"))?;
        if inner.iter().any(|&b| b < 0x20) {
            return Err(io::Error::other("unescaped control character in JSON key"));
        }
        let hit = inner_start + offset;
        if self.bytes.get(hit) == Some(&b'\\') {
            let tail = self
                .text
                .get(start..)
                .ok_or_else(|| io::Error::other("invalid key offset"))?;
            let mut stream = serde_json::Deserializer::from_str(tail).into_iter::<String>();
            let decoded = stream
                .next()
                .ok_or_else(|| io::Error::other("invalid escaped JSON key"))?
                .map_err(io::Error::other)?;
            let raw_len = stream.byte_offset();
            let _temporary = self
                .scratch
                .claim_field(u64::try_from(decoded.capacity()).map_err(io::Error::other)?)?;
            let decoded_start =
                u32::try_from(self.arena.decoded_keys.len()).map_err(io::Error::other)?;
            reserve(
                &mut self.arena.decoded_keys,
                decoded.len(),
                &mut self.arena.storage,
            )?;
            self.arena
                .decoded_keys
                .extend_from_slice(decoded.as_bytes());
            let decoded_len = u32::try_from(decoded.len()).map_err(io::Error::other)?;
            let quoted_start =
                u32::try_from(self.arena.escaped_out.len()).map_err(io::Error::other)?;
            reserve(
                &mut self.arena.escaped_out,
                raw_len,
                &mut self.arena.storage,
            )?;
            serde_json::to_writer(&mut self.arena.escaped_out, &decoded)
                .map_err(io::Error::other)?;
            let quoted_len = u32::try_from(self.arena.escaped_out.len() - quoted_start as usize)
                .map_err(io::Error::other)?;
            self.pos = start + raw_len;
            return Ok(KeyRef::Escaped {
                decoded_start,
                decoded_len,
                quoted_start,
                quoted_len,
            });
        }
        let len = u32::try_from(offset).map_err(io::Error::other)?;
        let s = u32::try_from(inner_start).map_err(io::Error::other)?;
        self.pos = hit + 1;
        Ok(KeyRef::Borrowed { start: s, len })
    }

    fn parse_number(&mut self) -> io::Result<u32> {
        let start = self.pos;
        let negative = self.bytes.get(self.pos) == Some(&b'-');
        if negative {
            self.pos += 1;
        }
        let is_zero = self.scan_integer_digits()?;
        let has_frac_or_exp = self.scan_fraction_and_exponent()?;
        let end = self.pos;
        let len = end - start;
        if !has_frac_or_exp && self.is_canonical_integer(start, end, negative, is_zero) {
            let s = u32::try_from(start).map_err(io::Error::other)?;
            let l = u32::try_from(len).map_err(io::Error::other)?;
            return self.push_node(ArenaNode::InputRaw { start: s, len: l });
        }
        // Floats, -0, and out-of-range integers delegate to serde_json::Number for exact formatting
        let slice = self
            .text
            .get(start..end)
            .ok_or_else(|| io::Error::other("invalid number slice"))?;
        let number: serde_json::Number = serde_json::from_str(slice).map_err(io::Error::other)?;
        let out_start = u32::try_from(self.arena.escaped_out.len()).map_err(io::Error::other)?;
        reserve(&mut self.arena.escaped_out, 32, &mut self.arena.storage)?;
        serde_json::to_writer(&mut self.arena.escaped_out, &number).map_err(io::Error::other)?;
        let out_len = u32::try_from(self.arena.escaped_out.len() - out_start as usize)
            .map_err(io::Error::other)?;
        self.push_node(ArenaNode::ArenaRaw {
            start: out_start,
            len: out_len,
        })
    }

    fn scan_integer_digits(&mut self) -> io::Result<bool> {
        match self.bytes.get(self.pos) {
            Some(&b'0') => {
                self.pos += 1;
                Ok(true)
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                Ok(false)
            }
            _ => Err(io::Error::other("invalid JSON number")),
        }
    }

    fn scan_fraction_and_exponent(&mut self) -> io::Result<bool> {
        let mut has_frac_or_exp = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            has_frac_or_exp = true;
            self.pos += 1;
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(io::Error::other("invalid JSON fraction"));
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            has_frac_or_exp = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(io::Error::other("invalid JSON exponent"));
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        Ok(has_frac_or_exp)
    }

    fn is_canonical_integer(
        &self,
        start: usize,
        end: usize,
        negative: bool,
        is_zero: bool,
    ) -> bool {
        let len = end - start;
        if negative {
            !is_zero
                && (len <= 19
                    || self
                        .text
                        .get(start..end)
                        .and_then(|s| s.parse::<i64>().ok())
                        .is_some())
        } else {
            len <= 19
                || self
                    .text
                    .get(start..end)
                    .and_then(|s| s.parse::<u64>().ok())
                    .is_some()
        }
    }

    fn parse_array(&mut self, depth: usize) -> io::Result<u32> {
        let next_depth = depth + 1;
        if next_depth > MAX_DEPTH + 1 {
            return Err(io::Error::other("receipt nesting exceeds its limit"));
        }
        self.arena.max_depth = self.arena.max_depth.max(next_depth);
        self.pos += 1;
        self.skip_ws();
        let base = self.arena.temp_elements.len();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return self.push_node(ArenaNode::Array { start: 0, len: 0 });
        }
        loop {
            let child = self.parse_value(next_depth)?;
            reserve(&mut self.arena.temp_elements, 1, &mut self.arena.storage)?;
            self.arena.temp_elements.push(child);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(io::Error::other("expected ',' or ']' in JSON array")),
            }
        }
        let start = u32::try_from(self.arena.elements.len()).map_err(io::Error::other)?;
        let count = self.arena.temp_elements.len() - base;
        let len = u32::try_from(count).map_err(io::Error::other)?;
        reserve(&mut self.arena.elements, count, &mut self.arena.storage)?;
        self.arena
            .elements
            .extend_from_slice(self.arena.temp_elements.get(base..).unwrap_or_default());
        self.arena.temp_elements.truncate(base);
        self.push_node(ArenaNode::Array { start, len })
    }

    fn parse_object(&mut self, depth: usize) -> io::Result<u32> {
        let next_depth = depth + 1;
        if next_depth > MAX_DEPTH + 1 {
            return Err(io::Error::other("receipt nesting exceeds its limit"));
        }
        self.arena.max_depth = self.arena.max_depth.max(next_depth);
        self.pos += 1;
        self.skip_ws();
        // Member vectors are charged as they grow. Only escaped keys and sorting
        // need extra temporary storage beyond the parser workspace
        let base = self.arena.temp_members.len();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return self.push_node(ArenaNode::Object {
                start: 0,
                len: 0,
                schema_id: NO_SCHEMA,
            });
        }
        loop {
            let key = self.parse_key()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(io::Error::other("expected ':' after JSON object key"));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value(next_depth)?;
            reserve(&mut self.arena.temp_members, 1, &mut self.arena.storage)?;
            self.arena.temp_members.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(io::Error::other("expected ',' or '}' in JSON object")),
            }
        }
        let start = self.commit_object_members(base)?;
        let len =
            u32::try_from(self.arena.members.len() - start as usize).map_err(io::Error::other)?;
        self.push_node(ArenaNode::Object {
            start,
            len,
            schema_id: NO_SCHEMA,
        })
    }

    fn commit_object_members(&mut self, base: usize) -> io::Result<u32> {
        let start = u32::try_from(self.arena.members.len()).map_err(io::Error::other)?;
        let bytes = self.bytes;
        let decoded = self.arena.decoded_keys.as_slice();
        // UTF-8 lexicographic order matches raw byte slice order; input was already UTF-8 validated
        let key_of = |key: KeyRef| -> &[u8] {
            match key {
                KeyRef::Borrowed { start, len } => {
                    let s = start as usize;
                    let e = s + len as usize;
                    bytes.get(s..e).unwrap_or_default()
                }
                KeyRef::Escaped {
                    decoded_start,
                    decoded_len,
                    ..
                } => {
                    let s = decoded_start as usize;
                    let e = s + decoded_len as usize;
                    decoded.get(s..e).unwrap_or_default()
                }
            }
        };
        let slice = self
            .arena
            .temp_members
            .get_mut(base..)
            .ok_or_else(|| io::Error::other("invalid member stack"))?;
        reserve(
            &mut self.arena.members,
            slice.len(),
            &mut self.arena.storage,
        )?;
        let already_strictly_sorted = slice.windows(2).all(|pair| match pair {
            [a, b] => key_of(a.0) < key_of(b.0),
            _ => true,
        });
        if already_strictly_sorted {
            self.arena.members.extend_from_slice(slice);
        } else {
            // Stable sort + keep last occurrence per key matches serde_json::Value / RawObject
            let _sort = self.scratch.claim_field(
                u64::try_from(std::mem::size_of_val(slice)).map_err(io::Error::other)?,
            )?;
            slice.sort_by(|a, b| key_of(a.0).cmp(key_of(b.0)));
            let total = slice.len();
            for i in 0..total {
                let is_last = match (slice.get(i), slice.get(i + 1)) {
                    (Some(cur), Some(next)) => key_of(cur.0) != key_of(next.0),
                    (Some(_), None) => true,
                    _ => false,
                };
                if is_last && let Some(&entry) = slice.get(i) {
                    self.arena.members.push(entry);
                }
            }
        }
        self.arena.temp_members.truncate(base);
        Ok(start)
    }
}

fn slice_bytes(buf: &[u8], start: u32, len: u32) -> io::Result<&[u8]> {
    let s = start as usize;
    let e = s
        .checked_add(len as usize)
        .ok_or_else(|| io::Error::other("byte range overflow"))?;
    buf.get(s..e)
        .ok_or_else(|| io::Error::other("invalid byte slice"))
}

fn slice_elems(buf: &[u32], start: u32, len: u32) -> io::Result<&[u32]> {
    let s = start as usize;
    let e = s
        .checked_add(len as usize)
        .ok_or_else(|| io::Error::other("element range overflow"))?;
    buf.get(s..e)
        .ok_or_else(|| io::Error::other("invalid element slice"))
}

fn slice_members(buf: &[(KeyRef, u32)], start: u32, len: u32) -> io::Result<&[(KeyRef, u32)]> {
    let s = start as usize;
    let e = s
        .checked_add(len as usize)
        .ok_or_else(|| io::Error::other("member range overflow"))?;
    buf.get(s..e)
        .ok_or_else(|| io::Error::other("invalid member slice"))
}

fn slice_keys(buf: &[KeyRef], start: u32, len: u32) -> io::Result<&[KeyRef]> {
    let s = start as usize;
    let e = s
        .checked_add(len as usize)
        .ok_or_else(|| io::Error::other("key range overflow"))?;
    buf.get(s..e)
        .ok_or_else(|| io::Error::other("invalid key slice"))
}

fn write_u16(value: u16, out: &mut Vec<u8>) {
    let mut buf = [0_u8; 5];
    let mut n = value;
    let mut pos = buf.len();
    loop {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(pos..) {
        out.extend_from_slice(digits);
    }
}

/// Canonicalize JSON bytes (alphabetically sorted object keys, compact spacing)
/// in one linear pass without constructing a `serde_json::Value` DOM tree
///
/// # Errors
/// Returns an error if the input is not valid UTF-8, violates RFC 8259 JSON syntax,
/// or exceeds the maximum supported nesting depth
pub fn canonicalize_json(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let scratch = Scratch::new(None)?;
    let mut arena = JsonArena::new(&scratch);
    arena.parse(bytes, &scratch)?;
    let mut out = Vec::new();
    out.try_reserve(bytes.len()).map_err(io::Error::other)?;
    arena.write_canonical(bytes, &mut out)?;
    Ok(out)
}

/// Zero-allocation strict JSON validator matching `serde_json::from_slice::<IgnoredAny>`
pub(super) fn validate_json(bytes: &[u8]) -> io::Result<()> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| io::Error::other("receipt JSON is not valid UTF-8"))?;
    let mut pos = 0usize;
    skip_ws_slice(bytes, &mut pos);
    if pos >= bytes.len() {
        return Err(io::Error::other("empty receipt JSON"));
    }
    validate_value(bytes, text, &mut pos, 0)?;
    skip_ws_slice(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(io::Error::other("trailing bytes after receipt JSON"));
    }
    Ok(())
}

fn skip_ws_slice(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        } else {
            break;
        }
    }
}

fn validate_value(bytes: &[u8], text: &str, pos: &mut usize, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("receipt nesting exceeds its limit"));
    }
    let &byte = bytes
        .get(*pos)
        .ok_or_else(|| io::Error::other("unexpected end of receipt JSON"))?;
    match byte {
        b'{' => validate_object(bytes, text, pos, depth + 1),
        b'[' => validate_array(bytes, text, pos, depth + 1),
        b'"' => validate_string(bytes, text, pos),
        b't' => validate_lit(bytes, pos, b"true"),
        b'f' => validate_lit(bytes, pos, b"false"),
        b'n' => validate_lit(bytes, pos, b"null"),
        b'-' | b'0'..=b'9' => validate_number(bytes, text, pos),
        _ => Err(io::Error::other("unexpected token in receipt JSON")),
    }
}

fn validate_lit(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> io::Result<()> {
    let end = pos
        .checked_add(lit.len())
        .ok_or_else(|| io::Error::other("JSON offset overflow"))?;
    if bytes.get(*pos..end) != Some(lit) {
        return Err(io::Error::other("invalid JSON literal"));
    }
    *pos = end;
    Ok(())
}

fn validate_string(bytes: &[u8], text: &str, pos: &mut usize) -> io::Result<()> {
    let start = *pos;
    let inner_start = start + 1;
    let tail = bytes
        .get(inner_start..)
        .ok_or_else(|| io::Error::other("unterminated JSON string"))?;
    let offset = memchr::memchr2(b'"', b'\\', tail)
        .ok_or_else(|| io::Error::other("unterminated JSON string"))?;
    let inner = tail
        .get(..offset)
        .ok_or_else(|| io::Error::other("invalid JSON string slice"))?;
    if inner.iter().any(|&b| b < 0x20) {
        return Err(io::Error::other(
            "unescaped control character in JSON string",
        ));
    }
    let hit = inner_start + offset;
    if bytes.get(hit) == Some(&b'\\') {
        let tail = text
            .get(start..)
            .ok_or_else(|| io::Error::other("invalid string offset"))?;
        let mut stream =
            serde_json::Deserializer::from_str(tail).into_iter::<serde::de::IgnoredAny>();
        stream
            .next()
            .ok_or_else(|| io::Error::other("invalid escaped JSON string"))?
            .map_err(io::Error::other)?;
        *pos = start + stream.byte_offset();
        return Ok(());
    }
    *pos = hit + 1;
    Ok(())
}

fn validate_number(bytes: &[u8], text: &str, pos: &mut usize) -> io::Result<()> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match bytes.get(*pos) {
        Some(b'0') => *pos += 1,
        Some(b'1'..=b'9') => {
            *pos += 1;
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        }
        _ => return Err(io::Error::other("invalid JSON number")),
    }
    let mut needs_serde = false;
    if bytes.get(*pos) == Some(&b'.') {
        needs_serde = true;
        *pos += 1;
        if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            return Err(io::Error::other("invalid JSON fraction"));
        }
        while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            *pos += 1;
        }
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        needs_serde = true;
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            return Err(io::Error::other("invalid JSON exponent"));
        }
        while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            *pos += 1;
        }
    }
    let len = *pos - start;
    if needs_serde || len > 19 {
        let slice = text
            .get(start..*pos)
            .ok_or_else(|| io::Error::other("invalid number slice"))?;
        let _: serde_json::Number = serde_json::from_str(slice).map_err(io::Error::other)?;
    }
    Ok(())
}

fn validate_array(bytes: &[u8], text: &str, pos: &mut usize, next_depth: usize) -> io::Result<()> {
    if next_depth > MAX_DEPTH + 1 {
        return Err(io::Error::other("receipt nesting exceeds its limit"));
    }
    *pos += 1;
    skip_ws_slice(bytes, pos);
    if bytes.get(*pos) == Some(&b']') {
        *pos += 1;
        return Ok(());
    }
    loop {
        validate_value(bytes, text, pos, next_depth)?;
        skip_ws_slice(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => {
                *pos += 1;
                skip_ws_slice(bytes, pos);
            }
            Some(b']') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(io::Error::other("expected ',' or ']' in JSON array")),
        }
    }
}

fn validate_object(bytes: &[u8], text: &str, pos: &mut usize, next_depth: usize) -> io::Result<()> {
    if next_depth > MAX_DEPTH + 1 {
        return Err(io::Error::other("receipt nesting exceeds its limit"));
    }
    *pos += 1;
    skip_ws_slice(bytes, pos);
    if bytes.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(());
    }
    loop {
        if bytes.get(*pos) != Some(&b'"') {
            return Err(io::Error::other("expected JSON object key"));
        }
        validate_string(bytes, text, pos)?;
        skip_ws_slice(bytes, pos);
        if bytes.get(*pos) != Some(&b':') {
            return Err(io::Error::other("expected ':' after JSON object key"));
        }
        *pos += 1;
        skip_ws_slice(bytes, pos);
        validate_value(bytes, text, pos, next_depth)?;
        skip_ws_slice(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => {
                *pos += 1;
                skip_ws_slice(bytes, pos);
            }
            Some(b'}') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(io::Error::other("expected ',' or '}' in JSON object")),
        }
    }
}
