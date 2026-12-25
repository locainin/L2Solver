use super::{DnsError, DnsErrorKind, DnsName};

// Eight 64-bit words track every offset in standard 512-byte UDP DNS messages on the stack
const INLINE_WORDS: usize = 8;
const INLINE_BITS: usize = INLINE_WORDS * 64;
// A valid 255-byte DNS wire name has at most 127 one-byte labels plus root or one pointer
const MAX_NAME_OFFSETS: usize = 128;

enum BoundaryBits {
    Inline([u64; INLINE_WORDS]),
    Heap(Vec<u64>),
}

impl BoundaryBits {
    fn new(message_length: usize) -> Self {
        if message_length <= INLINE_BITS {
            Self::Inline([0; INLINE_WORDS])
        } else {
            Self::Heap(vec![0; message_length.div_ceil(64)])
        }
    }

    fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline(words) => words,
            Self::Heap(words) => words,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u64] {
        match self {
            Self::Inline(words) => words,
            Self::Heap(words) => words,
        }
    }
}

/// Message-local offsets that were already decoded as DNS name boundaries
pub(super) struct NameContext {
    boundaries: BoundaryBits,
    message_length: usize,
    // Reused across every decoded name in the message so individual names allocate only `wire`
    scratch: [u16; MAX_NAME_OFFSETS],
    scratch_len: usize,
}

impl NameContext {
    pub(super) fn new(message_length: usize) -> Self {
        Self {
            boundaries: BoundaryBits::new(message_length),
            message_length,
            scratch: [0; MAX_NAME_OFFSETS],
            scratch_len: 0,
        }
    }

    fn contains(&self, offset: usize) -> bool {
        if offset >= self.message_length {
            return false;
        }
        let Some(&word) = self.boundaries.as_slice().get(offset / 64) else {
            return false;
        };
        word & (1_u64 << (offset % 64)) != 0
    }

    fn push_scratch(&mut self, offset: usize) {
        if let Some(slot) = self.scratch.get_mut(self.scratch_len)
            && let Ok(narrow) = u16::try_from(offset)
        {
            *slot = narrow;
            self.scratch_len += 1;
        }
    }

    fn commit_scratch(&mut self) {
        let len = self.scratch_len;
        let words = self.boundaries.as_mut_slice();
        if let Some(offsets) = self.scratch.get(..len) {
            for &offset in offsets {
                let offset = usize::from(offset);
                if offset < self.message_length
                    && let Some(word) = words.get_mut(offset / 64)
                {
                    *word |= 1_u64 << (offset % 64);
                }
            }
        }
        self.scratch_len = 0;
    }
}

pub(super) fn decode(
    bytes: &[u8],
    start: usize,
    encoded_limit: usize,
    names: &mut NameContext,
) -> Result<(DnsName, usize), DnsError> {
    let mut cursor = start;
    let mut encoded_end = None;
    let mut wire = Vec::new();
    names.scratch_len = 0;
    loop {
        // Before a jump, the encoded name must fit its own field as well as the message
        let limit = if encoded_end.is_some() {
            bytes.len()
        } else {
            encoded_limit
        };
        let lead = bytes
            .get(..limit)
            .and_then(|part| part.get(cursor))
            .copied()
            .ok_or(DnsError {
                kind: DnsErrorKind::Incomplete,
                offset: cursor,
            })?;
        if encoded_end.is_none() {
            // Only offsets in this encoded field can become new targets
            names.push_scratch(cursor);
        }
        match lead & 0xc0 {
            0xc0 => {
                let low = bytes
                    .get(..limit)
                    .and_then(|part| part.get(cursor + 1))
                    .copied()
                    .ok_or(DnsError {
                        kind: DnsErrorKind::Incomplete,
                        offset: cursor,
                    })?;
                let target = (usize::from(lead & 0x3f) << 8) | usize::from(low);
                // Only completed names add boundaries, so known targets are prior and outside the header
                if !names.contains(target) {
                    return Err(DnsError {
                        kind: DnsErrorKind::UnsupportedNameTarget,
                        offset: cursor,
                    });
                }
                encoded_end.get_or_insert(cursor + 2);
                cursor = target;
            }
            0 => {
                let end = cursor + 1 + usize::from(lead);
                let label = bytes
                    .get(..limit)
                    .and_then(|part| part.get(cursor..end))
                    .ok_or(DnsError {
                        kind: DnsErrorKind::Incomplete,
                        offset: cursor,
                    })?;
                // Leave room for the terminating root label in the 255-byte wire limit
                if wire.len() + label.len() + usize::from(lead != 0) > 255 {
                    return Err(DnsError {
                        kind: DnsErrorKind::NameLimit,
                        offset: cursor,
                    });
                }
                wire.extend_from_slice(label);
                cursor = end;
                if lead == 0 {
                    // Commit boundaries only after the full name has decoded
                    names.commit_scratch();
                    return Ok((DnsName { wire }, encoded_end.unwrap_or(cursor)));
                }
            }
            _ => {
                return Err(DnsError {
                    kind: DnsErrorKind::UnsupportedLabel,
                    offset: cursor,
                });
            }
        }
    }
}
