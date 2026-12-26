use super::{TraceCorrelation, index::MIN_INDEXED_LOOKUPS};
use crate::endpoint::strace::{IoDirection, SocketTuple, TraceIoEvent, TraceTransport};

// Four slots cover alternating syscall patterns without heap allocation or byte hashing
const CACHE_ENTRIES: usize = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
struct EventKey<'a> {
    // A scalar tail tag rejects common long-prefix misses before full payload equality
    byte_tag: u64,
    direction: IoDirection,
    socket: &'a SocketTuple,
    bytes: &'a [u8],
}

impl<'a> EventKey<'a> {
    fn new(event: &'a TraceIoEvent) -> Option<Self> {
        if !event.bytes_complete || event.bytes.is_empty() {
            return None;
        }
        let byte_tag = if let Some(tail) = event.bytes.last_chunk::<8>() {
            u64::from_le_bytes(*tail)
        } else {
            u64::from(*event.bytes.last()?)
        };
        Some(Self {
            byte_tag,
            direction: event.direction,
            socket: event.socket.as_ref()?,
            bytes: &event.bytes,
        })
    }
}

pub(super) struct CorrelationCache<'a> {
    enabled: bool,
    tcp_lookups: usize,
    udp_lookups: usize,
    slots: [Option<(EventKey<'a>, usize)>; CACHE_ENTRIES],
    next_slot: usize,
}

impl<'a> CorrelationCache<'a> {
    pub(super) fn new(events: &'a [TraceIoEvent]) -> Self {
        let mut enabled = false;
        let mut tcp_lookups = 0_usize;
        let mut udp_lookups = 0_usize;
        let mut slots = [None; CACHE_ENTRIES];
        let mut next_slot = 0;
        for event in events {
            let Some(key) = EventKey::new(event) else {
                continue;
            };
            // The flow index should count only searches the same cache policy cannot reuse
            if cached_index(&slots, &key).is_some() {
                enabled = true;
                continue;
            }
            let lookups = match key.socket.transport {
                TraceTransport::Tcp => &mut tcp_lookups,
                TraceTransport::Udp => &mut udp_lookups,
            };
            *lookups = lookups.saturating_add(1);
            retain(&mut slots, &mut next_slot, key, 0);
        }
        Self {
            enabled,
            tcp_lookups,
            udp_lookups,
            slots: [None; CACHE_ENTRIES],
            next_slot: 0,
        }
    }

    pub(super) const fn indexed_lookups(&self) -> (usize, usize) {
        (
            if self.tcp_lookups >= MIN_INDEXED_LOOKUPS {
                self.tcp_lookups
            } else {
                0
            },
            if self.udp_lookups >= MIN_INDEXED_LOOKUPS {
                self.udp_lookups
            } else {
                0
            },
        )
    }

    pub(super) fn reuse(
        &self,
        event: &'a TraceIoEvent,
        correlations: &[TraceCorrelation],
    ) -> Option<TraceCorrelation> {
        if !self.enabled {
            return None;
        }
        let key = EventKey::new(event)?;
        let index = cached_index(&self.slots, &key)?;
        let mut correlation = correlations.get(index)?.clone();
        // A reused result still belongs to the current syscall line
        event
            .source_range
            .clone_into(&mut correlation.trace_source_range);
        Some(correlation)
    }

    pub(super) fn record(&mut self, event: &'a TraceIoEvent, index: usize) {
        if !self.enabled {
            return;
        }
        let Some(key) = EventKey::new(event) else {
            return;
        };
        retain(&mut self.slots, &mut self.next_slot, key, index);
    }
}

fn cached_index<'a>(slots: &[Option<(EventKey<'a>, usize)>], key: &EventKey<'a>) -> Option<usize> {
    slots
        .iter()
        .flatten()
        .find_map(|(cached, index)| (cached == key).then_some(*index))
}

fn retain<'a>(
    slots: &mut [Option<(EventKey<'a>, usize)>],
    next_slot: &mut usize,
    key: EventKey<'a>,
    index: usize,
) {
    let Some(slot) = slots.get_mut(*next_slot) else {
        return;
    };
    *slot = Some((key, index));
    *next_slot = (*next_slot + 1) % CACHE_ENTRIES;
}
