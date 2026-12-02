use super::{
    IoDirection, SocketTuple, TraceCorrelation, TraceIoEvent, TraceTransport,
    index::MIN_INDEXED_LOOKUPS,
};

#[derive(Eq, PartialEq)]
struct EventKey<'a> {
    direction: IoDirection,
    socket: &'a SocketTuple,
    bytes: &'a [u8],
}

impl<'a> EventKey<'a> {
    fn new(event: &'a TraceIoEvent) -> Option<Self> {
        if !event.bytes_complete || event.bytes.is_empty() {
            return None;
        }
        Some(Self {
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
    slot: Option<(EventKey<'a>, usize)>,
}

impl<'a> CorrelationCache<'a> {
    pub(super) fn new(events: &'a [TraceIoEvent]) -> Self {
        let mut enabled = false;
        let mut tcp_lookups = 0_usize;
        let mut udp_lookups = 0_usize;
        let mut previous = None;
        for event in events {
            let key = EventKey::new(event);
            // Only adjacent identical observations can reuse a result without retained growth
            let reused = matches!((&previous, &key), (Some(left), Some(right)) if left == right);
            if reused {
                enabled = true;
            } else if let Some(key) = &key {
                let lookups = match key.socket.transport {
                    TraceTransport::Tcp => &mut tcp_lookups,
                    TraceTransport::Udp => &mut udp_lookups,
                };
                *lookups = lookups.saturating_add(1);
            }
            previous = key;
        }
        Self {
            enabled,
            tcp_lookups,
            udp_lookups,
            slot: None,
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
        let (key, index) = self.slot.as_ref()?;
        if key != &EventKey::new(event)? {
            return None;
        }
        let mut correlation = correlations.get(*index)?.clone();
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
        self.slot = EventKey::new(event).map(|key| (key, index));
    }
}
