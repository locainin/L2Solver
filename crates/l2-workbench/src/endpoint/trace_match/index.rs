use crate::{
    endpoint::strace::{IoDirection, SocketTuple, TraceIoEvent, TraceTransport},
    reconstruction::{HandshakeStatus, ReconstructionReport, Stream, UdpMessage},
};
use l2_discovery::NetworkAddress;
use std::net::IpAddr;

// Small traces avoid paying to allocate an index that cannot amortize its construction
pub(super) const MIN_INDEXED_LOOKUPS: usize = 32;
const MIN_INDEXED_FLOWS: usize = 8;
const MIN_INDEXED_COMPARISONS: usize = 1024;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct FlowKey {
    source_address: NetworkAddress,
    source_port: u16,
    destination_address: NetworkAddress,
    destination_port: u16,
}

impl FlowKey {
    const fn observed(socket: &SocketTuple, direction: IoDirection) -> Self {
        let (source, destination) = match direction {
            IoDirection::OutOfProcess => (&socket.local, &socket.peer),
            IoDirection::IntoProcess => (&socket.peer, &socket.local),
        };
        Self {
            source_address: network_address(source.address),
            source_port: source.port,
            destination_address: network_address(destination.address),
            destination_port: destination.port,
        }
    }

    const fn captured(
        source: &crate::reconstruction::Endpoint,
        destination: &crate::reconstruction::Endpoint,
    ) -> Self {
        Self {
            source_address: source.address,
            source_port: source.port,
            destination_address: destination.address,
            destination_port: destination.port,
        }
    }
}

pub(super) struct TcpFlow<'a> {
    key: FlowKey,
    pub(super) stream: &'a Stream,
    pub(super) ambiguous: bool,
}

pub(super) struct UdpFlow<'a> {
    key: FlowKey,
    pub(super) message: &'a UdpMessage,
}

pub(super) struct FlowIndex<'a> {
    tcp: Option<Vec<TcpFlow<'a>>>,
    udp: Option<Vec<UdpFlow<'a>>>,
}

impl<'a> FlowIndex<'a> {
    pub(super) fn new(
        reconstruction: &'a ReconstructionReport,
        events: &[TraceIoEvent],
        tcp_lookups: usize,
        udp_lookups: usize,
    ) -> Option<Self> {
        let stream_count = reconstruction.sessions.len().saturating_mul(2);
        let tcp = should_index(tcp_lookups, stream_count)
            .then(|| {
                let requested = requested_keys(events, TraceTransport::Tcp)?;
                let retain_all = requested.len() >= stream_count.div_ceil(2);
                let capacity = if retain_all {
                    stream_count
                } else {
                    requested.len().min(stream_count)
                };
                let mut index = Vec::new();
                index.try_reserve_exact(capacity).ok()?;
                for session in &reconstruction.sessions {
                    for stream in &session.directions {
                        let key = FlowKey::captured(&stream.source, &stream.destination);
                        // Sparse traces retain only flow keys that can be queried
                        if !retain_all && requested.binary_search(&key).is_err() {
                            continue;
                        }
                        let ambiguous = session.generation_ambiguous
                            || session.handshake.status == HandshakeStatus::Ambiguous
                            || stream.sequence_ambiguous;
                        if index.len() == index.capacity() {
                            index.try_reserve(1).ok()?;
                        }
                        index.push(TcpFlow {
                            key,
                            stream,
                            ambiguous,
                        });
                    }
                }
                index.sort_unstable_by_key(|flow| flow.key);
                Some(index)
            })
            .flatten();

        let udp = should_index(udp_lookups, reconstruction.udp.len())
            .then(|| {
                let requested = requested_keys(events, TraceTransport::Udp)?;
                let retain_all = requested.len() >= reconstruction.udp.len().div_ceil(2);
                let capacity = if retain_all {
                    reconstruction.udp.len()
                } else {
                    requested.len().min(reconstruction.udp.len())
                };
                let mut index = Vec::new();
                index.try_reserve_exact(capacity).ok()?;
                for message in &reconstruction.udp {
                    let key = FlowKey::captured(&message.source, &message.destination);
                    // Sparse traces retain only flow keys that can be queried
                    if !retain_all && requested.binary_search(&key).is_err() {
                        continue;
                    }
                    if index.len() == index.capacity() {
                        index.try_reserve(1).ok()?;
                    }
                    index.push(UdpFlow { key, message });
                }
                index.sort_unstable_by_key(|flow| flow.key);
                Some(index)
            })
            .flatten();
        (tcp.is_some() || udp.is_some()).then_some(Self { tcp, udp })
    }

    pub(super) const fn indexes_tcp(&self) -> bool {
        self.tcp.is_some()
    }

    pub(super) const fn indexes_udp(&self) -> bool {
        self.udp.is_some()
    }

    pub(super) fn tcp(
        &self,
        socket: &SocketTuple,
        direction: IoDirection,
    ) -> Option<&[TcpFlow<'a>]> {
        let index = self.tcp.as_ref()?;
        let key = FlowKey::observed(socket, direction);
        matching_range(index, key, |flow| flow.key)
    }

    pub(super) fn udp(
        &self,
        socket: &SocketTuple,
        direction: IoDirection,
    ) -> Option<&[UdpFlow<'a>]> {
        let index = self.udp.as_ref()?;
        let key = FlowKey::observed(socket, direction);
        matching_range(index, key, |flow| flow.key)
    }
}

const fn should_index(lookups: usize, flows: usize) -> bool {
    flows >= MIN_INDEXED_FLOWS && lookups.saturating_mul(flows) >= MIN_INDEXED_COMPARISONS
}

fn requested_keys(events: &[TraceIoEvent], transport: TraceTransport) -> Option<Vec<FlowKey>> {
    let mut keys = Vec::new();
    keys.try_reserve_exact(events.len()).ok()?;
    for event in events
        .iter()
        .filter(|event| event.bytes_complete && !event.bytes.is_empty())
    {
        let Some(socket) = event.socket.as_ref() else {
            continue;
        };
        if socket.transport == transport {
            keys.push(FlowKey::observed(socket, event.direction));
        }
    }
    keys.sort_unstable();
    keys.dedup();
    Some(keys)
}

fn matching_range<T>(index: &[T], key: FlowKey, flow_key: impl Fn(&T) -> FlowKey) -> Option<&[T]> {
    let start = index.partition_point(|flow| flow_key(flow) < key);
    let tail = index.get(start..)?;
    let length = tail.partition_point(|flow| flow_key(flow) == key);
    tail.get(..length).filter(|matches| !matches.is_empty())
}

const fn network_address(address: IpAddr) -> NetworkAddress {
    match address {
        IpAddr::V4(address) => NetworkAddress::Ipv4(address.octets()),
        IpAddr::V6(address) => NetworkAddress::Ipv6(address.octets()),
    }
}
