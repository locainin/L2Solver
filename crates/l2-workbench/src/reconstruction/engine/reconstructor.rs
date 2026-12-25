use super::budget::{ReconstructionError, SequenceBudget, Transport};
use crate::reconstruction::{
    Endpoint, InputSelection, Limits, Origin, ReconstructionReport, fragments, sessions,
};
use l2_audit::ForensicScope;
use l2_capture::{CapturedFrame, EvidenceSourceId};
use l2_core::FrameField;
use l2_discovery::{
    fragment_packet_from_payload, ip_packet_from_payload, link::decode_network_frame,
    tcp_prefix_from_payload, truncated_tcp_tuple_from_payload,
};

#[derive(Debug)]
pub struct IncompleteHeader {
    pub scope: ForensicScope,
    pub endpoints: [Endpoint; 2],
    pub packet: u32,
}

/// Retain bounded transport observations, freezing after any input quota omission
pub struct Reconstructor {
    limits: Limits,
    frames: u64,
    first_record: u32,
    input_selection: Option<InputSelection>,
    last_record: Option<u32>,
    omitted_frames: u64,
    unsupported_frames: u64,
    retained_bytes: usize,
    transports: Vec<Transport>,
    pieces: Vec<fragments::Piece>,
    incomplete_headers: Vec<IncompleteHeader>,
}

impl Default for Reconstructor {
    fn default() -> Self {
        Self::new()
    }
}

impl Reconstructor {
    #[must_use]
    pub fn new() -> Self {
        Self::empty(Limits::default(), 1)
    }

    /// Set checked resource budgets for a bounded investigation
    ///
    /// # Errors
    /// Rejects zero budgets
    pub const fn with_limits(limits: Limits) -> Result<Self, ReconstructionError> {
        Self::with_limits_at(limits, 1)
    }

    /// Retain consecutive globally numbered records from an explicitly selected window
    ///
    /// # Errors
    /// Rejects a zero first record or invalid reconstruction budgets
    pub const fn with_limits_at(
        limits: Limits,
        first_record: u32,
    ) -> Result<Self, ReconstructionError> {
        if first_record == 0
            || limits.frames == 0
            || limits.bytes == 0
            || limits.units == 0
            || limits.sessions == 0
            || limits.datagrams == 0
            || limits.range_bytes == 0
            || limits.range_observations == 0
            || limits.range_retained_bytes == 0
        {
            return Err(ReconstructionError(
                "reconstruction budgets must be positive",
            ));
        }
        Ok(Self::empty(limits, first_record))
    }

    const fn empty(limits: Limits, first_record: u32) -> Self {
        Self {
            limits,
            frames: 0,
            first_record,
            input_selection: None,
            last_record: None,
            omitted_frames: 0,
            unsupported_frames: 0,
            retained_bytes: 0,
            transports: Vec::new(),
            pieces: Vec::new(),
            incomplete_headers: Vec::new(),
        }
    }

    /// Observe the next consecutive record from the configured starting record
    ///
    /// Returns whether the record fits the retained capture prefix
    ///
    /// # Errors
    /// Rejects skipped, zero, repeated, or decreasing record numbers before state changes
    pub fn observe(
        &mut self,
        packet: u32,
        captured: &CapturedFrame,
    ) -> Result<bool, ReconstructionError> {
        self.accept_record_number(packet, InputSelection::ConsecutiveRecords)?;
        Ok(self.retain_record(packet, captured))
    }

    /// Observe an explicitly selected record while preserving its capture number
    ///
    /// Selected records may have gaps because unrelated records were not supplied.
    /// This mode identifies omitted input without claiming state from those records
    ///
    /// # Errors
    /// Rejects zero, repeated, decreasing, or mixed-mode record numbers before state changes
    pub fn observe_selected(
        &mut self,
        packet: u32,
        captured: &CapturedFrame,
    ) -> Result<bool, ReconstructionError> {
        self.accept_record_number(packet, InputSelection::SelectedRecords)?;
        Ok(self.retain_record(packet, captured))
    }

    fn accept_record_number(
        &mut self,
        packet: u32,
        selection: InputSelection,
    ) -> Result<(), ReconstructionError> {
        if self
            .input_selection
            .is_some_and(|current| current != selection)
        {
            return Err(ReconstructionError(
                "consecutive and selected record inputs cannot be mixed",
            ));
        }
        let valid = match selection {
            InputSelection::ConsecutiveRecords => {
                u64::from(packet) == self.frames + u64::from(self.first_record)
            }
            InputSelection::SelectedRecords => {
                packet != 0 && self.last_record.is_none_or(|last| packet > last)
            }
        };
        if !valid {
            let reason = match selection {
                InputSelection::ConsecutiveRecords => {
                    "capture record numbers must be consecutive from the configured first record"
                }
                InputSelection::SelectedRecords => {
                    "selected record numbers must be nonzero and strictly increasing"
                }
            };
            return Err(ReconstructionError(reason));
        }
        self.input_selection = Some(selection);
        self.last_record = Some(packet);
        self.frames += 1;
        Ok(())
    }

    fn retain_record(&mut self, packet: u32, captured: &CapturedFrame) -> bool {
        if self.omitted_frames != 0
            || self.frames > self.limits.frames
            || captured.bytes().len() > self.limits.bytes - self.retained_bytes
            || self.transports.len() + self.pieces.len() + self.incomplete_headers.len()
                == self.limits.units
        {
            self.omitted_frames += 1;
            return false;
        }
        // Reserving the full captured size also bounds control-only observations
        self.retained_bytes += captured.bytes().len();
        let Some(frame) = decode_network_frame(captured.metadata().link_type(), captured.bytes())
        else {
            self.unsupported_frames += 1;
            return true;
        };
        let Some(field) = frame.field() else {
            // Cooked protocol fields without EtherType semantics remain opaque
            self.unsupported_frames += 1;
            return true;
        };
        let protocol = match field {
            FrameField::EtherType(protocol) => protocol,
            FrameField::Length(_) => {
                // Unparsed LLC/SNAP may encapsulate an inner IP packet
                self.unsupported_frames += 1;
                return true;
            }
        };
        let scope = ForensicScope::from_network_frame(captured.metadata(), &frame);
        // Offsets always refer to the original captured link header
        let header_length = frame.payload_offset();
        if let Some(fragment) = fragment_packet_from_payload(protocol, frame.payload()) {
            self.pieces.push(fragments::Piece::new(
                scope,
                packet,
                header_length,
                fragment,
            ));
            return true;
        }
        self.retain_transport(protocol, frame.payload(), scope, packet, header_length);
        true
    }

    fn retain_transport(
        &mut self,
        protocol: u16,
        payload: &[u8],
        scope: ForensicScope,
        packet: u32,
        header_length: usize,
    ) {
        let ip_packet = ip_packet_from_payload(protocol, payload);
        if ip_packet
            .is_some_and(|ip| ip.transport.is_none() && known_terminal_ip_protocol(ip.protocol))
        {
            // A complete non-TCP/UDP packet cannot contain a competing transport match
            return;
        }
        let parsed = ip_packet.map_or_else(
            || {
                tcp_prefix_from_payload(protocol, payload)
                    .map(|(ip, transport, missing)| (ip.source, ip.destination, transport, missing))
            },
            |ip| {
                ip.transport
                    .map(|transport| (ip.source, ip.destination, transport, 0))
            },
        );
        if let Some((source, destination, transport, missing_bytes)) = parsed {
            self.transports.push(Transport {
                scope,
                source: Endpoint {
                    address: source,
                    port: transport.ports.0,
                },
                destination: Endpoint {
                    address: destination,
                    port: transport.ports.1,
                },
                packet,
                header: transport.header,
                bytes: transport.payload.to_vec(),
                missing_bytes,
                origins: vec![Origin {
                    packet,
                    frame_offset: header_length + transport.payload_offset,
                    offset: 0,
                    length: transport.payload.len(),
                }],
                trailing_bytes: transport.trailing_bytes.to_vec(),
                trailing_origins: vec![Origin {
                    packet,
                    frame_offset: header_length
                        + transport.payload_offset
                        + transport.payload.len(),
                    offset: 0,
                    length: transport.trailing_bytes.len(),
                }],
                fragment_candidate: None,
            });
        } else if let Some((ip, ports)) = truncated_tcp_tuple_from_payload(protocol, payload) {
            let source = Endpoint {
                address: ip.source,
                port: ports.0,
            };
            let destination = Endpoint {
                address: ip.destination,
                port: ports.1,
            };
            let endpoints = if source <= destination {
                [source, destination]
            } else {
                [destination, source]
            };
            self.incomplete_headers.push(IncompleteHeader {
                scope,
                endpoints,
                packet,
            });
        } else if matches!(protocol, 0x0800 | 0x86dd) || !known_terminal_ethertype(protocol) {
            self.unsupported_frames += 1;
        }
    }

    /// Resolve only uniquely covered candidates and retain every interpretation limit
    ///
    /// # Errors
    /// Returns a checked range error if an internal interval exceeds its validated bound
    pub fn finish(self) -> Result<ReconstructionReport, ReconstructionError> {
        self.finish_with_memory(None)
    }

    /// Resolve a report with the caller-verified source identity and total record count
    ///
    /// The caller must derive both values while reading the same source to completion
    ///
    /// # Errors
    /// Returns an error for a noncanonical source identity or invalid retained range
    pub fn finish_for_source(
        self,
        source_id: &str,
        source_records: u64,
    ) -> Result<ReconstructionReport, ReconstructionError> {
        let source_id = source_id
            .parse::<EvidenceSourceId>()
            .map_err(|_| ReconstructionError("invalid reconstruction source identity"))?;
        if self
            .last_record
            .is_some_and(|record| u64::from(record) > source_records)
        {
            return Err(ReconstructionError(
                "reconstruction records exceed the bound source",
            ));
        }
        let mut report = self.finish()?;
        report.source_id = Some(source_id.to_string());
        report.source_records = Some(source_records);
        Ok(report)
    }

    pub(crate) fn finish_with_memory(
        mut self,
        memory: Option<crate::job::MemoryLease>,
    ) -> Result<ReconstructionReport, ReconstructionError> {
        let mut budget = SequenceBudget {
            remaining: self.limits.range_bytes,
            omitted: 0,
            unmeasured_omitted_ranges: 0,
            omitted_tcp_bytes: 0,
            omitted_tcp_observations: 0,
            omitted_fragment_bytes: 0,
            omitted_fragment_observations: 0,
            range_observations: self.limits.range_observations,
            range_retained_bytes: self.limits.range_retained_bytes,
            memory,
            memory_before: 0,
        };
        let (datagrams, recovered, omitted_fragments) =
            fragments::finish(self.pieces, self.limits.datagrams, &mut budget)?;
        self.transports.extend(recovered);
        self.transports.sort_by_key(|item| item.packet);
        let (mut sessions, udp, omitted_tcp_records) =
            sessions::finish(self.transports, self.limits.sessions, &mut budget)?;
        let incomplete_tcp_headers = self.incomplete_headers.len();
        let uncertain: std::collections::BTreeSet<_> = self
            .incomplete_headers
            .iter()
            .map(|header| (&header.scope, &header.endpoints))
            .collect();
        for session in &mut sessions {
            session.generation_ambiguous |=
                uncertain.contains(&(&session.scope, &session.endpoints));
        }
        let omitted_state_observations = sessions.iter().try_fold(0_usize, |total, session| {
            total
                .checked_add(session.handshake.omitted_observations)
                .ok_or(ReconstructionError(
                    "omitted state observation count overflow",
                ))
        })?;
        Ok(ReconstructionReport {
            _memory: budget.memory,
            incomplete_header_records: self.incomplete_headers,
            frames: self.frames,
            first_record: self.first_record,
            source_id: None,
            source_records: None,
            limits: self.limits,
            input_selection: self.input_selection,
            omitted_frames: self.omitted_frames,
            unsupported_frames: self.unsupported_frames,
            incomplete_tcp_headers,
            complete: self.omitted_frames == 0
                && incomplete_tcp_headers == 0
                && omitted_fragments == 0
                && omitted_tcp_records == 0
                && omitted_state_observations == 0
                && budget.omitted == 0,
            omitted_fragments,
            omitted_tcp_records,
            omitted_ranges: budget.omitted,
            unmeasured_omitted_ranges: budget.unmeasured_omitted_ranges,
            omitted_tcp_bytes: budget.omitted_tcp_bytes,
            omitted_tcp_observations: budget.omitted_tcp_observations,
            omitted_fragment_bytes: budget.omitted_fragment_bytes,
            omitted_fragment_observations: budget.omitted_fragment_observations,
            omitted_state_observations,
            datagrams,
            sessions,
            udp,
        })
    }
}

const fn known_terminal_ip_protocol(protocol: u8) -> bool {
    // These control protocols do not wrap a competing inner TCP or UDP packet
    matches!(protocol, 1 | 2 | 58 | 59)
}

const fn known_terminal_ethertype(protocol: u16) -> bool {
    // These decoded control protocols do not wrap an inner Ethernet or IP packet
    matches!(
        protocol,
        0x0806 // ARP
            | 0x8808 // Ethernet flow control
            | 0x8809 // Slow protocols
            | 0x8863 // PPPoE discovery
            | 0x888e // EAPOL
            | 0x88cc // LLDP
            | 0x88f7 // PTP
            | 0x8902 // Connectivity fault management
    )
}
