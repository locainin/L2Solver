use crate::{
    evidence::{EvidenceStatus, MAX_NODE_DETAILS_BYTES, SourceRange},
    investigation::{
        graph::{Context, MappedRange},
        timestamps,
    },
    serialization::{BoundedWriter, Sink},
};
use l2_audit::{ForensicScope, ForensicTracker, ResourceLimitStatus};
use l2_capture::{CapturedFrame, LinkType};
use l2_core::FrameField;
use l2_discovery::{
    ip_header_from_payload,
    link::{CookedVersion, NetworkEnvelope, decode_network_frame},
    tcp_prefix_from_payload, truncated_tcp_tuple_from_payload,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, error::Error};

pub(in crate::investigation) struct DecodedRecord<'a> {
    pub number: u32,
    pub frame: &'a CapturedFrame,
    pub envelope: Option<NetworkEnvelope<'a>>,
}

pub(in crate::investigation) fn decode_records<'a>(
    records: &BTreeMap<u32, &'a CapturedFrame>,
) -> Vec<DecodedRecord<'a>> {
    records
        .iter()
        .map(|(&number, &frame)| DecodedRecord {
            number,
            frame,
            envelope: decode_network_frame(frame.metadata().link_type(), frame.bytes()),
        })
        .collect()
}

pub(in crate::investigation) fn packets(
    context: &mut Context<'_>,
    decoded_records: &[DecodedRecord<'_>],
) -> Result<(), Box<dyn Error>> {
    let mut unsupported_link_type_seen = false;
    let mut opaque_cooked_seen = false;
    let mut cooked_seen = false;
    for record in decoded_records {
        let number = record.number;
        let frame = record.frame;
        let link_type = frame.metadata().link_type();
        unsupported_link_type_seen |= !matches!(
            link_type,
            LinkType::Ethernet | LinkType::LinuxSll | LinkType::LinuxSll2
        );
        if matches!(link_type, LinkType::LinuxSll | LinkType::LinuxSll2) {
            cooked_seen = true;
            opaque_cooked_seen |= record
                .envelope
                .as_ref()
                .is_none_or(|frame| frame.field().is_none());
        }
        let details = packet_details(context.source, number, frame, record.envelope.as_ref())?;
        let mapping = context.mappings(&[crate::reconstruction::Origin {
            packet: number,
            frame_offset: 0,
            offset: 0,
            length: frame.bytes().len(),
        }])?;
        if frame.metadata().locator().is_none() {
            context.incomplete = true;
            context.case.add_limitation("Some retained packets lack file locators; their hashes and bytes are retained but absolute source ranges are unavailable")?;
        }
        let id = context
            .case
            .add_mapped_bytes_node("packet", frame.bytes(), &mapping, details)?;
        context.packet_nodes.insert(number, id);
    }
    if unsupported_link_type_seen {
        context.incomplete = true;
        context.case.add_limitation(
            "Raw packets with unsupported link layouts are retained, but dependent network analyses cannot interpret those layouts",
        )?;
    }
    if opaque_cooked_seen {
        context.incomplete = true;
        context.case.add_limitation("Some cooked packet headers or protocol layouts could not be interpreted; their raw bytes remain available")?;
    }
    if cooked_seen {
        context.case.add_limitation("Cooked headers do not supply both Ethernet endpoints, so Ethernet-dependent communication and ARP observations are unavailable for those records")?;
        context.case.add_limitation("Cooked headers do not establish Ethernet VLAN membership; SLL1 does not identify the operating-system interface and may combine records from multiple interfaces")?;
    }
    Ok(())
}

fn packet_details(
    source: &str,
    number: u32,
    frame: &CapturedFrame,
    envelope: Option<&NetworkEnvelope<'_>>,
) -> Result<Value, Box<dyn Error>> {
    let mut details = serde_json::Map::new();
    details.insert("record".to_owned(), json!(number));
    details.insert(
        "link_type".to_owned(),
        json!(frame.metadata().link_type().raw()),
    );
    details.insert("captured_length".to_owned(), json!(frame.bytes().len()));
    details.insert(
        "original_length".to_owned(),
        json!(frame.metadata().original_len()),
    );
    details.insert("truncated".to_owned(), json!(frame.is_truncated()));
    details.insert("timestamp".to_owned(), json!(frame.metadata().timestamp().map(|time| json!({
        "ticks":time.ticks(),"radix":time.resolution().radix(),"exponent":time.resolution().exponent(),
        "offset_seconds":time.offset_seconds(),"source":format!("{:?}",time.source()),
    }))));
    details.insert(
        "timestamp_source_ranges".to_owned(),
        json!(timestamps::ranges(source, number, frame)?),
    );
    if let Some(envelope) = envelope {
        network_details(&mut details, frame, envelope)?;
    }
    Ok(Value::Object(details))
}

fn network_details(
    details: &mut serde_json::Map<String, Value>,
    frame: &CapturedFrame,
    envelope: &NetworkEnvelope<'_>,
) -> Result<(), Box<dyn Error>> {
    details.insert(
        "scope".to_owned(),
        serde_json::to_value(ForensicScope::from_network_frame(
            frame.metadata(),
            envelope,
        ))?,
    );
    if let Some(ethernet) = envelope.ethernet() {
        details.insert("source_mac".to_owned(), json!(ethernet.source));
        details.insert("destination_mac".to_owned(), json!(ethernet.destination));
    }
    // The cooked address is retained as reported, without inventing Ethernet endpoints
    if let Some(cooked) = envelope.cooked() {
        details.insert("cooked".to_owned(), json!({
            "version": match cooked.version() { CookedVersion::V1 => "sll1", CookedVersion::V2 => "sll2" },
            "packet_type": cooked.packet_type().raw(),
            "hardware_type": cooked.hardware_type(),
            "address_length": cooked.address_length(),
            "address": cooked.address(),
            "interface_index": cooked.interface_index(),
            "protocol": envelope.protocol(),
            "payload_offset": envelope.payload_offset(),
        }));
    }
    // Only fields with EtherType semantics can select an IP decoder
    if let Some(FrameField::EtherType(protocol)) = envelope.field()
        && let Some(ip) = ip_header_from_payload(protocol, envelope.payload())
    {
        details.insert("source_ip".to_owned(), json!(ip.source.to_string()));
        details.insert(
            "destination_ip".to_owned(),
            json!(ip.destination.to_string()),
        );
        details.insert("protocol".to_owned(), json!(ip.protocol));
        details.insert("fragmented".to_owned(), json!(ip.fragmented));
    }
    if let Some(FrameField::EtherType(protocol)) = envelope.field()
        && let Some((_, transport, missing)) = tcp_prefix_from_payload(protocol, envelope.payload())
        && let l2_discovery::TransportHeader::Tcp {
            sequence, flags, ..
        } = transport.header
    {
        details.insert(
            "truncated_tcp_payload".to_owned(),
            json!({
                "captured_bytes": transport.payload.len(),
                "missing_bytes": missing,
                "missing_sequence": sequence.wrapping_add(u32::from(flags & 2 != 0))
                    .wrapping_add(u32::try_from(transport.payload.len())?),
            }),
        );
    } else if let Some(FrameField::EtherType(protocol)) = envelope.field()
        && let Some((header, ports)) =
            truncated_tcp_tuple_from_payload(protocol, envelope.payload())
    {
        details.insert(
            "truncated_tcp_header".to_owned(),
            json!({
                "ports": ports,
                "captured_transport_bytes": envelope.payload().len() - header.header_len,
                "missing_ip_bytes": header.total_len - envelope.payload().len(),
            }),
        );
    }
    Ok(())
}

pub(in crate::investigation) fn forensics(
    context: &mut Context<'_>,
    decoded_records: &[DecodedRecord<'_>],
) -> Result<(), Box<dyn Error>> {
    let mut tracker = ForensicTracker::new(4096, 2048);
    let mut status = ResourceLimitStatus::default();
    for record in decoded_records {
        if let Some(frame) = &record.envelope {
            tracker.observe_network(
                record.frame,
                frame,
                u64::from(record.number),
                true,
                &mut status,
            );
        }
    }
    let report = tracker.finish();
    if status.collection_incomplete() {
        context.incomplete = true;
        context.case.add_limitation("Some network forensic facts were omitted after tracker budgets; related event chains are incomplete")?;
    }
    for item in &report.communications {
        observation(context, "ip_communication", item, &[item.packet])?;
    }
    for item in &report.arp_observations {
        observation(context, "arp_claim", item, &[item.packet])?;
    }
    for item in &report.arp_changes {
        let mut packets = vec![item.previous_packet, item.packet];
        packets.extend(item.followup_packet);
        observation(context, "arp_claim_sequence", item, &packets)?;
    }
    for item in &report.trailing_data {
        observation(context, "trailing_bytes", item, &[item.packet])?;
    }
    for item in &report.dns_observations {
        observation(context, "dns_wire", item, &[item.packet])?;
    }
    for item in &report.dns_matches {
        let mut packets = vec![item.response_packet];
        packets.extend(item.query_packet);
        observation(context, "dns_query_response", item, &packets)?;
    }
    for item in &report.dns_address_uses {
        observation(
            context,
            "dns_address_sequence",
            item,
            &[item.query_packet, item.response_packet, item.packet],
        )?;
    }
    let limits = serde_json::to_value(status)?;
    context.case.add_node("forensic_coverage", None, Vec::new(), json!({
        "dns_candidates_seen": report.dns_candidates_seen, "dns_messages_parsed": report.dns_messages_parsed,
        "ip_frames_seen": report.ip_frames_seen, "ip_frames_parsed": report.ip_frames_parsed,
        "resource_limits": limits, "trailer_frames_unchecked": report.trailer_frames_unchecked,
    }))?;
    for limitation in report.limitations {
        context.case.add_limitation(limitation)?;
    }
    Ok(())
}

fn observation(
    context: &mut Context<'_>,
    kind: &str,
    value: &impl Serialize,
    packets: &[u64],
) -> Result<u64, Box<dyn Error>> {
    let details = serde_json::to_value(value)?;
    let packet_numbers: Vec<_> = packets
        .iter()
        .filter_map(|number| u32::try_from(*number).ok())
        .collect();
    let mut mappings = Vec::new();
    for number in &packet_numbers {
        if let Some(frame) = context.records.get(number) {
            mappings.extend(context.mappings(&[crate::reconstruction::Origin {
                packet: *number,
                frame_offset: 0,
                offset: 0,
                length: frame.bytes().len(),
            }])?);
        }
    }
    let id = value_node(context, kind, details, &mappings)?;
    context.packet_edges(packet_numbers, id, EvidenceStatus::Observed)?;
    Ok(id)
}

pub(in crate::investigation) fn value_node(
    context: &mut Context<'_>,
    kind: &str,
    details: Value,
    mappings: &[MappedRange],
) -> Result<u64, Box<dyn Error>> {
    // Measure serialized size without allocating a Vec unless the payload exceeds the inline limit
    let limit = u64::try_from(MAX_NODE_DETAILS_BYTES).unwrap_or(u64::MAX);
    let mut counter = BoundedWriter::new(Sink, limit);
    let fits_inline = serde_json::to_writer(&mut counter, &details).is_ok() && !counter.exceeded();
    let ranges: Vec<SourceRange> = mappings
        .iter()
        .map(|mapping| mapping.range.clone())
        .collect();
    if fits_inline {
        Ok(context.case.add_node(kind, None, ranges, details)?)
    } else {
        let bytes = serde_json::to_vec(&details)?;
        Ok(context.case.add_bytes_node(
            kind,
            &bytes,
            ranges,
            json!({"representation": "json_blob", "bytes": bytes.len()}),
        )?)
    }
}
