//! Offline inspection of a fixed set of non-identifying capture and protocol fields

mod csv;
mod ranges;
use crate::{
    arguments::{CaptureFieldsOptions, FieldFormat, FieldRedaction},
    input, report,
};
use l2_capture::CapturedFrame;
use l2_codecs::passive::{RedundancyVersion, redundancy_version};
use l2_core::FrameField;
use l2_discovery::TransportHeader;
use l2_pcap::CaptureSource;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    io::{self, Write},
};

type Fields = BTreeMap<&'static str, Value>;

#[derive(Serialize)]
struct Packet {
    index: u64,
    fields: Fields,
    ranges: BTreeMap<&'static str, ranges::Span>,
}

#[derive(Serialize)]
struct Report<'a> {
    schema_version: u32,
    packet: &'a Packet,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional: Vec<&'a Packet>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    additional_changes: BTreeMap<u64, BTreeMap<&'static str, &'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compare: Option<&'a Packet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    differences: Option<BTreeSet<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<BTreeMap<&'static str, &'static str>>,
}

/// Report selected fields only after validating the complete capture
///
/// # Errors
/// Returns capture, selection, or output errors
pub fn run(options: &CaptureFieldsOptions, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    if options.compare_capture.as_deref() == Some(std::path::Path::new("-")) {
        return Err("comparison requires a saved capture file".into());
    }
    if options.also.len() > 63 || options.fields.len() > 128 {
        return Err("selection exceeds 64 records or 128 fields".into());
    }
    let mut wanted = BTreeSet::from([options.packet]);
    if options.also.iter().any(|n| !wanted.insert(*n)) {
        return Err("duplicate record selection".into());
    }
    // A comparison may legitimately refer back to the primary packet
    if options.compare_capture.is_none() {
        wanted.extend(options.compare);
    }
    let first = select(&options.capture, &wanted, options)?;
    let second = match (&options.compare_capture, options.compare) {
        (Some(path), Some(n)) => Some(select(path, &BTreeSet::from([n]), options)?),
        (Some(_), None) => return Err("comparison packet required".into()),
        _ => None,
    };
    let lookup = |n| first.get(n).ok_or("missing selected packet");
    let packet = lookup(&options.packet)?;
    let additional = options
        .also
        .iter()
        .map(lookup)
        .collect::<Result<Vec<_>, _>>()?;
    let compare = options
        .compare
        .map(|n| {
            second
                .as_ref()
                .unwrap_or(&first)
                .get(&n)
                .ok_or("missing comparison packet")
        })
        .transpose()?;
    if options.fields.iter().any(|name| {
        !first
            .values()
            .chain(compare)
            .any(|p| p.fields.keys().any(|key| matches_field(name, key)))
    }) {
        return Err("selected field absent from every selected record".into());
    }
    // The union includes fields present on only one side and excludes selection indices
    let changes = compare.map(|other| classify(&packet.fields, &other.fields));
    let differences = changes.as_ref().map(|map| {
        map.iter()
            .filter_map(|(&key, &state)| (state != "unchanged").then_some(key))
            .collect()
    });
    let report = Report {
        schema_version: 1,
        packet,
        additional_changes: compare
            .map(|other| {
                additional
                    .iter()
                    .map(|p| (p.index, classify(&p.fields, &other.fields)))
                    .collect()
            })
            .unwrap_or_default(),
        additional,
        compare,
        differences,
        changes,
    };
    render(&report, options.format, output)
}

fn matches_field(request: &str, key: &str) -> bool {
    request == key
        || request.strip_suffix(".*").is_some_and(|category| {
            key.strip_prefix(category)
                .is_some_and(|suffix| suffix.starts_with('.'))
        })
}

fn classify(left: &Fields, right: &Fields) -> BTreeMap<&'static str, &'static str> {
    left.keys()
        .chain(right.keys())
        .map(|&key| {
            let kind = match (left.get(key), right.get(key)) {
                (None, Some(_)) => "added",
                (Some(_), None) => "removed",
                (a, b) if a != b => "changed",
                _ => "unchanged",
            };
            (key, kind)
        })
        .collect()
}

fn render(
    report: &Report<'_>,
    format: FieldFormat,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    if format == FieldFormat::Csv {
        csv::write(report, output)?;
    } else if format == FieldFormat::Json {
        serde_json::to_writer(&mut *output, report)?;
        writeln!(output)?;
    } else if format == FieldFormat::Html {
        let mut text = Vec::new();
        write_text(report, &mut text)?;
        crate::html_report::begin(output, "Saved packet fields")?;
        output.write_all(b"<pre>")?;
        crate::html_report::escaped(output, std::str::from_utf8(&text)?)?;
        output.write_all(b"</pre>")?;
        crate::html_report::end(output)?;
    } else {
        write_text(report, output)?;
    }
    Ok(())
}

fn select(
    path: &std::path::Path,
    wanted: &BTreeSet<u32>,
    options: &CaptureFieldsOptions,
) -> Result<BTreeMap<u32, Packet>, Box<dyn Error>> {
    let mut source = CaptureSource::new(input::capture(path)?)?;
    let mut index = 0_u32;
    let mut selected = BTreeMap::new();
    // Validate even the unread tail before making any selected record visible
    while let Some(frame) = source.next_packet()? {
        index = index
            .checked_add(1)
            .ok_or("capture packet index overflow")?;
        if wanted.contains(&index) {
            let mut projection = inspect(&frame);
            // A requested category can narrow the profile, never widen it
            projection.retain(|name, _| {
                visible(options.redaction, name)
                    && (options.fields.is_empty()
                        || options.fields.iter().any(|item| matches_field(item, name)))
            });
            selected.insert(
                index,
                Packet {
                    index: u64::from(index),
                    ranges: ranges::locate(&frame, &projection),
                    fields: projection,
                },
            );
        }
    }
    if let Some(n) = wanted.iter().find(|n| !selected.contains_key(n)) {
        return Err(format!("packet {n} not found in capture ({index} packets)").into());
    }
    Ok(selected)
}

fn visible(profile: FieldRedaction, name: &str) -> bool {
    if name.starts_with("capture.") || name == "status" {
        return true;
    }
    match profile {
        FieldRedaction::Metadata => false,
        FieldRedaction::Link => ["link.", "vlan.", "ethernet.", "cooked."]
            .iter()
            .any(|prefix| name.starts_with(prefix)),
        FieldRedaction::Diagnostic => true,
    }
}

fn inspect(frame: &CapturedFrame) -> Fields {
    let metadata = frame.metadata();
    let link = metadata.link_type();
    let assessment = report::assess_with_link_type(link, frame.bytes());
    // Never serialize a decoder result or diagnostic wholesale, even on invalid input
    let mut fields = Fields::from([
        ("capture.link_type", Value::from(link.name())),
        ("capture.link_type_raw", link.raw().into()),
        ("capture.captured_length", frame.captured_len().into()),
        ("capture.original_length", metadata.original_len().into()),
        ("capture.truncated", frame.is_truncated().into()),
    ]);
    for (name, value) in l2_codecs::review::fields(link, frame.bytes()) {
        fields.insert(name, value.into());
    }
    let mut status = assessment.status;
    if let Some(network) = assessment.network {
        match network.field() {
            Some(FrameField::EtherType(kind)) => {
                fields.insert("link.ethertype", kind.into());
            }
            Some(FrameField::Length(len)) => {
                fields.insert("link.declared_length", len.into());
            }
            None => {}
        }
        if network.protocol() == 0x0800
            && let Some(valid) = ranges::checksum(network.payload())
        {
            fields.insert("ipv4.checksum_valid", valid.into());
        }
        if let Some(valid) =
            l2_codecs::passive::payload_checksum(network.protocol(), network.payload())
        {
            fields.insert("ip.payload_checksum_valid", valid.into());
        }
        if let Some(version) = redundancy_version(network.protocol(), network.payload()) {
            let (key, number) = match version {
                RedundancyVersion::HsrpV1 => ("hsrp.version", 1),
                RedundancyVersion::HsrpV2 => ("hsrp.version", 2),
                RedundancyVersion::VrrpV2 => ("vrrp.version", 2),
                RedundancyVersion::VrrpV3 => ("vrrp.version", 3),
            };
            fields.insert(key, number.into());
        }
        if let Some(ethernet) = network.ethernet() {
            fields.insert("ethernet.vlan_count", ethernet.vlan_tags.len().into());
            if let Some(arp) = l2_discovery::arp_packet(ethernet) {
                fields.insert("arp.operation", arp.operation.into());
                status = report::Status::Parsed;
            }
        }
        if let Some(cooked) = network.cooked() {
            fields.insert("cooked.hardware_type", cooked.hardware_type().into());
            fields.insert("cooked.packet_type", cooked.packet_type().raw().into());
        }
    }
    // Emit only fixed explanations. Raw decoder diagnostics may include captured data
    if let Some(reason) = explanation(status, frame.is_truncated()) {
        fields.insert("diagnostic", reason.into());
    }
    fields.insert("status", serde_json::json!(status));
    if let Some(ip) = assessment.ip {
        ip_fields(&mut fields, &ip);
    }
    if let Some(lldp) = assessment.lldp {
        fields.insert("lldp.tlv_count", lldp.tlvs.len().into());
        if let Some(ttl) = lldp.ttl_seconds() {
            fields.insert("lldp.ttl_seconds", ttl.into());
        }
    }
    if let Some(stp) = assessment.stp {
        fields.insert("stp.version", stp.version_id.into());
        fields.insert("stp.bpdu_type", stp.type_id.into());
        // Topology change notifications omit the flags and cost fields
        if let Some(cost) = stp.cost {
            fields.insert("stp.flags", stp.flags.raw.into());
            fields.insert("stp.root_path_cost", cost.into());
        }
    }
    fields
}

fn ip_fields(fields: &mut Fields, ip: &l2_discovery::IpPacket<'_>) {
    fields.insert("ip.protocol", ip.protocol.into());
    fields.insert("ip.fragmented", ip.fragmented.into());
    fields.insert("ip.declared_length", ip.declared_len.into());
    if let Some(transport) = ip.transport {
        fields.insert("transport.payload_length", transport.payload.len().into());
        if let TransportHeader::Tcp { flags, .. } = transport.header {
            fields.insert("tcp.flags", flags.into());
            for (bit, name) in [
                "tcp.fin", "tcp.syn", "tcp.rst", "tcp.psh", "tcp.ack", "tcp.urg", "tcp.ece",
                "tcp.cwr",
            ]
            .into_iter()
            .enumerate()
            {
                fields.insert(name, (flags & (1 << bit) != 0).into());
            }
        }
    }
}

const fn explanation(status: report::Status, truncated: bool) -> Option<&'static str> {
    if truncated {
        return Some("The saved record ends before the original frame length");
    }
    match status {
        report::Status::Parsed => None,
        report::Status::Invalid => Some("Decoded fields violate the protocol constraints"),
        report::Status::Malformed => {
            Some("The header or its declared lengths are inconsistent with the saved bytes")
        }
        report::Status::Unsupported => {
            Some("The protocol layout is unsupported or the envelope is incomplete")
        }
    }
}

fn write_text(report: &Report<'_>, output: &mut impl Write) -> io::Result<()> {
    let packet = report.packet;
    for record in std::iter::once(packet).chain(report.additional.iter().copied()) {
        writeln!(output, "packet={}", record.index)?;
        for (name, value) in &record.fields {
            writeln!(output, "{name}={value}")?;
        }
    }
    for (index, changes) in &report.additional_changes {
        for (name, kind) in changes {
            writeln!(output, "packet={index} field={name} change={kind}")?;
        }
    }
    if let (Some(other), Some(changes)) = (report.compare, &report.differences) {
        writeln!(
            output,
            "compare={} differences={}",
            other.index,
            changes.len()
        )?;
        for name in changes {
            let show = |fields: &Fields| {
                fields
                    .get(name)
                    .map_or_else(|| "absent".to_owned(), ToString::to_string)
            };
            writeln!(
                output,
                "{name}: {} -> {}",
                show(&packet.fields),
                show(&other.fields)
            )?;
        }
    }
    Ok(())
}
