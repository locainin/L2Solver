//! Aggregate saved frames in file order without retaining packet bodies

mod authentication;
mod changes;
mod dhcp;
mod events;
mod timing;

use crate::{input, replay_time};
use l2_capture::CapturedFrame;
use l2_codecs::passive::{FingerprintStatus, Protocol};
use l2_pcap::CaptureSource;
use serde::Serialize;
use std::{collections::BTreeMap, error::Error, io::Write, path::Path};
use timing::Correlations;

#[derive(Default, Serialize)]
struct Bin {
    index: i128,
    frames: u64,
    protocols: BTreeMap<Protocol, u64>,
    events: BTreeMap<&'static str, u64>,
}

#[derive(Default, Serialize)]
struct Summary {
    authentication: authentication::Statistics,
    changes: changes::Changes,
    dhcp: dhcp::Exchanges,
    frames: u64,
    truncated_frames: u64,
    missing_timestamps: u64,
    regressing_timestamps: u64,
    unbinned_limit: u64,
    validation: BTreeMap<Protocol, BTreeMap<FingerprintStatus, u64>>,
    events: BTreeMap<&'static str, u64>,
    distributions: BTreeMap<&'static str, BTreeMap<u16, u64>>,
    projected_field_counts: BTreeMap<&'static str, u64>,
    #[serde(flatten)]
    intervals: Correlations,
}

#[derive(Serialize)]
struct Report {
    schema_version: u32,
    window_ms: u64,
    #[serde(flatten)]
    summary: Summary,
    #[serde(serialize_with = "l2_audit::capture_collection::serialize")]
    source_collection: l2_pcap::CollectionSummary,
    bins: Vec<Bin>,
}

#[derive(Default)]
struct Timeline {
    origin: Option<i128>,
    previous: Option<i128>,
    bins: BTreeMap<i128, Bin>,
}

impl Timeline {
    fn record(
        &mut self,
        time: Option<i128>,
        width: i128,
        summary: &mut Summary,
    ) -> Option<&mut Bin> {
        let Some(now) = time else {
            summary.missing_timestamps += 1;
            return None;
        };
        // Compare adjacent timestamped records even across untimed packet blocks
        if self.previous.replace(now).is_some_and(|last| now < last) {
            summary.regressing_timestamps += 1;
        }
        // Floor division keeps earlier packets on the negative side of the origin
        let index = (now - *self.origin.get_or_insert(now)).div_euclid(width);
        if self.bins.len() == replay_time::MAX_WINDOWS && !self.bins.contains_key(&index) {
            summary.unbinned_limit += 1;
            return None;
        }
        let bin = self.bins.entry(index).or_insert_with(|| Bin {
            index,
            ..Bin::default()
        });
        bin.frames += 1;
        Some(bin)
    }
}

// Keep the same event names and counts in totals and in occupied windows
struct Recorder<'a> {
    totals: &'a mut Summary,
    bin: Option<&'a mut Bin>,
}

impl Recorder<'_> {
    fn count(&mut self, name: &'static str) {
        *self.totals.events.entry(name).or_default() += 1;
        if let Some(bin) = &mut self.bin {
            *bin.events.entry(name).or_default() += 1;
        }
    }

    fn sample(&mut self, name: &'static str, value: u16) {
        *self
            .totals
            .distributions
            .entry(name)
            .or_default()
            .entry(value)
            .or_default() += 1;
    }

    fn project(
        &mut self,
        frame: &CapturedFrame,
        is_isl: bool,
        envelope: Option<&l2_codecs::passive::link::NetworkEnvelope<'_>>,
        lldp: Option<&l2_codecs::LldpFrame<'_>>,
    ) -> (bool, bool) {
        let fields = if is_isl {
            l2_codecs::review::fields(frame.metadata().link_type(), frame.bytes())
        } else if let Some(decoded) = envelope {
            l2_codecs::review::fields_for_network(decoded)
        } else {
            BTreeMap::new()
        };
        if let Some(ethernet) =
            envelope.and_then(l2_codecs::passive::link::NetworkEnvelope::ethernet)
        {
            for event in self
                .totals
                .changes
                .observe(frame, ethernet, &fields, lldp)
                .into_iter()
                .flatten()
            {
                self.count(event);
            }
        }
        for (&key, &value) in &fields {
            *self.totals.projected_field_counts.entry(key).or_default() += 1;
            // Only fixed, low-cardinality diagnostics enter distributions
            if matches!(
                key,
                "stp.version"
                    | "pvst.version"
                    | "stp.port_role"
                    | "cdp.version"
                    | "lacp.actor_state"
                    | "lacp.partner_state"
                    | "vtp.version"
                    | "vtp.code"
                    | "vlan.inner.pcp"
                    | "vlan.outer.pcp"
                    | "mpls.stack_depth"
                    | "mpls.top_tc"
                    | "isl.bpdu"
                    | "eap.code"
                    | "eap.method"
                    | "macsec.encrypted"
            ) && let Ok(sample) = u8::try_from(value)
            {
                self.sample(key, sample.into());
            }
        }
        if fields.get("stp.topology_change") == Some(&1) {
            self.count("stp_change_flag");
        }
        if fields
            .get("stp.bpdu_type")
            .or_else(|| fields.get("pvst.bpdu_type"))
            == Some(&128)
        {
            self.count("stp_notification");
        }
        (
            fields.contains_key("stp.version"),
            fields.contains_key("eap.code"),
        )
    }

    fn observe(&mut self, frame: &CapturedFrame, time: Option<i128>) {
        self.totals.frames += 1;
        self.totals.truncated_frames += u64::from(frame.is_truncated());
        let link = frame.metadata().link_type();
        let is_isl =
            link == l2_capture::LinkType::Ethernet && l2_codecs::isl::has_isl_prefix(frame.bytes());
        let envelope = l2_codecs::passive::link::decode_network_frame(link, frame.bytes());
        let lldp = envelope
            .as_ref()
            .and_then(l2_codecs::passive::link::NetworkEnvelope::ethernet)
            .filter(|ethernet| ethernet.field == l2_core::FrameField::EtherType(0x88cc))
            .and_then(|ethernet| l2_codecs::decode_lldp(ethernet.payload).ok());
        let (tree_decoded, eap_decoded) =
            self.project(frame, is_isl, envelope.as_ref(), lldp.as_ref());
        let Some(ethernet) = envelope
            .as_ref()
            .and_then(l2_codecs::passive::link::NetworkEnvelope::ethernet)
        else {
            return;
        };
        let Some(observation) =
            events::classify(frame, ethernet, self, tree_decoded, lldp.as_ref())
        else {
            return;
        };
        if let Some(bin) = &mut self.bin {
            *bin.protocols.entry(observation.protocol).or_default() += 1;
        }
        *self
            .totals
            .validation
            .entry(observation.protocol)
            .or_default()
            .entry(observation.status)
            .or_default() += 1;
        if observation.status == FingerprintStatus::Observed {
            observation.record(self, time, eap_decoded);
        }
    }
}

/// Report collection loss and optionally signal overflow of the retained windows
///
/// # Errors
/// Returns errors for zero windows, non-file sources, invalid captures or failed writes
pub fn run(
    path: &Path,
    window_ms: u64,
    strict_windows: bool,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    if window_ms == 0 {
        return Err("history requires a positive window in milliseconds".into());
    }
    if path == Path::new("-") {
        return Err("history requires a saved capture file".into());
    }
    let mut source = CaptureSource::new(input::capture(path)?)
        .map_err(|error| input::capture_error(path, error))?;
    let mut timeline = Timeline::default();
    let mut summary = Summary::default();
    let width = i128::from(window_ms) * 1_000_000;
    while let Some(frame) = source
        .next_packet()
        .map_err(|error| input::capture_error(path, error))?
    {
        let time = frame.metadata().timestamp().map(replay_time::nanoseconds);
        let bin = timeline.record(time, width, &mut summary);
        Recorder {
            totals: &mut summary,
            bin,
        }
        .observe(&frame, time);
    }
    let report = Report {
        schema_version: 1,
        window_ms,
        summary,
        // Interface statistics can follow the final packet
        source_collection: source.collection_summary(),
        bins: timeline.bins.into_values().collect(),
    };
    serde_json::to_writer(&mut *output, &report)?;
    writeln!(output)?;
    let complete =
        !l2_audit::capture_collection::reports_incomplete_collection(report.source_collection);
    Ok(complete && (!strict_windows || report.summary.unbinned_limit == 0))
}
