//! Offline totals count observations per sensor, including overlapping captures

mod history;
mod reader;
mod render;
mod windows;
use crate::{
    arguments::{AggregateFormat, AggregateOptions, valid_source_label},
    bounded_json, input, output,
};
use l2_discovery::Protocol;
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    io::Write,
    path::Path,
    thread,
};

#[derive(Serialize)]
struct Aggregate<'a> {
    schema_version: u32,
    analysis_complete: bool,
    count_semantics: &'static str,
    totals: Counts,
    sensors: &'a [Sensor<'a>],
    #[serde(flatten)]
    history: Option<history::History<'a>>,
    pairs: Vec<windows::Pair<'a>>,
}

#[derive(Serialize)]
struct Sensor<'a> {
    label: &'a str,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_frames: Option<BTreeMap<Protocol, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    declared_window: Option<windows::Window>,
    kind: &'static str,
    analysis_complete: bool,
    acquisition_quality: Acquisition,
    #[serde(flatten)]
    counts: Counts,
}

#[derive(Default, Serialize)]
struct Counts {
    frames: u64,
    findings: u64,
    exposures: u64,
}

impl Counts {
    fn add(&mut self, other: &Self) -> Result<(), &'static str> {
        let sum = |a: u64, b| a.checked_add(b).ok_or("aggregate count overflow");
        self.frames = sum(self.frames, other.frames)?;
        self.findings = sum(self.findings, other.findings)?;
        self.exposures = sum(self.exposures, other.exposures)?;
        Ok(())
    }
}

// Only closed enums can carry report-supplied strings into the output
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Acquisition {
    status: Status,
    authority: Authority,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Unverified,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Authority {
    Absent,
    SourceDeclared,
}

// Project only the fields used for aggregation. Ignored evidence may include private data
#[derive(Deserialize)]
struct Report {
    analysis_complete: bool,
    acquisition_quality: Acquisition,
    schema_version: Option<u32>,
    #[serde(rename = "report_kind")]
    kind: Option<crate::survey::ReportKind>,
    // Check the declaration without retaining arbitrary report strings
    omitted: Option<Vec<serde::de::IgnoredAny>>,
    quality: Option<WiredQuality>,
    interfaces: Option<Vec<Interface>>,
    findings: Option<Vec<Finding>>,
    exposures: Option<Vec<Exposure>>,
    forensics: Option<Forensics>,
    resource_limits: Option<Limits>,
    summary: Option<WifiSummary>,
    assessment: Option<WifiAssessment>,
}

#[derive(Deserialize)]
struct Interface {
    frames: u64,
    protocols: Vec<Observation>,
    stp_frames: u64,
}

#[derive(Deserialize)]
struct Observation {
    protocol: Protocol,
    frames: u64,
}

fn distributions(
    interfaces: Vec<Interface>,
    frames: u64,
) -> Result<BTreeMap<Protocol, u64>, &'static str> {
    let mut result = BTreeMap::new();
    let mut total = 0_u64;
    for interface in interfaces {
        total = total
            .checked_add(interface.frames)
            .ok_or("interface frame count overflow")?;
        if interface.stp_frames > interface.frames {
            return Err("STP count exceeds interface frames");
        }
        // Status rows split one protocol's observations, but different protocols may overlap
        let mut counts = BTreeMap::new();
        for observation in interface.protocols {
            let count = counts.entry(observation.protocol).or_insert(0_u64);
            *count = count
                .checked_add(observation.frames)
                .filter(|&n| n <= interface.frames)
                .ok_or("protocol count exceeds interface frames")?;
        }
        // Wired reports also record decoded STP frames separately
        if interface.stp_frames > 0 {
            counts.entry(Protocol::Stp).or_insert(interface.stp_frames);
        }
        for (protocol, count) in counts {
            // Each contribution is bounded by its share of the checked total
            *result.entry(protocol).or_insert(0_u64) += count;
        }
    }
    if total != frames {
        return Err("interface and report frame counts disagree");
    }
    Ok(result)
}

#[derive(Deserialize)]
struct WiredQuality {
    acquisition_authority: Authority,
    frames: u64,
    malformed: u64,
    invalid: u64,
    truncated: u64,
    dropped: u64,
    unsupported_stp: u64,
    unsupported_fingerprints: u64,
    unsupported_link_types: u64,
    incomplete: bool,
}

#[derive(Deserialize)]
struct Forensics {
    ip_frames_seen: u64,
    ip_frames_parsed: u64,
    dns_candidates_seen: u64,
    dns_messages_parsed: u64,
}

#[derive(Deserialize)]
struct Limits {
    reached: BTreeSet<Limit>,
}

// Collapse all limits that prevent complete analysis into a single bounded set entry
#[derive(Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Limit {
    EmbeddedPackets,
    EmbeddedBytes,
    #[serde(other)]
    Incomplete,
}

#[derive(Deserialize)]
struct WifiSummary {
    frames: u64,
    malformed: u64,
    noncanonical: u64,
    unsupported: u64,
    unsupported_link: u64,
    resource_limited: u64,
    truncated: u64,
    incomplete: u64,
    #[serde(default)]
    protected: u64,
    #[serde(deserialize_with = "l2_audit::capture_collection::deserialize")]
    source_collection: l2_pcap::CollectionSummary,
    live: Option<Live>,
}

#[derive(Deserialize)]
struct WifiAssessment {
    findings: Vec<Finding>,
    exposures: Vec<Exposure>,
}

#[derive(Deserialize)]
struct Live {
    stop_reason: String,
    goal: String,
    capture_dropped: u32,
    interface_dropped: u32,
    loss_counters_authoritative: bool,
}

impl Live {
    fn complete(&self) -> bool {
        matches!(
            (self.stop_reason.as_str(), self.goal.as_str()),
            ("packet_limit", "packets") | ("deadline", "duration")
        ) && self.loss_counters_authoritative
            && self.capture_dropped == 0
            && self.interface_dropped == 0
    }
}

// Zero-sized entries validate the record shape without retaining arrays of identifiers
#[derive(Deserialize)]
struct Finding {
    #[serde(rename = "verdict", deserialize_with = "nonempty")]
    _verdict: (),
    #[serde(rename = "severity", deserialize_with = "nonempty")]
    _severity: (),
    #[serde(rename = "check_id", alias = "id", deserialize_with = "nonempty")]
    _id: (),
}

#[derive(Deserialize)]
struct Exposure {
    #[serde(rename = "severity", deserialize_with = "nonempty")]
    _severity: (),
    #[serde(rename = "check_id", alias = "id", deserialize_with = "nonempty")]
    _id: (),
}

fn nonempty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    // Validate borrowed or unescaped strings without retaining an owned copy
    struct Nonempty;
    impl serde::de::Visitor<'_> for Nonempty {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a nonempty assessment field")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<(), E> {
            if value.is_empty() {
                return Err(E::custom("empty assessment field"));
            }
            Ok(())
        }
    }
    deserializer.deserialize_str(Nonempty)
}

impl WiredQuality {
    const fn decode_errors(&self) -> [u64; 4] {
        [
            self.malformed,
            self.invalid,
            self.unsupported_stp,
            self.unsupported_fingerprints,
        ]
    }

    fn valid_counts(&self, forensic: &Forensics) -> bool {
        // Truncated and unsupported frames can overlap, but both skip decoding
        let skipped = self.truncated.max(self.unsupported_link_types);
        let Some(eligible) = self.frames.checked_sub(skipped) else {
            return false;
        };
        // A frame can have a decode error and still contribute IP observations
        self.decode_errors()
            .into_iter()
            .try_fold(eligible, u64::checked_sub)
            .is_some()
            && forensic.ip_frames_seen <= eligible
            && forensic.ip_frames_parsed <= forensic.ip_frames_seen
            && forensic.dns_candidates_seen <= forensic.ip_frames_parsed
            && forensic.dns_messages_parsed <= forensic.dns_candidates_seen
    }

    fn complete(&self, forensic: &Forensics, limits: &Limits) -> bool {
        // Embedded payload limits alone do not prevent complete wired analysis
        self.frames > 0
            && !self.incomplete
            && self.decode_errors() == [0; 4]
            && self.truncated == 0
            && self.dropped == 0
            && self.unsupported_link_types == 0
            && forensic.ip_frames_seen == forensic.ip_frames_parsed
            && forensic.dns_candidates_seen == forensic.dns_messages_parsed
            && !limits.reached.contains(&Limit::Incomplete)
    }
}

impl WifiSummary {
    const fn incomplete_statuses(&self) -> [u64; 6] {
        [
            self.malformed,
            self.noncanonical,
            self.unsupported,
            self.unsupported_link,
            self.resource_limited,
            self.incomplete,
        ]
    }

    fn valid_counts(&self) -> bool {
        // Truncation is independent of the single observation status per frame
        self.truncated <= self.frames
            && self
                .incomplete_statuses()
                .into_iter()
                .chain([self.protected])
                .try_fold(self.frames, u64::checked_sub)
                .is_some()
    }

    fn complete(&self) -> bool {
        self.frames > 0
            && self.incomplete_statuses() == [0; 6]
            && self.truncated == 0
            && self.live.as_ref().is_none_or(Live::complete)
            && !l2_audit::capture_collection::reports_incomplete_collection(self.source_collection)
    }
}

impl Report {
    fn summarize(self, label: &str, sha256: String) -> Result<Sensor<'_>, Box<dyn Error>> {
        let wired = match (self.schema_version, &self.kind) {
            (Some(8), None) => true,
            (
                Some(crate::survey::SUMMARY_SCHEMA),
                Some(crate::survey::ReportKind::WiredSummary),
            ) => self.interfaces.is_some() && self.omitted.is_some_and(|items| !items.is_empty()),
            _ => false,
        };
        let (kind, frames, findings, exposures) =
            match (self.quality, self.summary, self.assessment) {
                (Some(q), None, None) if wired => {
                    let forensic = self.forensics.ok_or("missing forensic counters")?;
                    let limits = self.resource_limits.ok_or("missing resource limits")?;
                    if q.acquisition_authority != self.acquisition_quality.authority
                        || !q.valid_counts(&forensic)
                        || (self.analysis_complete && !q.complete(&forensic, &limits))
                    {
                        return Err("inconsistent wired analysis quality".into());
                    }
                    (
                        "wired",
                        q.frames,
                        self.findings.ok_or("missing findings")?,
                        self.exposures.ok_or("missing exposures")?,
                    )
                }
                (None, Some(q), Some(a))
                    if self.schema_version.is_none()
                        && self.kind.is_none()
                        && self.findings.is_none()
                        && self.exposures.is_none()
                        && self.forensics.is_none()
                        && self.resource_limits.is_none()
                        && self.interfaces.is_none() =>
                {
                    let declared = q.live.is_some()
                        || q.source_collection.authority()
                            == l2_capture::CollectionAuthority::SourceDeclared;
                    if declared != (self.acquisition_quality.authority == Authority::SourceDeclared)
                        || !q.valid_counts()
                        || (self.analysis_complete && !q.complete())
                    {
                        return Err("inconsistent Wi-Fi analysis quality".into());
                    }
                    ("wifi", q.frames, a.findings, a.exposures)
                }
                _ => return Err("expected a wired or Wi-Fi assessment report".into()),
            };
        Ok(Sensor {
            label,
            sha256,
            declared_window: None,
            digest_verified: None,
            protocol_frames: self
                .interfaces
                .map(|interfaces| distributions(interfaces, frames))
                .transpose()?,
            kind,
            analysis_complete: self.analysis_complete,
            acquisition_quality: self.acquisition_quality,
            counts: Counts {
                frames,
                findings: u64::try_from(findings.len())?,
                exposures: u64::try_from(exposures.len())?,
            },
        })
    }
}

pub fn validate(path: &Path, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let file = input::regular_no_follow(path)?;
    let report = thread::scope(|scope| reader::Reader::new(scope).read(file, "report"))?;
    output::write_json_named(
        &report,
        output,
        output::MAX_SURVEY_JSON_BYTES,
        "report JSON",
    )?;
    Ok(())
}

#[cfg(feature = "playbook")]
pub fn run(sensors: &[String], output: &mut impl Write) -> Result<bool, Box<dyn Error>> {
    execute(
        &AggregateOptions {
            sensors: sensors.to_vec(),
            ..Default::default()
        },
        output,
    )
}

pub fn execute(
    options: &AggregateOptions,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let sources = sources(&options.sensors)?;
    let windows::Metadata {
        mut windows,
        account_duplicates,
    } = windows::read(options.windows.as_deref())?;
    if options.windows.is_some()
        && (windows.len() != sources.len()
            || sources
                .iter()
                .any(|(label, _)| !windows.contains_key(*label)))
    {
        return Err("time windows must match sensor labels".into());
    }
    let mut files = BTreeSet::new();
    let mut sensors = Vec::with_capacity(sources.len());
    let mut totals = Counts::default();
    thread::scope(|scope| -> Result<(), Box<dyn Error>> {
        let mut reader = reader::Reader::new(scope);
        for (label, path) in sources {
            let file = input::regular(path)
                .map_err(|_| format!("cannot open sensor report for {label}"))?;
            // Compare the opened file identity on Linux to catch hard links and aliases
            #[cfg(target_os = "linux")]
            let identity = {
                let stat = rustix::fs::fstat(&file)?;
                (stat.st_dev, stat.st_ino)
            };
            #[cfg(not(target_os = "linux"))]
            let identity = path.canonicalize()?;
            if !files.insert(identity) {
                return Err("duplicate sensor report file".into());
            }
            // Parser diagnostics may quote untrusted strings from the report
            let mut sensor = reader
                .read(file, label)
                .map_err(|_| format!("invalid or oversized sensor report for {label}"))?;
            sensor.declared_window = windows.remove(label);
            if let Some(window) = &sensor.declared_window {
                sensor.digest_verified = window.verify(&sensor.sha256)?;
            }
            totals.add(&sensor.counts)?;
            sensors.push(sensor);
        }
        Ok(())
    })?;
    let aggregate = Aggregate {
        schema_version: 1,
        analysis_complete: sensors.iter().all(|sensor| sensor.analysis_complete),
        count_semantics: "sum_of_sensor_observations",
        totals,
        sensors: &sensors,
        pairs: windows::pairs(&sensors),
        history: account_duplicates
            .map(|account| history::summarize(&sensors, account))
            .transpose()?,
    };
    match options.format {
        AggregateFormat::Json => {
            output::write_json_named(
                &aggregate,
                output,
                output::MAX_SURVEY_JSON_BYTES,
                "aggregate JSON",
            )?;
        }
        AggregateFormat::Html => render::html(&aggregate, output)?,
        AggregateFormat::Csv => render::csv(&aggregate, output)?,
    }
    Ok(aggregate.analysis_complete)
}

fn sources(sensors: &[String]) -> Result<Vec<(&str, &Path)>, Box<dyn Error>> {
    if !(2..=16).contains(&sensors.len()) {
        return Err("aggregate requires 2 to 16 sensors".into());
    }
    // Validate every mapping before opening any files
    let mut labels = BTreeSet::new();
    let mut sources = Vec::with_capacity(sensors.len());
    for sensor in sensors {
        let (label, path) = sensor
            .split_once('=')
            .ok_or("expected --sensor LABEL=FILE")?;
        if !valid_source_label(label) || path.is_empty() || path == "-" {
            return Err("invalid --sensor LABEL=FILE".into());
        }
        if !labels.insert(label) {
            return Err("duplicate sensor label".into());
        }
        sources.push((label, Path::new(path)));
    }
    Ok(sources)
}
