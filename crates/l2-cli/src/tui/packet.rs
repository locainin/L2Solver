//! Bounded projections for offline inspection. Never retain raw frames or decoder diagnostics

use super::{FingerprintStatus, details::Details, report};
use l2_io::CapturedFrame;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const LIMIT: usize = 4096;

#[derive(Clone)]
pub(super) struct Packet {
    pub number: u64,
    pub name: &'static str,
    pub quality: &'static str,
    pub size: usize,
    pub original: u32,
    pub link: &'static str,
    pub summary: Option<String>,
    pub malformed: bool,
    scalars: Vec<(&'static str, u64)>,
    payload: Option<usize>,
    field: Option<(usize, Option<u16>)>,
}

impl Packet {
    pub(super) fn project(
        number: u64,
        frame: &CapturedFrame,
        name: &'static str,
        status: FingerprintStatus,
        assessment: Option<&report::Assessment<'_>>,
    ) -> Self {
        let link = frame.metadata().link_type();
        let network = assessment.and_then(|a| a.network.as_ref());
        let payload = network.map(l2_discovery::link::NetworkEnvelope::payload_offset);
        // Only well-known Ethernet selectors are safe to reconstruct. Even unknown
        // type fields may contain arbitrary bytes, and cooked layouts differ
        let field = network.filter(|n| n.ethernet().is_some()).map(|n| {
            let code = n.protocol();
            (
                n.payload_offset() - 2,
                matches!(code, 0x0800 | 0x0806 | 0x86dd | 0x88cc | 0x888e).then_some(code),
            )
        });
        let mut details = Details::default();
        if let Some(a) = assessment {
            details.include(a);
        }
        let quality = match status {
            _ if frame.is_truncated() => "truncated",
            FingerprintStatus::Observed => "ok",
            FingerprintStatus::Malformed => "invalid",
            FingerprintStatus::Truncated => "truncated",
            FingerprintStatus::Unsupported => "unresolved",
        };
        Self {
            number,
            name,
            quality,
            size: frame.captured_len(),
            original: frame.metadata().original_len(),
            link: link.name(),
            summary: details.summary(),
            malformed: status == FingerprintStatus::Malformed,
            scalars: l2_codecs::review::fields(link, frame.bytes())
                .into_iter()
                .collect(),
            payload,
            field,
        }
    }

    pub(super) fn tree(&self) -> Vec<(Option<usize>, String)> {
        let mut nodes = vec![(
            Some(0),
            format!("{}  {}/{} B", self.link, self.size, self.original),
        )];
        if let Some((offset, value)) = self.field {
            // One node covers the entire tag stack, including nested VLANs
            if offset > 12 {
                nodes.push((
                    Some(12),
                    format!("  VLAN × {} (IDs masked)", (offset - 12) / 4),
                ));
            }
            nodes.push((
                Some(offset),
                value.map_or_else(
                    || "  Type/length masked".into(),
                    |code| format!("  EtherType 0x{code:04x}"),
                ),
            ));
        }
        nodes.push((
            self.payload,
            format!(
                "  {}  {}  {}",
                self.name,
                self.quality,
                self.summary.as_deref().unwrap_or("")
            ),
        ));
        // Derived scalars need not correspond to a single byte range
        nodes.extend(
            self.scalars
                .iter()
                .map(|(key, value)| (None, format!("  {key} = {value}"))),
        );
        nodes
    }

    pub(super) fn hex(&self, start: usize) -> String {
        use std::fmt::Write;
        let mut line = format!("{start:04x} ");
        for offset in start..self.size.min(start + 12) {
            let byte = self
                .field
                .and_then(|(at, value)| value?.to_be_bytes().get(offset.checked_sub(at)?).copied());
            if let Some(value) = byte {
                let _ = write!(line, " {value:02x}");
            } else {
                line.push_str(" **");
            }
        }
        line
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Page {
    #[default]
    Overview,
    Packets,
    Timeline,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, Debug)]
pub(super) enum Filter {
    #[default]
    All,
    Review,
    Marked,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, Debug)]
pub(super) enum Sort {
    #[default]
    Number,
    Size,
    Protocol,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub label: String,
    pub page: Page,
    pub notes: BTreeMap<u64, String>,
    pub query: String,
    pub filter: Filter,
    pub sort: Sort,
    pub selected: u64,
    #[serde(skip)]
    pub node: usize,
}

impl Review {
    pub(super) fn visible<'a>(&self, packets: &'a [Packet]) -> Vec<&'a Packet> {
        let query = self.query.to_ascii_lowercase();
        let mut rows = packets
            .iter()
            .filter(|p| {
                let note = self.notes.get(&p.number);
                let include = match self.filter {
                    Filter::All => true,
                    Filter::Review => p.quality != "ok",
                    Filter::Marked => note.is_some(),
                };
                include
                    && (query.is_empty()
                        || [
                            p.name,
                            p.quality,
                            p.link,
                            note.map_or("", String::as_str),
                            p.summary.as_deref().unwrap_or(""),
                        ]
                        .iter()
                        .any(|s| s.to_ascii_lowercase().contains(&query))
                        || format!("#{}", p.number).contains(&query))
            })
            .collect::<Vec<_>>();
        match self.sort {
            Sort::Number => {}
            Sort::Size => rows.sort_by_key(|p| std::cmp::Reverse(p.size)),
            Sort::Protocol => rows.sort_by_key(|p| p.name),
        }
        rows
    }

    pub(super) fn position(&self, rows: &[&Packet]) -> usize {
        rows.iter()
            .position(|p| p.number == self.selected)
            .unwrap_or_default()
    }
}
