//! Only decoder-defined field names, scalar numbers and closed strings reach CSV
use super::{Fields, Report};
use std::io::{self, Write};

fn value(fields: &Fields, name: &str) -> String {
    fields
        .get(name)
        .map(|v| {
            v.as_str().map_or_else(
                || v.to_string(),
                |s| format!("\"{}\"", s.replace('"', "\"\"")),
            )
        })
        .unwrap_or_default()
}

pub(super) fn write(report: &Report<'_>, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "record,field,value,comparison,change,offset,length")?;
    for packet in std::iter::once(report.packet).chain(report.additional.iter().copied()) {
        let comparison = report.compare;
        let changes = if packet.index == report.packet.index {
            report.changes.as_ref()
        } else {
            report.additional_changes.get(&packet.index)
        };
        let names: Vec<_> = changes.map_or_else(
            || packet.fields.keys().copied().collect(),
            |map| map.keys().copied().collect(),
        );
        for name in names {
            let left = value(&packet.fields, name);
            let right = comparison
                .map(|p| value(&p.fields, name))
                .unwrap_or_default();
            let change = changes
                .and_then(|map| map.get(name))
                .copied()
                .unwrap_or_default();
            write!(out, "{},{name},{left},{right},{change},", packet.index)?;
            if let Some(span) = packet.ranges.get(name) {
                writeln!(out, "{},{}", span.offset, span.length)?;
            } else {
                writeln!(out, ",")?;
            }
        }
    }
    Ok(())
}
