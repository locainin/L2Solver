//! Offline TCP byte-range scan and report emission

use super::{model::CaptureTcpReport, render, selection::Selection};
use crate::{
    arguments::{CaptureTcpOptions, OutputFormat},
    input, output,
};
use l2_pcap::CaptureSource;
use std::{error::Error, io::Write};

const MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;

/// Scan to clean EOF before publishing a bounded range report
///
/// # Errors
/// Returns capture, selection, source-range, or output errors
pub fn run(options: &CaptureTcpOptions, output: &mut impl Write) -> Result<bool, Box<dyn Error>> {
    let report = collect(options)?;
    output::write_bounded(output, MAX_REPORT_BYTES, "TCP range report", |bounded| {
        match options.format {
            OutputFormat::Json => output::write_json_line(&report, bounded)?,
            OutputFormat::Text => render::text(&report, bounded)?,
            OutputFormat::Html => return Err("TCP range format must be text or json".into()),
        }
        Ok(())
    })?;
    Ok(report.complete)
}

fn collect(options: &CaptureTcpOptions) -> Result<CaptureTcpReport, Box<dyn Error>> {
    let mut capture = CaptureSource::new(input::capture(&options.capture)?)
        .map_err(|error| input::capture_error(&options.capture, error))?;
    let mut packet_index = 0_u32;
    let mut selection = None;
    while let Some(packet) = capture
        .next_packet()
        .map_err(|error| input::capture_error(&options.capture, error))?
    {
        packet_index = packet_index
            .checked_add(1)
            .ok_or("capture exceeds the supported packet index range")?;
        if packet_index < options.packet
            || options.last_packet.is_some_and(|last| packet_index > last)
        {
            continue;
        }
        if packet_index == options.packet {
            selection = Some(Selection::new(&packet, options)?);
        }
        if let Some(selection) = &mut selection {
            selection.observe(&packet, packet_index)?;
        }
    }
    // Even an explicit end record cannot hide malformed capture framing after it
    if options.last_packet.is_some_and(|last| last > packet_index) {
        return Err("capture does not contain the selected last packet".into());
    }
    let selection =
        selection.ok_or_else(|| format!("capture does not contain packet {}", options.packet))?;
    Ok(selection.finish(
        options.packet,
        options.last_packet.unwrap_or(packet_index),
        packet_index,
    ))
}
