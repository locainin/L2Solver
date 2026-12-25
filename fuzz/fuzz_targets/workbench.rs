#![no_main]

use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_workbench::{
    application,
    measurement::{
        Clock, MessageSample, TimedSample, evaluate_constant_prefix, evaluate_length_fields,
        measure_bytes, measure_timing,
    },
    reconstruction::{Limits, Reconstructor},
};
use l2solver_fuzz::support::byte_at;
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/l2-workbench/tests/protocol/assembly_plan_fuzz.rs"]
mod assembly_plan_fuzz;
#[path = "workbench/derivations.rs"]
mod derivations;
#[path = "workbench/evidence.rs"]
mod evidence;
#[path = "workbench/extensions.rs"]
mod extensions;
#[path = "workbench/observation.rs"]
mod observation;
#[path = "workbench/reconstruction.rs"]
mod reconstruction;
#[path = "workbench/recovery.rs"]
mod recovery;
#[path = "workbench/stream_messages.rs"]
mod stream_messages;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;
const MAX_RECONSTRUCTION_PAYLOAD_BYTES: usize = 1_024;

fuzz_target!(|data: &[u8]| {
    let input = bounded_input(data);
    exercise_application(input);
    exercise_measurements(input);
    derivations::exercise(input);
    evidence::exercise(input);
    exercise_reconstruction(input);
    extensions::exercise(input);
    observation::exercise(input);
    let assembly_plan_result = assembly_plan_fuzz::exercise(input);
    assert!(
        assembly_plan_result.is_ok(),
        "bounded assembly-plan property failed for input {input:?}: {assembly_plan_result:?}"
    );
    recovery::exercise(input);
    stream_messages::exercise(input);
});

fn bounded_input(data: &[u8]) -> &[u8] {
    // Keep parsers, recipes, and evidence work below their per-call ceilings
    let end = data.len().min(MAX_FUZZ_INPUT_BYTES);
    data.get(..end).unwrap_or_default()
}

fn exercise_application(input: &[u8]) {
    let report = application::inspect(
        input,
        input.first().is_some_and(|byte| byte & 1 != 0),
        input.last().is_some_and(|byte| byte & 1 != 0),
    );

    assert!(
        report
            .dns_tcp
            .unparsed
            .iter()
            .all(|range| range.slice(input).is_some())
    );
    assert!(
        report
            .dns_tcp
            .findings
            .iter()
            .all(|frame| frame.frame_range.slice(input).is_some())
    );
    assert!(
        report
            .dns_tcp
            .budget_omissions
            .iter()
            .all(|omission| omission.range.slice(input).is_some())
    );
    assert!(
        report
            .http
            .unparsed
            .iter()
            .all(|range| range.slice(input).is_some())
    );
    assert!(
        report
            .http
            .findings
            .iter()
            .all(|message| message.range.slice(input).is_some())
    );
    assert!(
        report
            .http
            .budget_omissions
            .iter()
            .all(|omission| omission.range.slice(input).is_some())
    );
    assert!(
        report
            .ftp
            .unparsed
            .iter()
            .all(|range| range.slice(input).is_some())
    );
    assert!(
        report
            .ftp
            .findings
            .iter()
            .all(|item| item.range.slice(input).is_some())
    );
    assert!(
        report
            .ftp
            .budget_omissions
            .iter()
            .all(|omission| omission.range.slice(input).is_some())
    );
}

fn exercise_measurements(input: &[u8]) {
    let half = input.len() / 2;
    let three_quarters = input.len().saturating_mul(3) / 4;
    let Some(first_half) = input.get(..half) else {
        return;
    };
    let _profile = measure_bytes(&[input, first_half]);

    let samples = [
        MessageSample::new(1, input),
        MessageSample::new(2, first_half),
        MessageSample::new(3, input.get(..three_quarters).unwrap_or_default()),
        MessageSample::new(4, input.get(..input.len() / 4).unwrap_or_default()),
    ];
    let _length_candidates = evaluate_length_fields(&samples);
    let _prefix_candidates = evaluate_constant_prefix(&samples, input.len().min(16));

    let Ok(clock) = Clock::new("fuzz-clock", "fuzz-scope", 10, 0, 0) else {
        return;
    };
    let samples = [
        TimedSample {
            packet: 1,
            clock: clock.clone(),
            ticks: input.first().map(|byte| u64::from(*byte)),
        },
        TimedSample {
            packet: 2,
            clock,
            ticks: input.last().map(|byte| u64::from(*byte)),
        },
    ];
    let _timing = measure_timing(&samples);
}

fn exercise_reconstruction(input: &[u8]) {
    // Use paired fragments and TCP records with generated metadata and bounded payloads
    let bounded = input
        .split_at(input.len().min(MAX_RECONSTRUCTION_PAYLOAD_BYTES))
        .0;
    let payload = if bounded.is_empty() { &[0] } else { bounded };
    let frames = generated_frames(input, payload)
        .unwrap_or_else(|| panic!("valid reconstruction fixture was rejected"));
    let report = reconstruct_frames(&frames)
        .unwrap_or_else(|_| panic!("generated bounded frames exceeded reconstruction limits"));
    reconstruction::check_report(&report, &frames, payload);
    recovery::exercise_reconstructed_framing(&report);
}

fn generated_frames(input: &[u8], payload: &[u8]) -> Option<[CapturedFrame; 4]> {
    let interface = u32::from(byte_at(input, 10));
    let [first_fragment, last_fragment] = udp_fragments(input, interface, payload)?;
    let sequence = u32::from_be_bytes([
        byte_at(input, 0),
        byte_at(input, 1),
        byte_at(input, 2),
        byte_at(input, 3),
    ]);
    let syn = tcp_frame(input, interface, sequence, 0x02, &[])?;
    let tcp_payload = tcp_frame(input, interface, sequence.wrapping_add(1), 0x10, payload)?;
    Some([first_fragment, last_fragment, syn, tcp_payload])
}

fn reconstruct_frames(
    frames: &[CapturedFrame; 4],
) -> Result<
    l2_workbench::reconstruction::ReconstructionReport,
    l2_workbench::reconstruction::ReconstructionError,
> {
    let mut reconstructor = Reconstructor::with_limits(Limits {
        frames: 4,
        bytes: 8_192,
        units: 8,
        range_bytes: 65_536,
        sessions: 4,
        datagrams: 4,
        range_observations: 8,
        range_retained_bytes: 8_192,
    })?;

    for (packet, frame) in (1_u32..).zip(frames.iter()) {
        reconstructor.observe(packet, frame)?;
    }
    reconstructor.finish()
}

fn udp_fragments(input: &[u8], interface: u32, payload: &[u8]) -> Option<[CapturedFrame; 2]> {
    let udp_length = u16::try_from(8_usize.checked_add(payload.len())?).ok()?;
    let mut header = Vec::with_capacity(8);
    header.extend_from_slice(&[
        byte_at(input, 0),
        byte_at(input, 1),
        byte_at(input, 2),
        byte_at(input, 3),
    ]);
    header.extend_from_slice(&udp_length.to_be_bytes());
    header.extend_from_slice(&[0, 0]);

    let first = ipv4_frame(input, interface, 17, 0x2000, &header)?;
    let last = ipv4_frame(input, interface, 17, 1, payload)?;
    Some([first, last])
}

fn tcp_frame(
    input: &[u8],
    interface: u32,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Option<CapturedFrame> {
    let mut header = Vec::with_capacity(20 + payload.len());
    header.extend_from_slice(&[
        byte_at(input, 0),
        byte_at(input, 1),
        byte_at(input, 2),
        byte_at(input, 3),
    ]);
    header.extend_from_slice(&sequence.to_be_bytes());
    header.extend_from_slice(&0_u32.to_be_bytes());
    header.extend_from_slice(&[0x50, flags, 0x10, 0, 0, 0, 0, 0]);
    header.extend_from_slice(payload);
    ipv4_frame(input, interface, 6, 0, &header)
}

fn ipv4_frame(
    input: &[u8],
    interface: u32,
    protocol: u8,
    fragment: u16,
    payload: &[u8],
) -> Option<CapturedFrame> {
    let total_length = u16::try_from(20_usize.checked_add(payload.len())?).ok()?;
    let mut bytes = Vec::with_capacity(14 + usize::from(total_length));
    bytes.extend_from_slice(&[0; 12]);
    bytes.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    bytes.extend_from_slice(&total_length.to_be_bytes());
    bytes.extend_from_slice(&[byte_at(input, 8), byte_at(input, 9)]);
    bytes.extend_from_slice(&fragment.to_be_bytes());
    bytes.extend_from_slice(&[64, protocol, 0, 0]);
    bytes.extend_from_slice(&[
        byte_at(input, 12),
        byte_at(input, 13),
        byte_at(input, 14),
        byte_at(input, 15),
        byte_at(input, 16),
        byte_at(input, 17),
        byte_at(input, 18),
        byte_at(input, 19),
    ]);
    bytes.extend_from_slice(payload);

    let captured_length = u32::try_from(bytes.len()).ok()?;
    CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: interface,
            },
            captured_length,
        ),
    )
    .ok()
}
