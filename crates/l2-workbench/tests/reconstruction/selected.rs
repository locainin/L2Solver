use super::support::tcp;
use crate::{TestResult, first_stream};
use l2_workbench::reconstruction::{InputSelection, Reconstructor};

const SOURCE_ID: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn sparse_selected_packet_numbers_provenance() -> TestResult {
    let mut rec = Reconstructor::new();
    for (num, seq, flags, body) in [
        (4, 100, 0x02, b"".as_slice()),
        (19, 101, 0x10, b"data"),
        (31, 105, 0x11, b""),
    ] {
        rec.observe_selected(num, &tcp(false, seq, flags, body)?)?;
    }
    let report = rec.finish()?;
    let stream = first_stream(&report)?;
    assert_eq!(
        (report.frames, report.input_selection, report.complete),
        (3, Some(InputSelection::SelectedRecords), true)
    );
    assert_eq!(stream.packets, [4, 19, 31]);
    assert_eq!(
        stream
            .origins
            .iter()
            .find(|o| o.length != 0)
            .map(|o| o.packet),
        Some(19)
    );
    assert_eq!(
        stream.runs().first().map(|r| r.bytes),
        Some(b"data".as_slice())
    );
    Ok(())
}

#[test]
fn selected_zero_decreasing_packet_numbers() -> TestResult {
    let pkt = tcp(false, 100, 0x02, b"")?;
    let mut rec = Reconstructor::new();
    assert!(rec.observe_selected(0, &pkt).is_err());
    rec.observe_selected(7, &pkt)?;
    assert!(rec.observe_selected(7, &pkt).is_err() && rec.observe_selected(6, &pkt).is_err());
    rec.observe_selected(11, &pkt)?;
    let report = rec.finish()?;
    assert_eq!(
        (report.frames, first_stream(&report)?.packets.as_slice()),
        (2, [7, 11].as_slice())
    );
    Ok(())
}

#[test]
fn consecutive_selected_apis_cannot_mixed() -> TestResult {
    let pkt = tcp(false, 100, 0x02, b"")?;
    let mut consecutive = Reconstructor::new();
    consecutive.observe(1, &pkt)?;
    assert!(consecutive.observe_selected(2, &pkt).is_err());
    consecutive.observe(2, &pkt)?;
    assert_eq!(consecutive.finish()?.frames, 2);

    let mut selected = Reconstructor::new();
    selected.observe_selected(7, &pkt)?;
    assert!(selected.observe(8, &pkt).is_err());
    selected.observe_selected(8, &pkt)?;
    let report = selected.finish()?;
    assert_eq!(
        (report.frames, report.input_selection),
        (2, Some(InputSelection::SelectedRecords))
    );
    Ok(())
}

#[test]
fn source_binding_checks_id_and_count() -> TestResult {
    assert!(
        Reconstructor::new()
            .finish_for_source("not-a-source-id", 0)
            .is_err()
    );
    let pkt = tcp(false, 100, 0x02, b"")?;
    let mut beyond = Reconstructor::new();
    beyond.observe(1, &pkt)?;
    assert!(beyond.finish_for_source(SOURCE_ID, 0).is_err());

    let mut valid = Reconstructor::new();
    valid.observe(1, &pkt)?;
    let report = valid.finish_for_source(SOURCE_ID, 1)?;
    assert_eq!(
        (report.source_id.as_deref(), report.source_records),
        (Some(SOURCE_ID), Some(1))
    );
    Ok(())
}
