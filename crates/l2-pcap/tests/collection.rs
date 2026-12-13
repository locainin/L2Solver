pub mod common;

use common::pcapng::{
    BE, LE, TestResult, concat, drain_summary, first_frame, section_header_with_options,
};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId,
    TimestampResolution, TimestampSource,
};
use l2_pcap::{
    CollectionGoal, CollectionReport, CollectionStopReason, Error, InterfaceConfig, PcapNgReader,
    PcapNgWriter, WriterError,
};
use std::{
    fs::{self, File, OpenOptions},
    io::Cursor,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct RemoveFile(PathBuf);

impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn append_output() -> TestResult<(RemoveFile, File)> {
    loop {
        let seq = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "l2-pcap-append-report-{}-{seq}.pcapng",
            std::process::id()
        ));
        match OpenOptions::new().append(true).create_new(true).open(&path) {
            Ok(file) => return Ok((RemoveFile(path), file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
}

const fn report(
    stop: CollectionStopReason,
    packets: u32,
    cap_drop: u32,
    if_drop: u32,
    complete: bool,
) -> CollectionReport {
    CollectionReport::new(
        stop,
        CollectionGoal::Packets,
        packets,
        cap_drop,
        if_drop,
        complete,
    )
}

#[test]
fn finalizing_collection_existing_sink_prefix() -> TestResult {
    let pending = report(CollectionStopReason::Unavailable, 0, 0, 0, false);
    let complete = report(CollectionStopReason::PacketLimit, 2, 0, 0, true);
    let mut sink = Cursor::new(vec![0xaa; 37]);
    sink.set_position(37);
    let mut writer = PcapNgWriter::new_with_collection_report(sink, 1_048_576, pending)?;
    let source = InterfaceId {
        section: 0,
        index: 0,
    };
    writer.add_interface(
        source,
        InterfaceConfig::new(
            65_535,
            TimestampResolution::MICROSECOND,
            0,
            FcsStatus::Unknown,
        )?,
    )?;
    let ts = CaptureTimestamp::new(
        12,
        TimestampResolution::MICROSECOND,
        0,
        TimestampSource::Unknown,
    );
    let packet = CapturedFrame::new(
        vec![1, 2],
        CaptureMetadata::new(
            source,
            2,
            None,
            Some(ts),
            Direction::Unknown,
            None,
            FcsStatus::Unknown,
        ),
    )?;
    writer.write_frame(&packet)?;
    let before = writer.bytes_written();
    writer.update_collection_report(complete)?;
    assert_eq!(writer.bytes_written(), before);
    writer.write_frame(&packet)?;
    writer.finish()?;

    let bytes = writer.into_inner().into_inner();
    assert_eq!(bytes.get(..37), Some([0xaa; 37].as_slice()));
    let mut reader = PcapNgReader::new(Cursor::new(bytes.get(37..).ok_or("missing section")?))?;
    assert_eq!(first_frame(&mut reader)?.bytes(), [1, 2]);
    assert_eq!(first_frame(&mut reader)?.bytes(), [1, 2]);
    assert!(reader.next_packet()?.is_none());
    assert_eq!(reader.collection_summary().incomplete_sections, 0);
    Ok(())
}

#[test]
fn collection_update_sink_terminates_writer() -> TestResult {
    let pending = report(CollectionStopReason::Unavailable, 0, 0, 0, false);
    let complete = report(CollectionStopReason::PacketLimit, 10, 0, 0, true);
    let output_limit =
        PcapNgWriter::new_with_collection_report(Vec::new(), 1_048_576, pending)?.bytes_written();
    let (cleanup, output) = append_output()?;
    let mut writer = PcapNgWriter::new_with_collection_report(output, output_limit, pending)?;

    assert!(matches!(
        writer.update_collection_report(complete),
        Err(WriterError::Io(_))
    ));
    assert_eq!(writer.bytes_written(), output_limit);
    assert!(matches!(writer.finish(), Err(WriterError::Terminated)));
    assert!(writer.into_inner().metadata()?.len() > output_limit);

    let mut reader = PcapNgReader::new(File::open(&cleanup.0)?)?;
    assert!(reader.next_packet()?.is_none());
    assert_eq!(
        (
            reader.collection_summary().sections,
            reader.collection_summary().incomplete_sections
        ),
        (2, 1)
    );
    Ok(())
}

#[test]
fn collection_round_fixed_header_length() -> TestResult {
    let reports = [
        report(CollectionStopReason::Unavailable, 0, 0, 0, false),
        report(CollectionStopReason::PacketLimit, 10, 0, 0, true),
        report(CollectionStopReason::Deadline, u32::MAX, 4, 7, false),
    ];
    let mut lengths = Vec::new();
    for item in reports {
        let mut writer = PcapNgWriter::new_with_collection_report(Vec::new(), 1_048_576, item)?;
        writer.finish()?;
        let bytes = writer.into_inner();
        lengths.push(bytes.len());
        let quality = drain_summary(bytes)?;
        assert_eq!(
            (quality.reported_sections, quality.authority().as_str()),
            (1, "source_declared")
        );
        assert_eq!(
            quality.incomplete_sections,
            u64::from(!item.supports_complete_collection())
        );
        assert_eq!(
            (quality.capture_dropped, quality.interface_dropped),
            (
                u64::from(item.capture_dropped()),
                u64::from(item.interface_dropped())
            )
        );
    }
    assert!(lengths.windows(2).all(|pair| pair.first() == pair.get(1)));
    Ok(())
}

#[test]
fn later_complete_and_authority_counters() -> TestResult {
    let multi = concat(&[
        section_header_with_options(
            BE,
            -1,
            &[(
                1,
                b"l2solver:collection:v1:1:1:0000000010:0000000000:0000000000:0",
            )],
        ),
        section_header_with_options(
            LE,
            -1,
            &[(
                1,
                b"l2solver:collection:v1:2:2:0000000020:0000000000:0000000000:1",
            )],
        ),
    ]);
    let quality = drain_summary(multi)?;
    assert_eq!(
        (quality.reported_sections, quality.incomplete_sections),
        (2, 1)
    );

    let absent = drain_summary(section_header_with_options(LE, -1, &[]))?;
    assert_eq!(absent.authority().as_str(), "absent");

    let declared = drain_summary(section_header_with_options(
        LE,
        -1,
        &[(
            1,
            b"l2solver:collection:v1:2:2:0000000001:0000000003:0000000004:1",
        )],
    ))?;
    assert_eq!(declared.authority().as_str(), "source_declared");
    assert_eq!(
        (
            declared.capture_dropped,
            declared.interface_dropped,
            declared.incomplete_sections
        ),
        (3, 4, 1)
    );
    Ok(())
}

#[test]
fn malformed_duplicate_never_complete_evidence() {
    for (text, repeated) in [
        (
            "l2solver:collection:v1:1:1:10:0000000000:0000000000:1",
            false,
        ),
        (
            "l2solver:collection:v1:1:1:0000000010:0000000000:0000000000:2",
            false,
        ),
        (
            "l2solver:collection:v1:1:1:0000000010:0000000000:0000000000:1",
            true,
        ),
    ] {
        let mut comments = vec![(1, text.as_bytes())];
        if repeated {
            comments.push((1, text.as_bytes()));
        }
        let bytes = section_header_with_options(LE, -1, &comments);
        assert!(matches!(
            PcapNgReader::new(Cursor::new(bytes)),
            Err(Error::InvalidCollectionReport)
        ));
    }
}
