use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId,
    LinuxInterfaceIdentity, TimestampResolution, TimestampSource, VlanAuxData,
};
use l2_pcap::{
    InterfaceConfig, MAX_EVIDENCE_OUTPUT_BYTES, PcapNgReader, PcapNgWriter, WriterError,
};
use std::io::{self, Cursor, Write};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAX: u64 = MAX_EVIDENCE_OUTPUT_BYTES;
const SRC: InterfaceId = InterfaceId {
    section: 7,
    index: 3,
};
const US: TimestampResolution = TimestampResolution::MICROSECOND;
const UNK_D: Direction = Direction::Unknown;
const UNK_F: FcsStatus = FcsStatus::Unknown;

fn cfg(fcs: FcsStatus) -> TestResult<InterfaceConfig> {
    Ok(InterfaceConfig::new(65_535, US, -2, fcs)?)
}

fn pkt_at(
    iface: InterfaceId,
    bytes: &[u8],
    res: TimestampResolution,
    off: i64,
    dir: Direction,
    fcs: FcsStatus,
    vlan: Option<VlanAuxData>,
) -> TestResult<CapturedFrame> {
    let ts = CaptureTimestamp::new(0x0102_0304_0506_0708, res, off, TimestampSource::Unknown);
    let len = u32::try_from(bytes.len())?;
    let meta = CaptureMetadata::new(iface, len, None, Some(ts), dir, vlan, fcs);
    Ok(CapturedFrame::new(bytes.to_vec(), meta)?)
}

fn pkt(bytes: &[u8], dir: Direction, fcs: FcsStatus) -> TestResult<CapturedFrame> {
    pkt_at(SRC, bytes, US, -2, dir, fcs, None)
}

fn vec_writer(limit: u64) -> Result<PcapNgWriter<Vec<u8>>, WriterError> {
    PcapNgWriter::new(Vec::new(), limit)
}

fn decode_only(bytes: Vec<u8>) -> TestResult<CapturedFrame> {
    let mut r = PcapNgReader::new(Cursor::new(bytes))?;
    let f = r.next_packet()?.ok_or("missing packet")?;
    assert_eq!(r.next_packet()?, None);
    Ok(f)
}

#[test]
fn emits_little_endian_section_header() -> TestResult {
    let mut w = vec_writer(MAX)?;
    w.finish()?;
    assert!(matches!(
        w.add_interface(SRC, cfg(UNK_F)?),
        Err(WriterError::Finished)
    ));
    assert_eq!(
        w.into_inner(),
        [
            0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00, 0x4d, 0x3c, 0x2b, 0x1a, 0x01, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1c, 0x00, 0x00, 0x00,
        ]
    );
    Ok(())
}

#[test]
fn round_trip_preserves_packet_metadata() -> TestResult {
    let fcs = FcsStatus::present(4)?;
    let mut w = vec_writer(MAX)?;
    assert_eq!(w.add_interface(SRC, cfg(fcs)?)?, 0);
    assert_eq!(w.interface_count(), 1);
    w.write_frame(&pkt(&[1, 2, 3, 4, 5], Direction::Inbound, fcs)?)?;
    w.finish()?;
    w.finish()?;
    assert_eq!(w.packet_count(), 1);

    let f = decode_only(w.into_inner())?;
    let m = f.metadata();
    assert_eq!(f.bytes(), [1, 2, 3, 4, 5]);
    assert_eq!(m.original_len(), 5);
    assert_eq!(
        m.interface(),
        InterfaceId {
            section: 0,
            index: 0
        }
    );
    assert_eq!((m.direction(), m.fcs()), (Direction::Inbound, fcs));
    let ts = m.timestamp().ok_or("missing timestamp")?;
    assert_eq!(
        (ts.ticks(), ts.resolution(), ts.offset_seconds()),
        (0x0102_0304_0506_0708, US, -2)
    );
    Ok(())
}

#[test]
fn preflights_interface_and_rejects_invalid_packet() -> TestResult {
    let p = pkt(&[1], Direction::Inbound, UNK_F)?;
    let c = cfg(UNK_F)?;
    let mut w = vec_writer(MAX)?;
    let before = w.bytes_written();
    let prospective = w.preflight_interface_and_frame(SRC, c, &p)?;
    assert!(prospective > before);
    assert_eq!(
        (w.bytes_written(), w.interface_count(), w.packet_count()),
        (before, 0, 0)
    );
    assert_eq!(w.add_interface_and_write_frame(SRC, c, &p)?, 0);
    assert_eq!(
        (w.bytes_written(), w.interface_count(), w.packet_count()),
        (prospective, 1, 1)
    );

    // Verify zero-alloc preflight sizing matches actual output with Linux identity and FCS options
    let linux_id = LinuxInterfaceIdentity::new(10, 200_000, 30, 400_000, 7)?;
    let linux_cfg = cfg(FcsStatus::present(4)?)?.with_linux_interface(linux_id);
    let linux_pkt = CapturedFrame::new(
        vec![0xaa, 0xbb, 0xcc],
        pkt(
            &[0xaa, 0xbb, 0xcc],
            Direction::Outbound,
            FcsStatus::present(4)?,
        )?
        .metadata()
        .clone()
        .with_linux_interface(linux_id),
    )?;
    let mut linux_w = vec_writer(MAX)?;
    let expected_len = linux_w.preflight_interface_and_frame(SRC, linux_cfg, &linux_pkt)?;
    linux_w.add_interface_and_write_frame(SRC, linux_cfg, &linux_pkt)?;
    assert_eq!(linux_w.bytes_written(), expected_len);

    let bad = pkt(&[1], Direction::Outbound, FcsStatus::Absent)?;
    let w = vec_writer(MAX)?;
    let b = w.bytes_written();
    let res = w.preflight_interface_and_frame(SRC, cfg(FcsStatus::Absent)?, &bad);
    assert!(matches!(res, Err(WriterError::UnrepresentablePacketFlags)));
    assert_eq!(
        (w.bytes_written(), w.interface_count(), w.packet_count()),
        (b, 0, 0)
    );
    Ok(())
}

#[test]
fn preserves_fcs_and_zero_alignment() -> TestResult {
    let (p4, p2) = (FcsStatus::present(4)?, FcsStatus::present(2)?);
    let cases = [
        (FcsStatus::Absent, FcsStatus::Absent),
        (p4, UNK_F),
        (UNK_F, p4),
        (p4, p2),
    ];
    for (if_fcs, pkt_fcs) in cases {
        let mut w = vec_writer(MAX)?;
        w.add_interface_and_write_frame(SRC, cfg(if_fcs)?, &pkt(&[0xaa], UNK_D, pkt_fcs)?)?;
        w.finish()?;
        assert_eq!(decode_only(w.into_inner())?.metadata().fcs(), pkt_fcs);
    }

    let mut w = vec_writer(MAX)?;
    w.add_interface_and_write_frame(
        SRC,
        cfg(UNK_F)?,
        &pkt(&[0xaa, 0xbb, 0xcc], Direction::Inbound, UNK_F)?,
    )?;
    w.finish()?;
    // SHB is 28 bytes and this IDB is 44 bytes, so EPB packet data starts at byte 100
    assert_eq!(
        w.into_inner().get(100..104),
        Some([0xaa, 0xbb, 0xcc, 0].as_slice())
    );
    Ok(())
}

#[test]
fn enforces_output_quota_before_write() -> TestResult {
    let p = pkt(&[1, 2, 3], UNK_D, UNK_F)?;
    let c = cfg(UNK_F)?;
    let mut sizing = vec_writer(MAX)?;
    sizing.add_interface_and_write_frame(SRC, c, &p)?;
    sizing.finish()?;
    let exact = sizing.bytes_written();

    let mut ok = vec_writer(exact)?;
    ok.add_interface_and_write_frame(SRC, c, &p)?;
    ok.finish()?;
    assert_eq!(ok.bytes_written(), exact);

    let mut short = vec_writer(exact - 1)?;
    short.add_interface(SRC, c)?;
    let before = short.bytes_written();
    assert!(matches!(
        short.write_frame(&p),
        Err(WriterError::OutputLimitExceeded { .. })
    ));
    assert_eq!((short.bytes_written(), short.packet_count()), (before, 0));
    Ok(())
}

#[test]
fn rejects_mismatched_and_lossy_metadata() -> TestResult {
    let mut w = vec_writer(MAX)?;
    w.add_interface(SRC, cfg(FcsStatus::Absent)?)?;
    assert!(matches!(
        w.add_interface(SRC, cfg(UNK_F)?),
        Err(WriterError::DuplicateInterface { .. })
    ));

    let other = InterfaceId {
        section: 8,
        index: 4,
    };
    let unknown = pkt_at(other, &[0], US, -2, UNK_D, UNK_F, None)?;
    assert!(matches!(
        w.write_frame(&unknown),
        Err(WriterError::UnknownInterface { .. })
    ));

    let vlan = pkt_at(
        SRC,
        &[1],
        US,
        -2,
        UNK_D,
        FcsStatus::Absent,
        Some(VlanAuxData {
            tpid: 0x8100,
            tci: 10,
        }),
    )?;
    assert!(matches!(
        w.write_frame(&vlan),
        Err(WriterError::UnsupportedVlanMetadata)
    ));

    let dir_abs = pkt(&[1], Direction::Outbound, FcsStatus::Absent)?;
    assert!(matches!(
        w.write_frame(&dir_abs),
        Err(WriterError::UnrepresentablePacketFlags)
    ));

    let long_fcs = pkt(&[1], UNK_D, FcsStatus::present(16)?)?;
    assert!(matches!(
        w.write_frame(&long_fcs),
        Err(WriterError::UnrepresentablePacketFlags)
    ));

    let ts = CaptureTimestamp::new(1, US, -2, TimestampSource::Unknown);
    let meta = CaptureMetadata::new(SRC, 1, None, Some(ts), UNK_D, None, FcsStatus::Absent)
        .with_linux_interface(LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?);
    let linux = CapturedFrame::new(vec![1], meta)?;
    assert!(matches!(
        w.write_frame(&linux),
        Err(WriterError::LinuxInterfaceIdentityMismatch)
    ));
    assert_eq!(w.packet_count(), 0);
    Ok(())
}

#[test]
fn config_snaplen_and_timestamps() -> TestResult {
    // Standard snaplens above 65,535 (e.g. tcpdump's 262,144) round-trip matching PcapNgReader
    for snaplen in [65_536_u32, 262_144, u32::MAX] {
        let config = InterfaceConfig::new(snaplen, US, -2, UNK_F)?;
        assert_eq!(config.snaplen(), snaplen);
        let mut writer = vec_writer(MAX)?;
        writer.add_interface_and_write_frame(SRC, config, &pkt(&[1, 2, 3], UNK_D, UNK_F)?)?;
        writer.finish()?;
        let mut reader = PcapNgReader::new(Cursor::new(writer.into_inner()))?;
        assert_eq!(
            reader.next_packet()?.ok_or("missing packet")?.bytes(),
            [1, 2, 3]
        );
        assert_eq!(
            reader
                .interface_descriptions()
                .first()
                .ok_or("missing interface")?
                .snaplen,
            snaplen
        );
    }
    let (fcs, bin) = (FcsStatus::present(4)?, TimestampResolution::binary(10)?);
    let c = InterfaceConfig::new(64, bin, -7, fcs)?;
    assert_eq!(
        (c.link_type(), c.snaplen(), c.timestamp_offset_seconds()),
        (l2_capture::LinkType::Ethernet, 64, -7)
    );
    assert_eq!((c.timestamp_resolution(), c.fcs()), (bin, fcs));

    let mut w = vec_writer(MAX)?;
    w.add_interface(SRC, InterfaceConfig::new(1, US, -2, UNK_F)?)?;
    w.write_frame(&pkt(&[1], UNK_D, UNK_F)?)?;
    let res = w.write_frame(&pkt(&[1, 2], UNK_D, UNK_F)?);
    assert!(matches!(
        res,
        Err(WriterError::CapturedLengthExceedsSnaplen {
            captured: 2,
            snaplen: 1
        })
    ));

    let mut w = vec_writer(MAX)?;
    w.add_interface(SRC, InterfaceConfig::new(64, US, -1, UNK_F)?)?;
    assert!(matches!(
        w.write_frame(&pkt(&[1], UNK_D, UNK_F)?),
        Err(WriterError::TimestampConfigurationMismatch)
    ));

    let mut w = vec_writer(MAX)?;
    let bin_pkt = pkt_at(SRC, &[1], bin, 0, UNK_D, UNK_F, None)?;
    w.add_interface_and_write_frame(SRC, InterfaceConfig::new(64, bin, 0, UNK_F)?, &bin_pkt)?;
    w.finish()?;
    assert_eq!(
        decode_only(w.into_inner())?
            .metadata()
            .timestamp()
            .ok_or("missing ts")?
            .resolution(),
        bin
    );
    Ok(())
}

struct FailingWriter {
    bytes: Vec<u8>,
    remaining: usize,
}

impl Write for FailingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("injected write failure"));
        }
        let n = bytes.len().min(self.remaining);
        self.bytes.extend_from_slice(
            bytes
                .get(..n)
                .ok_or_else(|| io::Error::other("bad slice"))?,
        );
        self.remaining -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn fails_closed_on_partial_sink_and_every_boundary() -> TestResult {
    let (p, c) = (pkt(&[1], Direction::Inbound, UNK_F)?, cfg(UNK_F)?);
    let fail = |remaining| FailingWriter {
        bytes: Vec::new(),
        remaining,
    };

    let mut w = PcapNgWriter::new(fail(30), MAX)?;
    assert!(matches!(w.add_interface(SRC, c), Err(WriterError::Io(_))));
    assert_eq!(w.interface_count(), 0);
    assert!(matches!(
        w.add_interface(SRC, c),
        Err(WriterError::Terminated)
    ));

    let mut w = PcapNgWriter::new(fail(70), MAX)?;
    let hdr = w.bytes_written();
    assert!(matches!(
        w.add_interface_and_write_frame(SRC, c, &p),
        Err(WriterError::Io(_))
    ));
    assert_eq!(
        (w.bytes_written(), w.interface_count(), w.packet_count()),
        (hdr, 0, 0)
    );
    assert!(matches!(
        w.add_interface(SRC, c),
        Err(WriterError::Terminated)
    ));

    let mut complete = vec_writer(MAX)?;
    complete.add_interface_and_write_frame(SRC, c, &p)?;
    for boundary in 0..complete.into_inner().len() {
        let Ok(mut w) = PcapNgWriter::new(fail(boundary), MAX) else {
            // A failure inside the section header cannot expose a writer state
            assert!(boundary < 28, "constructor failed after byte {boundary}");
            continue;
        };
        assert!(boundary >= 28);
        assert!(matches!(
            w.add_interface_and_write_frame(SRC, c, &p),
            Err(WriterError::Io(_))
        ));
        assert_eq!(
            (w.interface_count(), w.packet_count(), w.bytes_written()),
            (0, 0, 28)
        );
        assert!(matches!(w.finish(), Err(WriterError::Terminated)));
    }
    Ok(())
}

#[test]
fn rejects_invalid_writer_limits_and_streams_past_spool_ceiling() -> TestResult {
    assert_eq!(MAX, l2_pcap::ABSOLUTE_MAX_INPUT_BYTES);
    assert!(matches!(
        vec_writer(27),
        Err(WriterError::OutputLimitTooSmall { .. })
    ));
    assert!(matches!(
        vec_writer(MAX + 1),
        Err(WriterError::OutputLimitTooLarge { .. })
    ));
    assert_eq!(
        WriterError::Finished.to_string(),
        "PCAPNG writer is already finished"
    );
    let io_err = WriterError::Io(io::Error::other("sink detail"));
    let src = std::error::Error::source(&io_err).map(ToString::to_string);
    assert_eq!(src.as_deref(), Some("sink detail"));
    assert!(std::error::Error::source(&WriterError::Finished).is_none());

    let p = pkt(&vec![0xaa; 65_535], UNK_D, UNK_F)?;
    let mut w = PcapNgWriter::new(io::sink(), 128 * 1024 * 1024)?;
    w.add_interface(SRC, cfg(UNK_F)?)?;
    for _ in 0..1_025 {
        w.write_frame(&p)?;
    }
    w.finish()?;
    assert!(w.bytes_written() > 64 * 1024 * 1024);
    assert_eq!(w.packet_count(), 1_025);
    Ok(())
}

#[test]
fn interface_survives_retry() -> TestResult {
    let identity = LinuxInterfaceIdentity::new(11, 12, 13, 14, 15)?;
    let mut writer = vec_writer(MAX)?;
    let config = cfg(UNK_F)?.with_linux_interface(identity);
    assert_eq!(config.linux_interface(), Some(identity));
    writer.add_interface(SRC, config)?;
    let before = writer.bytes_written();
    let frame = pkt(&[1, 2], UNK_D, UNK_F)?;
    assert!(matches!(
        writer.write_frame(&frame),
        Err(WriterError::LinuxInterfaceIdentityMismatch)
    ));
    assert_eq!((writer.bytes_written(), writer.packet_count()), (before, 0));
    let corrected = CapturedFrame::new(
        frame.bytes().to_vec(),
        frame.metadata().clone().with_linux_interface(identity),
    )?;
    writer.write_frame(&corrected)?;
    writer.finish()?;
    let saved = decode_only(writer.into_inner())?;
    assert_eq!(saved.metadata().linux_interface(), Some(identity));
    assert_eq!(saved.bytes(), [1, 2]);
    Ok(())
}

#[test]
fn buffer_reuse_clears_state() -> TestResult {
    let mut writer = vec_writer(MAX)?;
    writer.add_interface(SRC, cfg(UNK_F)?)?;
    let large = pkt(&vec![0xaa; 65_535], Direction::Inbound, UNK_F)?;
    writer.write_frame(&large)?;
    writer.write_frame(&pkt(&[7], UNK_D, UNK_F)?)?;
    writer.finish()?;
    let mut reader = PcapNgReader::new(Cursor::new(writer.into_inner()))?;
    let first = reader.next_packet()?.ok_or("missing first packet")?;
    assert_eq!(first.bytes(), large.bytes());
    assert_eq!(first.metadata().direction(), Direction::Inbound);
    let last = reader.next_packet()?.ok_or("missing last packet")?;
    assert_eq!(last.bytes(), [7]);
    assert_eq!(last.metadata().direction(), UNK_D);
    assert_eq!(reader.next_packet()?, None);
    Ok(())
}

#[test]
fn partial_write_counts() -> TestResult {
    let config = cfg(UNK_F)?;
    let packet = pkt(&[1], UNK_D, UNK_F)?;
    let mut complete = vec_writer(MAX)?;
    complete.add_interface_and_write_frame(SRC, config, &packet)?;
    let committed = complete.bytes_written();
    let mut writer = PcapNgWriter::new(
        FailingWriter {
            bytes: Vec::new(),
            remaining: usize::try_from(committed)? + 1,
        },
        MAX,
    )?;
    writer.add_interface(SRC, config)?;
    writer.write_frame(&packet)?;
    assert!(matches!(
        writer.write_frame(&packet),
        Err(WriterError::Io(_))
    ));
    assert_eq!(
        (
            writer.bytes_written(),
            writer.packet_count(),
            writer.interface_count()
        ),
        (committed, 1, 1)
    );
    assert!(matches!(
        writer.write_frame(&packet),
        Err(WriterError::Terminated)
    ));
    assert!(matches!(writer.finish(), Err(WriterError::Terminated)));
    assert_eq!(
        u64::try_from(writer.into_inner().bytes.len())?,
        committed + 1
    );
    Ok(())
}

#[test]
fn rejected_registration_isolated() -> TestResult {
    let mut writer = vec_writer(MAX)?;
    let config = cfg(UNK_F)?;
    let packet = pkt(&[42], UNK_D, UNK_F)?;
    let other = InterfaceId { section: 8, ..SRC };
    assert!(matches!(
        writer.add_interface_and_write_frame(other, config, &packet),
        Err(WriterError::UnknownInterface { source: SRC })
    ));
    for index in 0..63 {
        assert_eq!(
            writer.add_interface(InterfaceId { index, ..other }, config)?,
            index
        );
    }
    assert_eq!(writer.add_interface(SRC, config)?, 63);
    let committed = writer.bytes_written();
    assert!(matches!(
        writer.add_interface(InterfaceId { index: 63, ..other }, config),
        Err(WriterError::InterfaceLimitExceeded { limit: 64 })
    ));
    assert_eq!(
        (writer.interface_count(), writer.bytes_written()),
        (64, committed)
    );
    writer.write_frame(&packet)?;
    writer.finish()?;
    let saved = decode_only(writer.into_inner())?;
    assert_eq!(
        saved.metadata().interface(),
        InterfaceId {
            section: 0,
            index: 63
        }
    );
    assert_eq!(saved.bytes(), [42]);
    Ok(())
}
