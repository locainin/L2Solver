use super::common::pcapng::{ByteOrder, block, enhanced_packet, interface, section_header};
use l2_capture::{
    CaptureLocator, CaptureMetadata, CaptureTimestamp, Direction, FcsStatus, InterfaceId,
    TimestampResolution, TimestampSource,
};
use l2_pcap::{CollectionSummary, MAX_BLOCK_LENGTH, PcapNgReader};
use std::{
    collections::hash_map::DefaultHasher,
    error::Error,
    hash::{Hash, Hasher},
    hint::black_box,
    io::Cursor,
    time::Instant,
};

#[test]
fn finite_section_length() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new("finite")?;
    let length = fixture
        .capture
        .get(16..24)
        .ok_or("section length missing")?;
    let declared = i64::from_le_bytes(length.try_into()?);
    let header_length = u32::from_le_bytes(
        fixture
            .capture
            .get(4..8)
            .ok_or("section header length missing")?
            .try_into()?,
    );
    // The header includes the four-byte end-of-options marker
    assert_eq!(header_length, 32);
    assert_eq!(
        declared,
        i64::try_from(fixture.capture.len() - usize::try_from(header_length)?)?
    );
    fixture.validate()?;
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn pcapng_perf() -> Result<(), Box<dyn Error>> {
    let name = std::env::var("L2_PCAPNG_BENCH_CASE").unwrap_or_else(|_| "typical".to_owned());
    let iterations = std::env::var("L2_PCAPNG_BENCH_ITERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
    if iterations == 0 {
        return Err("benchmark iterations must be positive".into());
    }
    let fixture = Fixture::new(&name)?;
    let oracle_hash = fixture.validate()?;

    let started = Instant::now();
    let mut checksum = 0_u64;
    for _ in 0..iterations {
        checksum = checksum.wrapping_add(read(black_box(&fixture.capture))?);
    }
    println!(
        "case={name} iterations={iterations} frames={} capture_bytes={} oracle_hash={oracle_hash:016x} checksum={checksum} parse_ns={}",
        fixture.records,
        fixture.capture.len(),
        started.elapsed().as_nanos()
    );
    Ok(())
}

struct Fixture {
    capture: Vec<u8>,
    payload: Vec<u8>,
    records: u32,
    first_offset: u64,
    block_stride: u64,
}

impl Fixture {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let (frame_length, records, skipped) = match name {
            "tiny" => (64, 1, 0),
            "small" => (64, 32_768, 0),
            "typical" | "finite" => (1_500, 4_096, 0),
            "large" => (65_535, 128, 0),
            "skipped" => (64, 8, MAX_BLOCK_LENGTH),
            _ => return Err(format!("unknown PCAPNG benchmark case: {name}").into()),
        };
        let payload = (0..frame_length)
            .map(|index| u8::try_from(index % 251))
            .collect::<Result<Vec<_>, _>>()?;
        let original_length = u32::try_from(frame_length)?;
        let mut capture = section_header(ByteOrder::Little, -1);
        let header_length = capture.len();
        capture.extend_from_slice(&interface(ByteOrder::Little, original_length, &[]));
        let skipped_block = if skipped == 0 {
            Vec::new()
        } else {
            block(ByteOrder::Little, 0x8000_0001, &vec![0x5a; skipped - 12])
        };
        let first_offset = u64::try_from(capture.len() + skipped_block.len())?;
        let mut block_stride = 0;
        for index in 0..records {
            capture.extend_from_slice(&skipped_block);
            let packet = enhanced_packet(
                ByteOrder::Little,
                0,
                u64::from(index),
                &payload,
                original_length,
                &[],
            );
            block_stride = u64::try_from(skipped_block.len() + packet.len())?;
            capture.extend_from_slice(&packet);
        }
        if name == "finite" {
            // The declared length excludes the section header itself
            let length = i64::try_from(capture.len() - header_length)?;
            capture
                .get_mut(..header_length)
                .ok_or("section header missing")?
                .copy_from_slice(&section_header(ByteOrder::Little, length));
        }
        Ok(Self {
            capture,
            payload,
            records,
            first_offset,
            block_stride,
        })
    }

    fn validate(&self) -> Result<u64, Box<dyn Error>> {
        let mut reader = PcapNgReader::new(Cursor::new(&self.capture))?;
        let mut oracle = DefaultHasher::new();
        for index in 0..self.records {
            let frame = reader.next_packet()?.ok_or("benchmark packet missing")?;
            let offset = self.first_offset + u64::from(index) * self.block_stride;
            let metadata = CaptureMetadata::new(
                InterfaceId {
                    section: 0,
                    index: 0,
                },
                u32::try_from(self.payload.len())?,
                Some(CaptureLocator::PcapNg {
                    block_offset: offset,
                    data_offset: offset + 28,
                    block_type: 6,
                }),
                Some(CaptureTimestamp::new(
                    u64::from(index),
                    TimestampResolution::MICROSECOND,
                    0,
                    TimestampSource::CaptureFile,
                )),
                Direction::Unknown,
                None,
                FcsStatus::Unknown,
            );
            assert_eq!(frame.bytes(), self.payload, "frame {index}");
            assert_eq!(frame.metadata(), &metadata, "frame {index}");
            frame.hash(&mut oracle);
        }
        assert!(reader.next_packet()?.is_none());
        assert_eq!(
            reader.collection_summary(),
            CollectionSummary {
                sections: 1,
                ..CollectionSummary::default()
            }
        );
        Ok(oracle.finish())
    }
}

fn read(capture: &[u8]) -> Result<u64, Box<dyn Error>> {
    let mut reader = PcapNgReader::new(Cursor::new(capture))?;
    let mut checksum = 0_u64;
    while let Some(frame) = reader.next_packet()? {
        checksum = checksum.wrapping_add(u64::try_from(frame.captured_len())?);
        black_box(frame);
    }
    Ok(checksum)
}
