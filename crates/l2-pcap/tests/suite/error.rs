use l2_capture::{FrameError, MetadataError};
use l2_pcap::Error as E;
use std::io;

fn check(error: &E, expected: &str) {
    assert_eq!(error.to_string(), expected);
}

fn check_classic_record_errors() {
    check(
        &E::InvalidCapturedLength {
            captured: 2,
            snaplen: 1,
        },
        "captured packet length 2 exceeds snapshot length 1",
    );
    check(
        &E::InvalidOriginalLength {
            captured: 2,
            original: 1,
        },
        "captured packet length 2 exceeds original length 1",
    );
    check(
        &E::InvalidTimestampFraction {
            fraction: 1_000_000,
            nanoseconds: false,
        },
        "invalid timestamp 1000000 microseconds; expected a value below 1000000",
    );
    check(
        &E::LengthOverflow { length: u32::MAX },
        "packet length 4294967295 cannot be represented safely",
    );
    check(
        &E::InputLimitExceeded {
            attempted: 10,
            limit: 9,
        },
        "PCAP input budget exceeded: 10 bytes would be processed (limit 9)",
    );
    check(
        &E::RecordLimitExceeded { limit: 1 },
        "PCAP record limit exceeded: maximum 1 records",
    );
    check(
        &E::ReaderContractViolation {
            returned: 2,
            requested: 1,
        },
        "input reader returned 2 bytes for a 1-byte buffer",
    );
    check(
        &E::ReaderTerminated,
        "PCAP reader is terminated after a previous error",
    );
    check(&E::InvalidHeaderLayout, "invalid fixed PCAP header layout");
    check(
        &E::InterruptedLimitExceeded { limit: 32 },
        "input reader returned Interrupted 32 consecutive times",
    );
}

#[test]
fn classic_file_and_record_errors_preserve_context() {
    check(
        &E::Io(io::Error::other("source detail")),
        "PCAP input/output error: source detail",
    );
    check(
        &E::UnexpectedEof {
            section: "record header",
            expected: 16,
            received: 1,
        },
        "unexpected end of input in record header: expected 16 bytes, received 1",
    );
    check(
        &E::UnsupportedFormat { name: "PCAPNG" },
        "unsupported capture format: PCAPNG",
    );
    check(
        &E::UnsupportedMagic {
            magic: [0, 1, 2, 3],
        },
        "unsupported PCAP magic 00010203",
    );
    check(
        &E::UnsupportedVersion { major: 1, minor: 0 },
        "unsupported PCAP version 1.0; only 2.4 is supported",
    );
    check(
        &E::InvalidSnaplen { snaplen: 0 },
        "invalid PCAP snapshot length 0; expected a nonzero u32",
    );
    check(
        &E::UnsupportedLinkMetadata { value: 0x0800_0001 },
        "unsupported link-layer metadata in network field 0x08000001",
    );
    check_classic_record_errors();
}

#[test]
fn pcapng_section_errors_preserve_context() {
    check(
        &E::InvalidBlockLength {
            block_type: 1,
            length: 12,
        },
        "PCAPNG block 0x00000001 has invalid length 12",
    );
    check(
        &E::BlockLengthExceeded {
            block_type: 6,
            length: 100,
            limit: 64,
        },
        "PCAPNG block 0x00000006 length 100 exceeds limit 64",
    );
    check(
        &E::BlockLengthNotAligned {
            block_type: 3,
            length: 13,
        },
        "PCAPNG block 0x00000003 length 13 is not 4-byte aligned",
    );
    check(
        &E::BlockLengthMismatch {
            block_type: 6,
            declared: 32,
            trailing: 36,
        },
        "PCAPNG block 0x00000006 length mismatch: header 32, trailer 36",
    );
    check(
        &E::InvalidByteOrderMagic { magic: 0xdead_beef },
        "invalid PCAPNG byte-order magic 0xdeadbeef",
    );
    check(
        &E::UnsupportedPcapNgVersion { major: 1, minor: 3 },
        "unsupported PCAPNG section version 1.3; supported versions are 1.0 and 1.2",
    );
    check(
        &E::InvalidSectionLength { length: -2 },
        "invalid PCAPNG section length -2",
    );
    check(
        &E::SectionEndedEarly { remaining: 12 },
        "PCAPNG section ended with 12 bytes remaining",
    );
    check(
        &E::BlockExceedsSection {
            block_type: 1,
            length: 20,
            remaining: 16,
        },
        "PCAPNG block 0x00000001 length 20 exceeds remaining section length 16",
    );
    check(
        &E::SectionHeaderExpected,
        "PCAPNG section header required at section boundary",
    );
    check(
        &E::SectionHeaderRequired,
        "PCAPNG input must begin with a section header block",
    );
}

#[test]
fn pcapng_packet_and_option_errors_preserve_context() {
    let opt = |code, length, expected, minimum| E::InvalidOptionLength {
        block_type: 1,
        code,
        length,
        expected,
        minimum,
    };
    check(
        &E::InterfaceLimitExceeded { limit: 64 },
        "PCAPNG section contains more than 64 interface descriptions",
    );
    check(
        &E::UnknownInterface {
            section: 2,
            index: 9,
        },
        "PCAPNG block references unknown interface 9 in section 2",
    );
    check(
        &E::SimplePacketWithoutInterface,
        "PCAPNG simple packet has no interface description",
    );
    check(
        &E::DuplicateOption {
            block_type: 1,
            code: 9,
        },
        "PCAPNG block 0x00000001 repeats known option 9",
    );
    check(
        &E::OptionLimitExceeded { limit: 128 },
        "PCAPNG option list exceeds the 128-entry limit",
    );
    check(
        &E::OptionAfterTerminator { block_type: 6 },
        "PCAPNG block 0x00000006 contains an option after opt_endofopt",
    );
    check(
        &E::MissingOptionTerminator { block_type: 1 },
        "PCAPNG block 0x00000001 is missing opt_endofopt",
    );
    check(
        &E::NonPacketBlockLimitExceeded { limit: 1_024 },
        "PCAPNG consecutive non-packet block limit exceeded: maximum 1024 blocks",
    );
    check(
        &E::LossCounterOverflow,
        "PCAPNG reported packet-loss counter overflow",
    );
    check(
        &opt(9, 2, Some(1), None),
        "PCAPNG block 0x00000001 option 9 has length 2; expected 1",
    );
    check(
        &opt(11, 0, None, Some(1)),
        "PCAPNG block 0x00000001 option 11 has length 0; expected at least 1",
    );
    check(
        &opt(99, 2, None, None),
        "PCAPNG block 0x00000001 option 99 has invalid length 2",
    );
    check(
        &E::UnsupportedFcsLength { bits: 7 },
        "unsupported PCAPNG FCS length 7 bits; the reader requires whole octets",
    );
    check(
        &E::InvalidPacketFlags { flags: 0x1000 },
        "invalid PCAPNG enhanced-packet flags 0x00001000",
    );
    check(
        &E::Frame(FrameError::CapturedLengthExceedsOriginal {
            captured: 2,
            original: 1,
        }),
        "invalid captured frame: captured frame length 2 exceeds original length 1",
    );
    check(
        &E::Metadata(MetadataError::InvalidFcsLength { length: 0, max: 31 }),
        "invalid capture metadata: invalid FCS length 0 bytes; expected 1..=31",
    );
}

#[test]
fn nested_frame_errors_available_sources() {
    let frame = E::Frame(FrameError::FrameTooLong {
        length: 65_536,
        max: 65_535,
    });
    let metadata = E::Metadata(MetadataError::InvalidFcsLength { length: 0, max: 31 });
    let io_err = E::Io(io::Error::other("source detail"));
    assert!(std::error::Error::source(&frame).is_some());
    assert!(std::error::Error::source(&metadata).is_some());
    assert_eq!(
        std::error::Error::source(&io_err).map(ToString::to_string),
        Some("source detail".to_owned())
    );
    assert!(std::error::Error::source(&E::ReaderTerminated).is_none());
}
