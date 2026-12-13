use l2_pcap::{CaptureReader, Error};
use std::io::{self, Read};

#[test]
fn reader_io_and_contract_errors() {
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture failure"))
        }
    }

    struct OverreportingReader;
    impl Read for OverreportingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            Ok(buffer.len().saturating_add(1))
        }
    }

    assert!(matches!(
        CaptureReader::new(FailingReader),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        CaptureReader::new(OverreportingReader),
        Err(Error::ReaderContractViolation { .. })
    ));
}
