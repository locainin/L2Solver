//! Format autodetection while preserving the bytes consumed for detection

use std::io::Read;

use crate::{
    CaptureLimits, CaptureReader, CapturedFrame, Error, PcapNgReader, reader::read_exact_counted,
};

/// A capture reader selected from the first four bytes of the source
pub struct CaptureSource<R: Read> {
    reader: SourceReader<R>,
    packet: Option<CapturedFrame>,
}

enum SourceReader<R: Read> {
    Classic(CaptureReader<R>),
    PcapNg(PcapNgReader<R>),
}

impl<R: Read> CaptureSource<R> {
    /// Detect classic PCAP or PCAPNG and prepare a streaming reader
    ///
    /// The detection prefix is replayed into the selected reader, so format
    /// autodetection does not discard any capture bytes
    ///
    /// # Errors
    ///
    /// Returns an error when the prefix or selected format header is truncated,
    /// malformed, unsupported, interrupted too often, or fails to read
    pub fn new(reader: R) -> Result<Self, Error> {
        Self::with_limits(reader, CaptureLimits::default())
    }

    /// Detect a capture format using explicit byte and record ceilings
    ///
    /// # Errors
    /// Returns an error when limits are invalid or the prefix or selected format is
    /// truncated, malformed, unsupported, interrupted too often, or fails to read
    pub fn with_limits(mut reader: R, limits: CaptureLimits) -> Result<Self, Error> {
        let mut prefix = [0; 4];
        let mut input_bytes = 0;
        read_exact_counted(
            &mut reader,
            &mut prefix,
            &mut input_bytes,
            "capture format prefix",
            limits.max_input_bytes(),
        )?;
        // Replay detection bytes only while parsing the first header
        let source = if prefix == [0x0a, 0x0d, 0x0d, 0x0a] {
            SourceReader::PcapNg(PcapNgReader::with_prefix(reader, limits, &prefix)?)
        } else {
            SourceReader::Classic(CaptureReader::with_prefix(reader, limits, &prefix)?)
        };
        Ok(Self {
            reader: source,
            packet: None,
        })
    }

    /// Read the next packet from the selected capture format
    ///
    /// # Errors
    ///
    /// Returns the selected reader's bounded parse, input, or I/O errors
    #[inline]
    pub fn next_packet(&mut self) -> Result<Option<CapturedFrame>, Error> {
        let bytes = self
            .packet
            .take()
            .map(CapturedFrame::into_bytes)
            .unwrap_or_default();
        match &mut self.reader {
            SourceReader::Classic(reader) => reader.next_packet_with_buffer(bytes),
            SourceReader::PcapNg(reader) => reader.next_packet_with_buffer(bytes),
        }
    }

    /// Borrow the next packet, reusing its storage on the next read
    ///
    /// Use [`Self::next_packet`] when a frame must outlive another read
    ///
    /// # Errors
    /// Returns the same bounded parse, input, and I/O errors as [`Self::next_packet`]
    pub fn next_packet_ref(&mut self) -> Result<Option<&CapturedFrame>, Error> {
        self.packet = self.next_packet()?;
        Ok(self.packet.as_ref())
    }

    /// Return collection declarations observed so far, without assuming absent counters are zero
    #[must_use]
    pub fn collection_summary(&self) -> crate::CollectionSummary {
        match &self.reader {
            SourceReader::Classic(_) => crate::CollectionSummary::default(),
            SourceReader::PcapNg(reader) => reader.collection_summary(),
        }
    }
}
