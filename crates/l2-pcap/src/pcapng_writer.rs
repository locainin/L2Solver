//! Bounded little-endian PCAPNG evidence generation

mod config;
mod encode;

pub use config::{InterfaceConfig, MAX_EVIDENCE_OUTPUT_BYTES};

use crate::{ABSOLUTE_MAX_RECORD_COUNT, WriterError};
use config::RegisteredInterface;
use encode::{
    append_interface_block, append_packet_block, interface_block_len, packet_block_len,
    section_header, validate_packet,
};
use l2_capture::{CapturedFrame, InterfaceId};
use std::io::{Seek, SeekFrom, Write};

const MAX_INTERFACES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriterState {
    Active,
    Finished,
    Terminated,
}

/// Streaming PCAPNG writer with bounded per-block buffering and output accounting
pub struct PcapNgWriter<W> {
    output: W,
    output_limit: u64,
    bytes_written: u64,
    packet_count: u32,
    interfaces: Vec<RegisteredInterface>,
    packet_buffer: Vec<u8>,
    collection_report_reserved: bool,
    state: WriterState,
}

impl<W: Write> PcapNgWriter<W> {
    /// Start one little-endian PCAPNG section
    ///
    /// # Errors
    /// Returns an error for an invalid quota or an underlying output failure
    pub fn new(output: W, output_limit: u64) -> Result<Self, WriterError> {
        Self::start(output, output_limit, None)
    }

    /// Start a section with source-reported acquisition conditions
    ///
    /// # Errors
    /// Returns a quota or output error before exposing a usable writer
    pub fn new_with_collection_report(
        output: W,
        output_limit: u64,
        report: crate::CollectionReport,
    ) -> Result<Self, WriterError> {
        Self::start(output, output_limit, Some(report))
    }

    fn start(
        output: W,
        output_limit: u64,
        report: Option<crate::CollectionReport>,
    ) -> Result<Self, WriterError> {
        let section = section_header(report)?;
        let minimum = u64::try_from(section.len()).map_err(|_| WriterError::LengthOverflow)?;
        if output_limit < minimum {
            return Err(WriterError::OutputLimitTooSmall {
                configured: output_limit,
                minimum,
            });
        }
        if output_limit > MAX_EVIDENCE_OUTPUT_BYTES {
            return Err(WriterError::OutputLimitTooLarge {
                configured: output_limit,
                maximum: MAX_EVIDENCE_OUTPUT_BYTES,
            });
        }
        let mut writer = Self {
            output,
            output_limit,
            bytes_written: 0,
            packet_count: 0,
            interfaces: Vec::new(),
            packet_buffer: Vec::new(),
            collection_report_reserved: report.is_some(),
            state: WriterState::Active,
        };
        writer.commit(&section)?;
        Ok(writer)
    }

    /// Register a capture source and emit its Interface Description Block
    ///
    /// # Errors
    /// Returns an error for duplicate or excessive interfaces, a full output
    /// quota, a finished writer, or an underlying output failure
    pub fn add_interface(
        &mut self,
        source: InterfaceId,
        config: InterfaceConfig,
    ) -> Result<u32, WriterError> {
        self.require_active()?;
        let index = self.next_interface_index(source)?;
        self.packet_buffer.clear();
        append_interface_block(&mut self.packet_buffer, config)?;
        self.commit_packet_buffer()?;
        self.interfaces.push(RegisteredInterface { source, config });
        Ok(index)
    }

    /// Check a new interface and its first packet without changing writer state
    /// or writing to the output sink
    ///
    /// The returned value is the prospective total output size after the
    /// Interface Description Block and Enhanced Packet Block are committed.
    /// The transaction is checked again by [`Self::add_interface_and_write_frame`]
    /// because callers may change writer state between the two operations
    ///
    /// # Errors
    /// Returns the same deterministic validation or quota errors as the
    /// corresponding write operation
    pub fn preflight_interface_and_frame(
        &self,
        source: InterfaceId,
        config: InterfaceConfig,
        frame: &CapturedFrame,
    ) -> Result<u64, WriterError> {
        let (_, _, flags) = self.validate_interface_frame(source, config, frame)?;
        let total_length = interface_block_len(config)?
            .checked_add(packet_block_len(frame.captured_len(), flags.is_some())?)
            .ok_or(WriterError::LengthOverflow)?;
        self.checked_attempted(total_length)
    }

    /// Add a new interface and write its first packet as one preflighted transaction
    ///
    /// All deterministic interface, packet, and output-budget checks happen
    /// before the first new-interface byte is sent to the sink. A generic
    /// [`Write`] implementation can still fail after a partial write; such a
    /// sink cannot provide rollback, so the writer becomes terminal and does
    /// not claim the logical interface or packet was committed
    ///
    /// # Errors
    /// Returns a deterministic validation or quota error before output, or an
    /// I/O error when the sink rejects the assembled transaction
    pub fn add_interface_and_write_frame(
        &mut self,
        source: InterfaceId,
        config: InterfaceConfig,
        frame: &CapturedFrame,
    ) -> Result<u32, WriterError> {
        let (index, timestamp_ticks, flags) =
            self.validate_interface_frame(source, config, frame)?;
        self.packet_buffer.clear();
        append_interface_block(&mut self.packet_buffer, config)?;
        append_packet_block(
            &mut self.packet_buffer,
            index,
            timestamp_ticks,
            frame.bytes(),
            frame.metadata().original_len(),
            flags,
        )?;
        self.commit_packet_buffer()?;
        self.interfaces.push(RegisteredInterface { source, config });
        // `validate_interface_frame` rejects the maximum packet count first
        self.packet_count += 1;
        Ok(index)
    }

    /// Emit one Enhanced Packet Block after checking its interface metadata
    ///
    /// # Errors
    /// Returns an error when the packet references an unknown interface, its
    /// metadata cannot be represented losslessly, a bound is reached, or the
    /// output fails
    pub fn write_frame(&mut self, frame: &CapturedFrame) -> Result<(), WriterError> {
        self.require_active()?;
        if self.packet_count == ABSOLUTE_MAX_RECORD_COUNT {
            return Err(WriterError::PacketLimitExceeded {
                limit: ABSOLUTE_MAX_RECORD_COUNT,
            });
        }
        let source = frame.metadata().interface();
        let Some((output_index, registered)) = self
            .interfaces
            .iter()
            .enumerate()
            .find(|(_, interface)| interface.source == source)
        else {
            return Err(WriterError::UnknownInterface { source });
        };
        let output_index = u32::try_from(output_index).map_err(|_| WriterError::LengthOverflow)?;
        let registered = *registered;
        let (timestamp_ticks, flags) = validate_packet(frame, registered)?;
        self.packet_buffer.clear();
        append_packet_block(
            &mut self.packet_buffer,
            output_index,
            timestamp_ticks,
            frame.bytes(),
            frame.metadata().original_len(),
            flags,
        )?;
        self.commit_packet_buffer()?;
        self.packet_count += 1;
        Ok(())
    }

    fn validate_interface_frame(
        &self,
        source: InterfaceId,
        config: InterfaceConfig,
        frame: &CapturedFrame,
    ) -> Result<(u32, u64, Option<u32>), WriterError> {
        self.require_active()?;
        if self.packet_count == ABSOLUTE_MAX_RECORD_COUNT {
            return Err(WriterError::PacketLimitExceeded {
                limit: ABSOLUTE_MAX_RECORD_COUNT,
            });
        }
        let index = self.next_interface_index(source)?;
        let (timestamp_ticks, flags) =
            validate_packet(frame, RegisteredInterface { source, config })?;
        Ok((index, timestamp_ticks, flags))
    }

    fn next_interface_index(&self, source: InterfaceId) -> Result<u32, WriterError> {
        if self
            .interfaces
            .iter()
            .any(|interface| interface.source == source)
        {
            return Err(WriterError::DuplicateInterface { source });
        }
        if self.interfaces.len() == MAX_INTERFACES {
            return Err(WriterError::InterfaceLimitExceeded {
                limit: MAX_INTERFACES,
            });
        }
        u32::try_from(self.interfaces.len()).map_err(|_| WriterError::LengthOverflow)
    }

    /// Flush the output and prevent further interfaces or packets
    ///
    /// Repeated calls after a successful finish are harmless
    ///
    /// # Errors
    /// Returns the first flush error or a prior terminal state
    pub fn finish(&mut self) -> Result<(), WriterError> {
        match self.state {
            WriterState::Finished => return Ok(()),
            WriterState::Terminated => return Err(WriterError::Terminated),
            WriterState::Active => {}
        }
        if let Err(error) = self.output.flush() {
            self.state = WriterState::Terminated;
            return Err(WriterError::Io(error));
        }
        self.state = WriterState::Finished;
        Ok(())
    }

    /// Replace a reserved acquisition declaration before flushing and publication
    ///
    /// The fixed-length comment leaves every packet offset and byte count intact
    /// A seekable sink must honor replacement writes at its requested position;
    /// append-only sinks are rejected after checking the resulting cursor
    ///
    /// # Errors
    /// Returns an error when no report was reserved, the writer is closed, or a
    /// seek or write fails; an I/O failure leaves the writer terminal. A generic
    /// sink may have side effects before a failed replacement is detected
    pub fn update_collection_report(
        &mut self,
        report: crate::CollectionReport,
    ) -> Result<(), WriterError>
    where
        W: Seek,
    {
        self.require_active()?;
        if !self.collection_report_reserved {
            return Err(WriterError::CollectionReportNotReserved);
        }
        let header = section_header(Some(report))?;
        let result = (|| -> std::io::Result<()> {
            let end = self.output.stream_position()?;
            let start = end.checked_sub(self.bytes_written).ok_or_else(|| {
                std::io::Error::other("PCAPNG output position moved outside its section")
            })?;
            let header_length = u64::try_from(header.len())
                .map_err(|_| std::io::Error::other("PCAPNG section header length overflow"))?;
            let replacement_end = start
                .checked_add(header_length)
                .ok_or_else(|| std::io::Error::other("PCAPNG section header position overflow"))?;
            let positioned = self.output.seek(SeekFrom::Start(start))?;
            if positioned != start {
                return Err(std::io::Error::other(
                    "PCAPNG output did not seek to the section header",
                ));
            }
            self.output.write_all(&header)?;
            self.output.flush()?;
            if self.output.stream_position()? != replacement_end {
                return Err(std::io::Error::other(
                    "PCAPNG output did not replace the section header in place",
                ));
            }
            let restored = self.output.seek(SeekFrom::Start(end))?;
            if restored != end || self.output.stream_position()? != end {
                return Err(std::io::Error::other(
                    "PCAPNG output did not restore its previous position",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.state = WriterState::Terminated;
            return Err(WriterError::Io(error));
        }
        Ok(())
    }

    /// Return the complete number of bytes committed to the sink
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Return the number of complete packet blocks committed to the sink
    #[must_use]
    pub const fn packet_count(&self) -> u32 {
        self.packet_count
    }

    /// Return the number of complete interface blocks committed to the sink
    #[must_use]
    pub const fn interface_count(&self) -> usize {
        self.interfaces.len()
    }

    /// Recover the caller-owned sink
    #[must_use]
    pub fn into_inner(self) -> W {
        self.output
    }

    const fn require_active(&self) -> Result<(), WriterError> {
        match self.state {
            WriterState::Active => Ok(()),
            WriterState::Finished => Err(WriterError::Finished),
            WriterState::Terminated => Err(WriterError::Terminated),
        }
    }

    fn commit(&mut self, block: &[u8]) -> Result<(), WriterError> {
        let attempted = self.checked_attempted(block.len())?;
        // A generic Write may fail after a partial side effect, so no later
        // block is accepted once write_all reports an error. There is no
        // general rollback contract for an arbitrary sink
        if let Err(error) = self.output.write_all(block) {
            self.state = WriterState::Terminated;
            return Err(WriterError::Io(error));
        }
        self.bytes_written = attempted;
        Ok(())
    }

    fn commit_packet_buffer(&mut self) -> Result<(), WriterError> {
        let attempted = self.checked_attempted(self.packet_buffer.len())?;
        if let Err(error) = self.output.write_all(&self.packet_buffer) {
            self.state = WriterState::Terminated;
            return Err(WriterError::Io(error));
        }
        self.bytes_written = attempted;
        Ok(())
    }

    fn checked_attempted(&self, length: usize) -> Result<u64, WriterError> {
        let length = u64::try_from(length).map_err(|_| WriterError::LengthOverflow)?;
        let attempted = self
            .bytes_written
            .checked_add(length)
            .ok_or(WriterError::LengthOverflow)?;
        if attempted > self.output_limit {
            return Err(WriterError::OutputLimitExceeded {
                attempted,
                limit: self.output_limit,
            });
        }
        Ok(attempted)
    }
}
