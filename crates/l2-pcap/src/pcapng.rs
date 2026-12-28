//! Bounded streaming reader for packet-bearing PCAPNG blocks

use std::io::Read;

use l2_capture::{CapturedFrame, InterfaceId};

use crate::{
    CaptureLimits, Error, MAX_CONSECUTIVE_NON_PACKET_BLOCKS,
    header::ByteOrder,
    pcapng_blocks::{
        Block, ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, INTERFACE_STATISTICS_BLOCK,
        PACKET_BLOCK, SECTION_HEADER_BLOCK, SECTION_HEADER_MIN_LENGTH, SIMPLE_PACKET_BLOCK,
        parse_section_header, read_block_into,
    },
    pcapng_interfaces::parse_interface,
    pcapng_model::InterfaceDescription,
    pcapng_packets::{decode_enhanced_packet, decode_packet_block, decode_simple_packet},
    pcapng_statistics::{self, Statistics},
};

const MAX_INTERFACES: u32 = 64;

/// A streaming, bounded PCAPNG reader for packet blocks with per-interface link types
pub struct PcapNgReader<R: Read> {
    reader: R,
    input_bytes: u64,
    records_read: u32,
    limits: CaptureLimits,
    section: u32,
    // Only bytes after the section header count towards a declared length
    section_remaining: Option<u64>,
    order: ByteOrder,
    current_interfaces: Vec<InterfaceDescription>,
    interface_statistics: Vec<Statistics>,
    collection_summary: crate::CollectionSummary,
    block_buffer: Vec<u8>,
    terminated: bool,
}

impl<R: Read> PcapNgReader<R> {
    /// Read and validate the first Section Header Block
    ///
    /// # Errors
    ///
    /// Returns an error for malformed block framing, unsupported section versions,
    /// invalid section lengths, malformed options, or input I/O
    pub fn new(reader: R) -> Result<Self, Error> {
        Self::with_limits(reader, CaptureLimits::default())
    }

    /// Read a PCAPNG capture using explicit byte and record ceilings
    ///
    /// # Errors
    /// Returns an error for malformed block framing, unsupported section versions,
    /// malformed limits, or input I/O
    pub fn with_limits(reader: R, limits: CaptureLimits) -> Result<Self, Error> {
        Self::with_prefix(reader, limits, &[])
    }

    pub(super) fn with_prefix(
        reader: R,
        limits: CaptureLimits,
        prefix: &[u8],
    ) -> Result<Self, Error> {
        let mut capture = Self {
            reader,
            input_bytes: 0,
            records_read: 0,
            limits,
            section: 0,
            section_remaining: None,
            order: ByteOrder::Little,
            current_interfaces: Vec::new(),
            interface_statistics: Vec::new(),
            collection_summary: crate::CollectionSummary::default(),
            block_buffer: Vec::new(),
            terminated: false,
        };
        let Some(block) = read_block_into(
            &mut prefix.chain(&mut capture.reader),
            &mut capture.input_bytes,
            None,
            limits.max_input_bytes(),
            None,
            None,
            &mut capture.block_buffer,
        )?
        else {
            return Err(Error::UnexpectedEof {
                section: "PCAPNG section header",
                expected: SECTION_HEADER_MIN_LENGTH,
                received: 0,
            });
        };
        if block.kind != SECTION_HEADER_BLOCK {
            return Err(Error::SectionHeaderRequired);
        }
        capture.order = block.order;
        capture.start_section(block, false)?;
        Ok(capture)
    }

    /// Read the next packet-bearing block
    ///
    /// Unknown block types are validated and skipped. `None` means a clean end of
    /// the input at a block boundary and after any declared section length. A reader
    /// becomes terminal after any malformed block or input error because its stream
    /// position can no longer be trusted
    ///
    /// # Errors
    ///
    /// Returns an error for malformed block framing, invalid packet metadata,
    /// invalid options, budget violations, or input I/O
    pub fn next_packet(&mut self) -> Result<Option<CapturedFrame>, Error> {
        self.next_packet_with_buffer(Vec::new())
    }

    pub(super) fn next_packet_with_buffer(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<Option<CapturedFrame>, Error> {
        if self.terminated {
            return Err(Error::ReaderTerminated);
        }

        let result = self.read_next_packet(bytes);
        if result.is_err() {
            self.terminated = true;
        }
        result
    }

    /// Borrow interface descriptions declared in the current section
    #[must_use]
    pub fn interface_descriptions(&self) -> &[InterfaceDescription] {
        &self.current_interfaces
    }

    /// Return source-declared collection conditions observed so far
    #[must_use]
    pub const fn collection_summary(&self) -> crate::CollectionSummary {
        self.collection_summary
    }

    fn read_next_packet(&mut self, mut bytes: Vec<u8>) -> Result<Option<CapturedFrame>, Error> {
        let mut skipped_non_packet: u32 = 0;
        loop {
            let Some(block) = read_block_into(
                &mut self.reader,
                &mut self.input_bytes,
                Some(self.order),
                self.limits.max_input_bytes(),
                Some((self.records_read, self.limits.max_records())),
                self.section_remaining,
                &mut self.block_buffer,
            )?
            else {
                return Ok(None);
            };
            let block_length =
                u64::try_from(block.length).map_err(|_| Error::InvalidHeaderLayout)?;
            let block_offset = self
                .input_bytes
                .checked_sub(block_length)
                .ok_or(Error::InvalidHeaderLayout)?;

            // A section header starts the next section and does not count in its length
            if block.kind != SECTION_HEADER_BLOCK
                && let Some(remaining) = &mut self.section_remaining
            {
                *remaining -= block_length;
            }

            if let Some(frame) =
                self.decode_packet_block_if_packet(block, block_offset, &mut bytes)?
            {
                self.records_read += 1;
                return Ok(Some(frame));
            }
            // Bound consecutive non-packet blocks to prevent streaming spin DoS
            if skipped_non_packet >= MAX_CONSECUTIVE_NON_PACKET_BLOCKS {
                return Err(Error::NonPacketBlockLimitExceeded {
                    limit: MAX_CONSECUTIVE_NON_PACKET_BLOCKS,
                });
            }
            skipped_non_packet += 1;
            self.handle_non_packet_block(block)?;
        }
    }

    fn decode_packet_block_if_packet(
        &mut self,
        block: Block,
        block_offset: u64,
        packet_bytes: &mut Vec<u8>,
    ) -> Result<Option<CapturedFrame>, Error> {
        let block_bytes = self
            .block_buffer
            .get(..block.length)
            .ok_or(Error::InvalidHeaderLayout)?;
        match block.kind {
            PACKET_BLOCK => {
                let decoded = decode_packet_block(
                    block_bytes,
                    block.order,
                    self.section,
                    &self.current_interfaces,
                    block_offset,
                    packet_bytes,
                )?;
                self.collection_summary
                    .observe_packet_block_drops(decoded.drops_count);
                Ok(Some(decoded.frame))
            }
            ENHANCED_PACKET_BLOCK => {
                let packet = decode_enhanced_packet(
                    block_bytes,
                    block.order,
                    self.section,
                    &self.current_interfaces,
                    block_offset,
                    packet_bytes,
                )?;
                if let Some(drops) = packet.drops_count {
                    let total = self
                        .collection_summary
                        .enhanced_packet_packets_dropped
                        .unwrap_or(0)
                        .checked_add(drops)
                        .ok_or(Error::LossCounterOverflow)?;
                    self.collection_summary.enhanced_packet_packets_dropped = Some(total);
                }
                Ok(Some(packet.frame))
            }
            SIMPLE_PACKET_BLOCK => decode_simple_packet(
                block_bytes,
                block.order,
                &self.current_interfaces,
                block_offset,
                packet_bytes,
            )
            .map(Some),
            _ => Ok(None),
        }
    }

    fn handle_non_packet_block(&mut self, block: Block) -> Result<(), Error> {
        match block.kind {
            SECTION_HEADER_BLOCK => {
                self.order = block.order;
                self.start_section(block, true)
            }
            INTERFACE_DESCRIPTION_BLOCK => self.add_interface(block),
            INTERFACE_STATISTICS_BLOCK => self.observe_statistics(block),
            _ => {
                // Unknown blocks are safely skippable after their framing was validated
                Ok(())
            }
        }
    }

    fn start_section(&mut self, block: Block, increment_section: bool) -> Result<(), Error> {
        if increment_section {
            self.section =
                self.section
                    .checked_add(1)
                    .ok_or_else(|| Error::InputLimitExceeded {
                        attempted: u64::MAX,
                        limit: self.limits.max_input_bytes(),
                    })?;
        }
        let block_bytes = self
            .block_buffer
            .get(..block.length)
            .ok_or(Error::InvalidHeaderLayout)?;
        let (remaining, report) = parse_section_header(block_bytes, block.order)?;
        self.section_remaining = remaining;
        self.collection_summary.observe(report);
        self.current_interfaces.clear();
        self.interface_statistics.clear();
        Ok(())
    }

    fn add_interface(&mut self, block: Block) -> Result<(), Error> {
        let current_index = u32::try_from(self.current_interfaces.len()).map_err(|_| {
            Error::InterfaceLimitExceeded {
                limit: MAX_INTERFACES,
            }
        })?;
        if current_index >= MAX_INTERFACES {
            return Err(Error::InterfaceLimitExceeded {
                limit: MAX_INTERFACES,
            });
        }
        let block_bytes = self
            .block_buffer
            .get(..block.length)
            .ok_or(Error::InvalidHeaderLayout)?;
        let description = parse_interface(
            block_bytes,
            block.order,
            InterfaceId {
                section: self.section,
                index: current_index,
            },
        )?;
        self.current_interfaces.push(description);
        self.interface_statistics.push(Statistics::default());
        Ok(())
    }

    fn observe_statistics(&mut self, block: Block) -> Result<(), Error> {
        let block_bytes = self
            .block_buffer
            .get(..block.length)
            .ok_or(Error::InvalidHeaderLayout)?;
        let (index, statistics) = pcapng_statistics::decode(block_bytes, block.order)?;
        let position = usize::try_from(index).map_err(|_| Error::UnknownInterface {
            section: self.section,
            index,
        })?;
        let previous =
            self.interface_statistics
                .get_mut(position)
                .ok_or(Error::UnknownInterface {
                    section: self.section,
                    index,
                })?;
        pcapng_statistics::observe(&mut self.collection_summary, previous, statistics)
    }
}
