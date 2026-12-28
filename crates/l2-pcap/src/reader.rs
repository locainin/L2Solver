//! Bounded, streaming classic PCAP reader

use l2_capture::FrameError;
use std::io::{self, Read};

use crate::{
    CaptureLimits, CaptureLocator, CaptureMetadata, CaptureTimestamp, CapturedFrame, Error,
    InterfaceId, LinkType, MAX_CONSECUTIVE_INTERRUPTS, MAX_FRAME_LENGTH, Packet,
    TimestampResolution, TimestampSource,
    header::{
        GLOBAL_HEADER_LENGTH, GlobalHeader, RECORD_HEADER_LENGTH, decode_u32, field,
        parse_global_header,
    },
};

/// A streaming reader for bounded classic PCAP 2.4 captures
///
/// FCS metadata describes the source declaration; truncated packets may not retain those bytes
pub struct CaptureReader<R: Read> {
    reader: R,
    header: GlobalHeader,
    records_read: u32,
    input_bytes: u64,
    limits: CaptureLimits,
    terminated: bool,
}

struct RecordFields {
    captured_length: u32,
    fraction: u32,
    original_length: u32,
    seconds: u32,
}

impl<R: Read> CaptureReader<R> {
    /// Read and validate the 24-byte global PCAP header
    ///
    /// # Errors
    /// Returns an error for an incomplete header, unsupported format, unsupported version,
    /// unsupported link metadata, or an input I/O failure
    pub fn new(reader: R) -> Result<Self, Error> {
        Self::with_limits(reader, CaptureLimits::default())
    }

    /// Read a classic PCAP file using explicit byte and record ceilings
    ///
    /// # Errors
    /// Returns an error for an incomplete header, unsupported format, malformed limits,
    /// unsupported metadata, or input I/O failure
    pub fn with_limits(reader: R, limits: CaptureLimits) -> Result<Self, Error> {
        Self::with_prefix(reader, limits, &[])
    }

    pub(super) fn with_prefix(
        reader: R,
        limits: CaptureLimits,
        prefix: &[u8],
    ) -> Result<Self, Error> {
        let mut reader = reader;
        let mut bytes = [0; GLOBAL_HEADER_LENGTH];
        let mut input_bytes = 0;
        read_exact_counted(
            &mut prefix.chain(&mut reader),
            &mut bytes,
            &mut input_bytes,
            "global header",
            limits.max_input_bytes(),
        )?;
        let header = parse_global_header(&bytes)?;

        Ok(Self {
            reader,
            header,
            records_read: 0,
            input_bytes,
            limits,
            terminated: false,
        })
    }

    /// Return the checked data-link type declared by the global header
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        self.header.link_type
    }

    /// Read the next packet, returning `None` only at a clean record-boundary EOF
    ///
    /// A reader becomes terminal after any error because the underlying stream position may
    /// be unknown. Construct a new reader to retry from a known input position
    ///
    /// # Errors
    /// Returns an error for a partial record, malformed lengths or timestamps, an input or record
    /// budget violation, an I/O failure, or a reader that already reported an earlier error
    pub fn next_packet(&mut self) -> Result<Option<Packet>, Error> {
        self.next_packet_with_buffer(Vec::new())
    }

    pub(super) fn next_packet_with_buffer(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<Option<Packet>, Error> {
        if self.terminated {
            return Err(Error::ReaderTerminated);
        }

        match self.read_next_packet(bytes) {
            Ok(packet) => Ok(packet),
            Err(error) => {
                self.terminated = true;
                Err(error)
            }
        }
    }

    fn read_next_packet(&mut self, mut bytes: Vec<u8>) -> Result<Option<Packet>, Error> {
        let record_offset = self.input_bytes;
        let Some(header_bytes) = read_optional_header(
            &mut self.reader,
            &mut self.input_bytes,
            self.limits.max_input_bytes(),
            "record header",
        )?
        else {
            return Ok(None);
        };
        let data_offset = self.input_bytes;

        if self.records_read >= self.limits.max_records() {
            return Err(Error::RecordLimitExceeded {
                limit: self.limits.max_records(),
            });
        }

        let fields = decode_record_fields(&header_bytes, self.header)?;
        // Check the budget and integer conversion before allocating any packet bytes
        let payload_length =
            usize::try_from(fields.captured_length).map_err(|_| Error::LengthOverflow {
                length: fields.captured_length,
            })?;
        let end = checked_input_end(
            self.input_bytes,
            payload_length,
            self.limits.max_input_bytes(),
        )?;
        bytes.resize(payload_length, 0);
        read_body(&mut self.reader, &mut bytes, "packet payload")?;
        self.input_bytes = end;

        self.records_read += 1;
        let timestamp_ticks = u64::from(fields.seconds)
            .checked_mul(if self.header.nanosecond_timestamps {
                1_000_000_000
            } else {
                1_000_000
            })
            .and_then(|whole| whole.checked_add(u64::from(fields.fraction)))
            .ok_or(Error::LengthOverflow {
                length: fields.seconds,
            })?;
        let timestamp = CaptureTimestamp::new(
            timestamp_ticks,
            timestamp_resolution(self.header.nanosecond_timestamps),
            0,
            TimestampSource::CaptureFile,
        );
        let metadata = CaptureMetadata::new(
            InterfaceId {
                section: 0,
                index: 0,
            },
            fields.original_length,
            Some(CaptureLocator::ClassicPcap {
                record_offset,
                data_offset,
            }),
            Some(timestamp),
            l2_capture::Direction::Unknown,
            None,
            self.header.fcs,
        )
        .with_link_type(self.header.link_type);
        CapturedFrame::new(bytes, metadata)
            .map(Some)
            .map_err(Error::from)
    }
}

// Both formats allow EOF only between records, including exactly at the input limit
pub fn read_optional_header<const N: usize>(
    reader: &mut impl Read,
    input_bytes: &mut u64,
    max_input_bytes: u64,
    section: &'static str,
) -> Result<Option<[u8; N]>, Error> {
    let mut bytes = [0; N];
    let mut received = 0;
    // Each successful read advances by at least one byte
    for _ in 0..N {
        let remaining = max_input_bytes.saturating_sub(*input_bytes);
        // Only this read must fit usize, even when the file budget exceeds 4 GiB
        let budget = usize::try_from(remaining).unwrap_or(usize::MAX);
        // Probe one byte at the limit to distinguish a clean EOF from excess input
        let requested = (N - received).min(budget.max(1));
        let destination = bytes
            .get_mut(received..received + requested)
            .ok_or(Error::InvalidHeaderLayout)?;
        let read = read_chunk(reader, destination)?;
        if read == 0 {
            if received == 0 {
                return Ok(None);
            }
            return Err(Error::UnexpectedEof {
                section,
                expected: N,
                received,
            });
        }
        if remaining == 0 {
            return Err(Error::InputLimitExceeded {
                attempted: max_input_bytes.saturating_add(1),
                limit: max_input_bytes,
            });
        }
        // read_chunk enforces the remaining budget, apart from the probe rejected above
        *input_bytes += u64::try_from(read).unwrap_or(u64::MAX);
        received += read;
        if received == N {
            return Ok(Some(bytes));
        }
    }
    Err(Error::ReaderContractViolation {
        returned: 0,
        requested: N.saturating_sub(received),
    })
}

#[inline]
fn decode_record_fields(
    header: &[u8; RECORD_HEADER_LENGTH],
    global: GlobalHeader,
) -> Result<RecordFields, Error> {
    let fields = RecordFields {
        seconds: decode_u32(field::<4>(header, 0)?, global.byte_order),
        fraction: decode_u32(field::<4>(header, 4)?, global.byte_order),
        captured_length: decode_u32(field::<4>(header, 8)?, global.byte_order),
        original_length: decode_u32(field::<4>(header, 12)?, global.byte_order),
    };
    if fields.captured_length > global.snaplen {
        return Err(Error::InvalidCapturedLength {
            captured: fields.captured_length,
            snaplen: global.snaplen,
        });
    }
    if fields.original_length < fields.captured_length {
        return Err(Error::InvalidOriginalLength {
            captured: fields.captured_length,
            original: fields.original_length,
        });
    }
    if fields.captured_length > MAX_FRAME_LENGTH {
        return Err(Error::Frame(FrameError::FrameTooLong {
            length: usize::try_from(fields.captured_length).unwrap_or(usize::MAX),
            max: usize::try_from(MAX_FRAME_LENGTH).unwrap_or(usize::MAX),
        }));
    }
    let subsecond_limit = if global.nanosecond_timestamps {
        1_000_000_000
    } else {
        1_000_000
    };
    if fields.fraction >= subsecond_limit {
        return Err(Error::InvalidTimestampFraction {
            fraction: fields.fraction,
            nanoseconds: global.nanosecond_timestamps,
        });
    }
    Ok(fields)
}

const fn timestamp_resolution(nanoseconds: bool) -> TimestampResolution {
    if nanoseconds {
        TimestampResolution::NANOSECOND
    } else {
        TimestampResolution::MICROSECOND
    }
}

#[inline]
fn read_chunk<R: Read>(reader: &mut R, destination: &mut [u8]) -> Result<usize, Error> {
    let read = match reader.read(destination) {
        Ok(read) => read,
        Err(error) => retry_interrupted(reader, destination, error)?,
    };
    if read > destination.len() {
        return Err(Error::ReaderContractViolation {
            returned: read,
            requested: destination.len(),
        });
    }
    Ok(read)
}

// Keep error handling out of the common buffered read. The first failed call
// counts toward the limit and a successful short read starts a fresh budget
#[cold]
fn retry_interrupted(
    reader: &mut impl Read,
    destination: &mut [u8],
    mut error: io::Error,
) -> Result<usize, Error> {
    for interrupted in 1..=MAX_CONSECUTIVE_INTERRUPTS {
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(Error::Io(error));
        }
        if interrupted == MAX_CONSECUTIVE_INTERRUPTS {
            break;
        }
        match reader.read(destination) {
            Ok(read) => return Ok(read),
            Err(next) => error = next,
        }
    }
    Err(Error::InterruptedLimitExceeded {
        limit: MAX_CONSECUTIVE_INTERRUPTS,
    })
}

pub fn read_exact_counted<R: Read>(
    reader: &mut R,
    destination: &mut [u8],
    processed: &mut u64,
    section: &'static str,
    max_input_bytes: u64,
) -> Result<(), Error> {
    let end = checked_input_end(*processed, destination.len(), max_input_bytes)?;
    read_body(reader, destination, section)?;
    *processed = end;
    Ok(())
}

// Check the whole body before allocation. Overflow saturates above every legal input limit
// because CaptureLimits caps the input at the largest signed file offset
#[inline]
pub fn checked_input_end(processed: u64, length: usize, limit: u64) -> Result<u64, Error> {
    let attempted = processed.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
    if attempted > limit {
        return Err(Error::InputLimitExceeded { attempted, limit });
    }
    Ok(attempted)
}

// The caller commits the validated end offset only on success. A short body is terminal
#[inline]
pub fn read_body<R: Read>(
    reader: &mut R,
    destination: &mut [u8],
    section: &'static str,
) -> Result<(), Error> {
    let expected = destination.len();
    let mut remaining = destination;
    while !remaining.is_empty() {
        let read = read_chunk(reader, remaining)?;
        if read == 0 {
            return Err(Error::UnexpectedEof {
                section,
                expected,
                received: expected - remaining.len(),
            });
        }
        remaining = remaining.split_at_mut(read).1;
    }
    Ok(())
}
