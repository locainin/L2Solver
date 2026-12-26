use super::{
    model::{MftRecord, MftReport, MftVisitError, empty_report},
    record::{FILE_RECORD_HEADER_SIZE, NTFS_SECTOR_SIZE, apply_fixups_in_place, parse_record},
};
use crate::endpoint::common::{
    EndpointImportError, MAX_ENDPOINT_RECORDS, error, read_bytes, read_u32,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom},
};

const MAX_MFT_DETAIL_BYTES: usize = 16 * 1024 * 1024;

/// Parse raw consecutive NTFS MFT FILE records
///
/// Multi-sector update sequence fixups are checked before attributes are read
/// The report keeps timestamps in their original FILETIME tick units
///
/// # Errors
/// Rejects malformed record sizes, update sequence arrays, attributes, and names
pub fn parse_mft(bytes: &[u8]) -> Result<MftReport, EndpointImportError> {
    parse_mft_reader(Cursor::new(bytes))
}

/// Parse raw MFT records from a reader with bounded per-record memory
///
/// The complete stream is hashed while only a bounded number of records are retained
///
/// # Errors
/// Rejects malformed records, partial slots, or reader failures
pub fn parse_mft_reader<R: Read>(mut reader: R) -> Result<MftReport, EndpointImportError> {
    let mut retained_bytes = 0_usize;
    let (mut report, source_sha256, source_length) =
        stream_mft_records(&mut reader, "", |report, record| {
            retain_record(report, record, &mut retained_bytes);
            Ok::<(), EndpointImportError>(())
        })?;
    report.source_sha256 = source_sha256;
    report.source_length = source_length;
    assign_source_identity(&mut report);
    report.complete = report.omitted_records == 0 && report.reference_checks_omitted == 0;
    Ok(report)
}

/// Stream every valid MFT record after hashing and validating the source
///
/// The reader is rewound after hashing. A second digest detects source changes during parsing
///
/// # Errors
/// Rejects malformed records, source changes, reader failures, or visitor write failures
pub fn visit_mft_records<R, F>(reader: &mut R, mut visitor: F) -> Result<MftReport, MftVisitError>
where
    R: Read + Seek,
    F: FnMut(&MftRecord) -> io::Result<()>,
{
    let (expected_source, expected_length) = hash_reader(reader)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|read_error| source_read_error(&read_error))?;
    let (mut report, second_source, second_length) =
        stream_mft_records(reader, &expected_source, |report, record| {
            report.streamed_records = report.streamed_records.saturating_add(1);
            visitor(&record).map_err(MftVisitError::Visitor)
        })?;
    if second_length != expected_length || second_source != expected_source {
        return Err(MftVisitError::SourceChanged);
    }
    report.source_sha256 = expected_source;
    report.source_length = expected_length;
    report.complete = report.reference_checks_omitted == 0;
    Ok(report)
}

fn stream_mft_records<R, E, F>(
    reader: &mut R,
    source: &str,
    mut on_record: F,
) -> Result<(MftReport, String, u64), E>
where
    R: Read,
    E: From<EndpointImportError>,
    F: FnMut(&mut MftReport, MftRecord) -> Result<(), E>,
{
    let mut next_header = read_record_header(reader)?;
    let first_header = next_header
        .as_ref()
        .ok_or_else(|| error("MFT input does not begin with a FILE record"))?;
    let (record_size, record_size_field) = record_size_from_header(first_header)?;
    let mut report = empty_report(record_size_field);
    let mut hasher = Sha256::new();
    let mut source_length = 0_u64;
    let mut record_offset = 0_usize;
    let mut references = HashSet::new();
    let mut record_buffer = vec![0_u8; record_size];
    while let Some(header) = next_header.take() {
        read_stream_record(reader, header, &mut record_buffer, &mut hasher)?;
        source_length = checked_mft_length(source_length, record_size)?;
        if record_buffer.iter().all(|byte| *byte == 0) {
            report.empty_slots = report.empty_slots.saturating_add(1);
        } else {
            // Fixups mutate the reused buffer in place after raw bytes were hashed
            apply_fixups_in_place(&mut record_buffer)?;
            let record = parse_record(&record_buffer, record_offset, source)?;
            check_reference(&mut references, &mut report, record.file_reference)?;
            report.records_seen = report.records_seen.saturating_add(1);
            if record.timestamps_differ_from_file_name {
                report.timestamp_differences = report.timestamp_differences.saturating_add(1);
            }
            on_record(&mut report, record)?;
        }
        record_offset = record_offset
            .checked_add(record_size)
            .ok_or_else(|| error("MFT record offset overflows"))?;
        next_header = read_record_header(reader)?;
    }
    Ok((
        report,
        format!("sha256:{}", l2_core::hex::encode_hex(&hasher.finalize())),
        source_length,
    ))
}

fn hash_reader<R: Read + Seek>(reader: &mut R) -> Result<(String, u64), MftVisitError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|read_error| source_read_error(&read_error))?;
    let mut hasher = Sha256::new();
    let mut source_length = 0_u64;
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|read_error| source_read_error(&read_error))?;
        if count == 0 {
            break;
        }
        let bytes = buffer
            .get(..count)
            .ok_or_else(|| MftVisitError::Source(error("MFT hash read range is invalid")))?;
        hasher.update(bytes);
        source_length = source_length
            .checked_add(
                u64::try_from(count)
                    .map_err(|_| MftVisitError::Source(error("MFT hash length exceeds u64")))?,
            )
            .ok_or_else(|| MftVisitError::Source(error("MFT source length overflows u64")))?;
    }
    Ok((
        format!("sha256:{}", l2_core::hex::encode_hex(&hasher.finalize())),
        source_length,
    ))
}

fn source_read_error(read_error: &io::Error) -> MftVisitError {
    MftVisitError::Source(error(&format!("MFT source read failed: {read_error}")))
}

fn checked_mft_length(length: u64, record_size: usize) -> Result<u64, EndpointImportError> {
    length
        .checked_add(u64::try_from(record_size).map_err(|_| error("MFT record size exceeds u64"))?)
        .ok_or_else(|| error("MFT source length overflows u64"))
}

fn check_reference(
    references: &mut HashSet<u64>,
    report: &mut MftReport,
    reference: u64,
) -> Result<(), EndpointImportError> {
    if references.len() >= MAX_ENDPOINT_RECORDS {
        report.reference_checks_omitted = report.reference_checks_omitted.saturating_add(1);
    } else if !references.insert(reference) {
        return Err(error("MFT file reference number is duplicated"));
    }
    Ok(())
}

fn read_record_header<R: Read>(
    reader: &mut R,
) -> Result<Option<[u8; FILE_RECORD_HEADER_SIZE]>, EndpointImportError> {
    let mut header = [0_u8; FILE_RECORD_HEADER_SIZE];
    let mut read_length = 0_usize;
    while read_length < header.len() {
        let destination = header
            .get_mut(read_length..)
            .ok_or_else(|| error("MFT header read range is invalid"))?;
        match reader.read(destination) {
            Ok(0) if read_length == 0 => return Ok(None),
            Ok(0) => return Err(error("MFT input ends within a record header")),
            Ok(count) => {
                read_length = read_length
                    .checked_add(count)
                    .ok_or_else(|| error("MFT header read length overflows"))?;
            }
            Err(read_error) if read_error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(error("MFT header read failed")),
        }
    }
    Ok(Some(header))
}

fn record_size_from_header(
    header: &[u8; FILE_RECORD_HEADER_SIZE],
) -> Result<(usize, u32), EndpointImportError> {
    if read_bytes(header, 0, 4)? != b"FILE" {
        return Err(error("MFT input does not begin with a FILE record"));
    }
    let record_size_field = read_u32(header, 28)?;
    let record_size = usize::try_from(record_size_field)
        .map_err(|_| error("MFT record size exceeds the platform limit"))?;
    if !(NTFS_SECTOR_SIZE..=65_536).contains(&record_size) || !record_size.is_power_of_two() {
        return Err(error("MFT record size is invalid"));
    }
    Ok((record_size, record_size_field))
}

fn read_stream_record<R: Read>(
    reader: &mut R,
    header: [u8; FILE_RECORD_HEADER_SIZE],
    record: &mut [u8],
    hasher: &mut Sha256,
) -> Result<(), EndpointImportError> {
    let header_region = record
        .get_mut(..FILE_RECORD_HEADER_SIZE)
        .ok_or_else(|| error("MFT record header destination is invalid"))?;
    header_region.copy_from_slice(&header);
    let body = record
        .get_mut(FILE_RECORD_HEADER_SIZE..)
        .ok_or_else(|| error("MFT record body destination is invalid"))?;
    reader
        .read_exact(body)
        .map_err(|_| error("MFT input ends within a record body"))?;
    hasher.update(record);
    Ok(())
}

fn assign_source_identity(report: &mut MftReport) {
    for record in &mut report.records {
        record.source_range.source.clone_from(&report.source_sha256);
        if let Some(range) = record.standard_information_range.as_mut() {
            range.source.clone_from(&report.source_sha256);
        }
        for file_name in &mut record.file_names {
            file_name
                .source_range
                .source
                .clone_from(&report.source_sha256);
        }
    }
}

fn retain_record(report: &mut MftReport, record: MftRecord, retained_bytes: &mut usize) {
    let record_bytes = usize::try_from(record.source_range.length);
    if report.records.len() < MAX_ENDPOINT_RECORDS
        && let Ok(record_bytes) = record_bytes
        && record_bytes <= MAX_MFT_DETAIL_BYTES.saturating_sub(*retained_bytes)
    {
        *retained_bytes = retained_bytes.saturating_add(record_bytes);
        report.records.push(record);
    } else {
        report.omitted_records = report.omitted_records.saturating_add(1);
    }
}
