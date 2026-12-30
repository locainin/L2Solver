use crc32fast::hash;
use flate2::{Compression, write::DeflateEncoder};
use std::error::Error;
use std::io::Write;

pub(super) fn entry_count_limited_zip() -> Vec<u8> {
    let mut bytes = b"PK\x03\x04PK\x05\x06\0\0\0\0".to_vec();
    push_u16s(&mut bytes, &[4097, 4097]);
    bytes.extend_from_slice(&[0_u8; 10]);
    bytes
}

pub(super) struct FixtureEntry<'a> {
    name: &'a [u8],
    uncompressed_size: usize,
    compressed_bytes: Vec<u8>,
    compressed_size: Option<usize>,
    method: u16,
    flags: u16,
    crc32: u32,
    descriptor: Option<FixtureDataDescriptor>,
}

#[derive(Clone, Copy)]
pub(super) enum DescriptorFormat {
    ClassicSigned,
    ClassicUnsigned,
}

#[derive(Clone, Copy)]
struct FixtureDataDescriptor {
    format: DescriptorFormat,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
}

impl<'a> FixtureEntry<'a> {
    pub(super) fn stored(name: &'a [u8], content: &'a [u8]) -> Self {
        Self::new(name, content, content.to_vec(), 0)
    }

    pub(super) fn deflated(name: &'a [u8], content: &[u8], compressed_bytes: Vec<u8>) -> Self {
        Self::new(name, content, compressed_bytes, 8)
    }

    fn new(name: &'a [u8], content: &[u8], compressed_bytes: Vec<u8>, method: u16) -> Self {
        Self {
            name,
            uncompressed_size: content.len(),
            compressed_bytes,
            compressed_size: None,
            method,
            flags: 0,
            crc32: hash(content),
            descriptor: None,
        }
    }

    pub(super) const fn with_method(mut self, method: u16) -> Self {
        self.method = method;
        self
    }

    pub(super) const fn with_crc(mut self, crc32: u32) -> Self {
        self.crc32 = crc32;
        self
    }

    pub(super) const fn with_declared_sizes(
        mut self,
        compressed_size: usize,
        expanded_size: usize,
    ) -> Self {
        self.compressed_size = Some(compressed_size);
        self.uncompressed_size = expanded_size;
        self
    }

    pub(super) const fn with_end_marker(mut self) -> Self {
        self.flags |= 2;
        self
    }

    pub(super) const fn encrypted(mut self) -> Self {
        self.flags |= 1;
        self
    }

    pub(super) fn with_data_descriptor(self, format: DescriptorFormat) -> Self {
        let compressed = self.compressed_size.unwrap_or(self.compressed_bytes.len());
        let crc = self.crc32;
        let uncompressed = u32::try_from(self.uncompressed_size).unwrap_or(u32::MAX);
        self.with_data_descriptor_values(
            format,
            crc,
            u32::try_from(compressed).unwrap_or(u32::MAX),
            uncompressed,
        )
    }

    pub(super) const fn with_data_descriptor_values(
        mut self,
        format: DescriptorFormat,
        crc32: u32,
        compressed_size: u32,
        uncompressed_size: u32,
    ) -> Self {
        self.flags |= 1 << 3;
        self.descriptor = Some(FixtureDataDescriptor {
            format,
            crc32,
            compressed_size,
            uncompressed_size,
        });
        self
    }
}

pub(super) fn deflate(content: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content)?;
    Ok(encoder.finish()?)
}

pub(super) fn build_zip(entries: &[FixtureEntry<'_>]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let local_offset = u32::try_from(archive.len())?;
        let comp = u32::try_from(
            entry
                .compressed_size
                .unwrap_or(entry.compressed_bytes.len()),
        )?;
        let uncomp = u32::try_from(entry.uncompressed_size)?;
        let name_len = u16::try_from(entry.name.len())?;

        push_u32s(&mut archive, &[0x0403_4b50]);
        push_u16s(&mut archive, &[20, entry.flags, entry.method, 0, 0]);
        let header_fields = if entry.descriptor.is_some() {
            [0, 0, 0]
        } else {
            [entry.crc32, comp, uncomp]
        };
        push_u32s(&mut archive, &header_fields);
        push_u16s(&mut archive, &[name_len, 0]);
        archive.extend_from_slice(entry.name);
        archive.extend_from_slice(&entry.compressed_bytes);
        if let Some(d) = entry.descriptor {
            if matches!(d.format, DescriptorFormat::ClassicSigned) {
                push_u32s(&mut archive, &[0x0807_4b50]);
            }
            push_u32s(
                &mut archive,
                &[d.crc32, d.compressed_size, d.uncompressed_size],
            );
        }

        push_u32s(&mut central, &[0x0201_4b50]);
        push_u16s(&mut central, &[20, 20, entry.flags, entry.method, 0, 0]);
        push_u32s(&mut central, &[entry.crc32, comp, uncomp]);
        push_u16s(&mut central, &[name_len, 0, 0, 0, 0]);
        push_u32s(&mut central, &[0, local_offset]);
        central.extend_from_slice(entry.name);
    }
    let cd_offset = u32::try_from(archive.len())?;
    let cd_size = u32::try_from(central.len())?;
    archive.extend_from_slice(&central);
    write_eocd(
        &mut archive,
        u16::try_from(entries.len())?,
        cd_size,
        cd_offset,
    );
    Ok(archive)
}

pub(super) fn append_central_record(
    archive: &mut Vec<u8>,
    record: &[u8],
) -> Result<(), Box<dyn Error>> {
    let eocd = archive.len().checked_sub(22).ok_or("ZIP EOCD is missing")?;
    insert_central_record(archive, eocd, eocd, record)
}

pub(super) fn prepend_central_record(
    archive: &mut Vec<u8>,
    record: &[u8],
) -> Result<(), Box<dyn Error>> {
    let eocd = archive.len().checked_sub(22).ok_or("ZIP EOCD is missing")?;
    let directory_offset = usize::try_from(read_u32(archive, eocd + 16)?)?;
    insert_central_record(archive, directory_offset, eocd, record)
}

fn insert_central_record(
    archive: &mut Vec<u8>,
    insert_at: usize,
    old_eocd: usize,
    record: &[u8],
) -> Result<(), Box<dyn Error>> {
    let new_size = read_u32(archive, old_eocd + 12)?
        .checked_add(u32::try_from(record.len())?)
        .ok_or("ZIP central directory size overflowed")?;
    archive.splice(insert_at..insert_at, record.iter().copied());
    let new_eocd = old_eocd
        .checked_add(record.len())
        .ok_or("ZIP EOCD offset overflowed")?;
    archive
        .get_mut(new_eocd + 12..new_eocd + 16)
        .ok_or("ZIP central directory size is missing")?
        .copy_from_slice(&new_size.to_le_bytes());
    Ok(())
}

pub(super) fn add_optional_zip64_footer(archive: &mut Vec<u8>) -> Result<(), Box<dyn Error>> {
    let eocd = archive.len().checked_sub(22).ok_or("ZIP EOCD is missing")?;
    let entries = u64::from(u16::from_le_bytes(
        archive
            .get(eocd + 10..eocd + 12)
            .ok_or("ZIP entry count is missing")?
            .try_into()?,
    ));
    let cd_size = u64::from(read_u32(archive, eocd + 12)?);
    let cd_offset = u64::from(read_u32(archive, eocd + 16)?);
    let mut footer = Vec::new();
    write_zip64_eocd_and_locator(
        &mut footer,
        entries,
        cd_size,
        cd_offset,
        u64::try_from(eocd)?,
    );
    archive.splice(eocd..eocd, footer);
    Ok(())
}

pub(super) fn zip64_count_archive(entry_count: u64) -> Vec<u8> {
    let mut archive = Vec::new();
    write_zip64_eocd_and_locator(&mut archive, entry_count, 0, 0, 0);
    write_eocd(&mut archive, u16::MAX, u32::MAX, u32::MAX);
    archive
}

pub(super) fn zip64_data_descriptor_archive(
    name: &[u8],
    content: &[u8],
    signed: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut archive = Vec::new();
    let name_len = u16::try_from(name.len())?;
    let size = u64::try_from(content.len())?;
    let checksum = hash(content);

    // ZIP64 local sizes use sentinel values and zero-valued size placeholders with bit 3
    push_u32s(&mut archive, &[0x0403_4b50]);
    push_u16s(&mut archive, &[45, 1 << 3, 0, 0, 0]);
    push_u32s(&mut archive, &[0, u32::MAX, u32::MAX]);
    push_u16s(&mut archive, &[name_len, 20]);
    archive.extend_from_slice(name);
    push_u16s(&mut archive, &[0x0001, 16]);
    push_u64s(&mut archive, &[0, 0]);
    archive.extend_from_slice(content);
    if signed {
        push_u32s(&mut archive, &[0x0807_4b50]);
    }
    push_u32s(&mut archive, &[checksum]);
    push_u64s(&mut archive, &[size, size]);

    let cd_offset = u64::try_from(archive.len())?;
    let mut cd = Vec::new();
    push_u32s(&mut cd, &[0x0201_4b50]);
    push_u16s(&mut cd, &[45, 45, 1 << 3, 0, 0, 0]);
    push_u32s(&mut cd, &[checksum, u32::MAX, u32::MAX]);
    push_u16s(&mut cd, &[name_len, 28, 0, 0, 0]);
    push_u32s(&mut cd, &[0, u32::MAX]);
    cd.extend_from_slice(name);
    push_u16s(&mut cd, &[0x0001, 24]);
    push_u64s(&mut cd, &[size, size, 0]);
    let cd_size = u64::try_from(cd.len())?;
    archive.extend_from_slice(&cd);

    let zip64_eocd_offset = u64::try_from(archive.len())?;
    write_zip64_eocd_and_locator(&mut archive, 1, cd_size, cd_offset, zip64_eocd_offset);
    write_eocd(&mut archive, u16::MAX, u32::MAX, u32::MAX);
    Ok(archive)
}

fn write_zip64_eocd_and_locator(
    out: &mut Vec<u8>,
    entries: u64,
    cd_size: u64,
    cd_offset: u64,
    eocd_offset: u64,
) {
    push_u32s(out, &[0x0606_4b50]);
    push_u64s(out, &[44]);
    push_u16s(out, &[45, 45]);
    push_u32s(out, &[0, 0]);
    push_u64s(out, &[entries, entries, cd_size, cd_offset]);
    push_u32s(out, &[0x0706_4b50, 0]);
    push_u64s(out, &[eocd_offset]);
    push_u32s(out, &[1]);
}

fn write_eocd(out: &mut Vec<u8>, entries: u16, cd_size: u32, cd_offset: u32) {
    push_u32s(out, &[0x0605_4b50]);
    push_u16s(out, &[0, 0, entries, entries]);
    push_u32s(out, &[cd_size, cd_offset]);
    push_u16s(out, &[0]);
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Box<dyn Error>> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or("ZIP field is missing")?
            .try_into()?,
    ))
}

fn push_u16s(out: &mut Vec<u8>, values: &[u16]) {
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_u32s(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_u64s(out: &mut Vec<u8>, values: &[u64]) {
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
}
