//! PE COFF/optional header parsing, section mapping, and top-level report assembly

use super::tables::{parse_exports, parse_imports};
use crate::artifact::{
    ArtifactError, ArtifactFormat, ArtifactReference, ArtifactReport, ArtifactSection, EntryPoint,
    FileMapping, MAX_REFERENCES, MAX_SECTIONS,
    bytes::{Endian, machine_name, range, slice, u16_at, u32_at, u64_at},
    inspect::{Admission, InspectMemoryError, array_bytes},
    model::map_address,
};

const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const PE32_MAGIC: u16 = 0x010b;
const PE64_MAGIC: u16 = 0x020b;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const RETAINED_DIRECTORY_COUNT: usize = 2;

#[derive(Clone, Copy)]
pub(super) struct DataDirectory {
    pub(super) rva: u32,
    pub(super) size: u32,
}

pub(super) struct PeImage {
    pub(super) is_64: bool,
    pub(super) machine: u16,
    pub(super) image_base: u64,
    pub(super) entry_rva: u32,
    pub(super) directories: Vec<DataDirectory>,
    pub(super) sections: Vec<ArtifactSection>,
    pub(super) mappings: Vec<FileMapping>,
}

struct CoffHeader {
    machine: u16,
    section_count: usize,
    optional_offset: usize,
    optional_size: usize,
    section_table_offset: usize,
}

struct OptionalHeader {
    is_64: bool,
    image_base: u64,
    entry_rva: u32,
    size_of_headers: usize,
    directories: Vec<DataDirectory>,
}

/// Parse PE headers, sections, exports, and imports
pub(in crate::artifact) fn parse(
    bytes: &[u8],
    admission: &mut Admission,
) -> Result<ArtifactReport, InspectMemoryError> {
    let image = read_image(bytes, admission)?;
    let mut reference_text_bytes = 0_usize;
    let mut references = parse_exports(bytes, &image, &mut reference_text_bytes, admission)?;
    let remaining_references = MAX_REFERENCES.saturating_sub(references.len());
    let mut imports = parse_imports(
        bytes,
        &image,
        remaining_references,
        &mut reference_text_bytes,
        admission,
    )?;
    if references.is_empty() {
        let empty_bytes = array_bytes::<ArtifactReference>(references.capacity())?;
        drop(references);
        admission.release(empty_bytes)?;
        // A PE without exports can keep the import buffer directly
        references = imports;
    } else {
        admission.grow_vec(&mut references, imports.len())?;
        references.append(&mut imports);
        let import_bytes = array_bytes::<ArtifactReference>(imports.capacity())?;
        drop(imports);
        admission.release(import_bytes)?;
    }
    let entrypoint = if image.entry_rva == 0 {
        None
    } else {
        let address = image
            .image_base
            .checked_add(u64::from(image.entry_rva))
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE entry address",
            })?;
        let file_offset = map_address(&image.mappings, address, 1, true)?;
        Some(EntryPoint {
            address,
            file_offset: Some(file_offset),
        })
    };
    let directory_bytes = array_bytes::<DataDirectory>(image.directories.capacity())?;
    // The report keeps sections and mappings, while directory records can be dropped
    drop(image.directories);
    admission.release(directory_bytes)?;
    let mut limitations = admission.vec(3)?;
    limitations.extend_from_slice(&[
        "PE import and export names are static table observations and do not establish executed behavior",
        "PE section mappings include file-backed raw bytes only",
    ]);
    Ok(ArtifactReport {
        format: ArtifactFormat::PortableExecutable,
        sha256: String::new(),
        machine: image.machine,
        architecture: machine_name(ArtifactFormat::PortableExecutable, image.machine, admission)?,
        bitness: if image.is_64 { 64 } else { 32 },
        entrypoint,
        sections: image.sections,
        mappings: image.mappings,
        references,
        limitations,
    })
}

fn read_image(bytes: &[u8], admission: &mut Admission) -> Result<PeImage, InspectMemoryError> {
    let coff = read_coff_header(bytes)?;
    let optional =
        read_optional_header(bytes, coff.optional_offset, coff.optional_size, admission)?;
    let (sections, mappings) = read_sections(
        bytes,
        coff.section_table_offset,
        coff.section_count,
        optional.image_base,
        optional.size_of_headers,
        admission,
    )?;
    Ok(PeImage {
        is_64: optional.is_64,
        machine: coff.machine,
        image_base: optional.image_base,
        entry_rva: optional.entry_rva,
        directories: optional.directories,
        sections,
        mappings,
    })
}

fn read_coff_header(bytes: &[u8]) -> Result<CoffHeader, ArtifactError> {
    let pe_header_offset = usize::try_from(u32_at(bytes, 0x3c, Endian::Little)?).map_err(|_| {
        ArtifactError::InvalidHeader {
            field: "PE header offset",
        }
    })?;
    if slice(bytes, pe_header_offset, PE_SIGNATURE.len())? != PE_SIGNATURE {
        return Err(ArtifactError::InvalidHeader {
            field: "PE signature",
        });
    }
    let coff_offset =
        pe_header_offset
            .checked_add(PE_SIGNATURE.len())
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE COFF header offset",
            })?;
    slice(bytes, coff_offset, 20)?;
    let machine = u16_at(bytes, coff_offset, Endian::Little)?;
    let section_count = usize::from(u16_at(bytes, coff_offset + 2, Endian::Little)?);
    if section_count > MAX_SECTIONS {
        return Err(ArtifactError::LimitExceeded {
            field: "PE sections",
            maximum: MAX_SECTIONS,
        });
    }
    let optional_size = usize::from(u16_at(bytes, coff_offset + 16, Endian::Little)?);
    let optional_offset = coff_offset
        .checked_add(20)
        .ok_or(ArtifactError::InvalidHeader {
            field: "PE optional header offset",
        })?;
    let optional_end =
        optional_offset
            .checked_add(optional_size)
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE optional header offset",
            })?;
    Ok(CoffHeader {
        machine,
        section_count,
        optional_offset,
        optional_size,
        section_table_offset: optional_end,
    })
}

fn read_optional_header(
    bytes: &[u8],
    optional_offset: usize,
    optional_size: usize,
    admission: &mut Admission,
) -> Result<OptionalHeader, InspectMemoryError> {
    slice(bytes, optional_offset, optional_size)?;
    let magic = u16_at(bytes, optional_offset, Endian::Little)?;
    let (is_64, directory_offset, directory_count_offset, base_optional_size) = match magic {
        PE32_MAGIC => (false, 96_usize, 92_usize, 96_usize),
        PE64_MAGIC => (true, 112_usize, 108_usize, 112_usize),
        _ => {
            return Err(ArtifactError::InvalidHeader {
                field: "PE optional header magic",
            }
            .into());
        }
    };
    if optional_size < base_optional_size {
        return Err(ArtifactError::InvalidHeader {
            field: "PE optional header size",
        }
        .into());
    }
    let entry_rva = u32_at(bytes, optional_offset + 16, Endian::Little)?;
    let image_base = if is_64 {
        u64_at(bytes, optional_offset + 24, Endian::Little)?
    } else {
        u64::from(u32_at(bytes, optional_offset + 28, Endian::Little)?)
    };
    let size_of_headers = usize::try_from(u32_at(bytes, optional_offset + 60, Endian::Little)?)
        .map_err(|_| ArtifactError::InvalidHeader {
            field: "PE headers size",
        })?;
    if size_of_headers == 0 || size_of_headers > bytes.len() {
        return Err(ArtifactError::InvalidHeader {
            field: "PE headers size",
        }
        .into());
    }
    let directories = read_directories(
        bytes,
        optional_offset,
        optional_size,
        directory_offset,
        directory_count_offset,
        admission,
    )?;
    Ok(OptionalHeader {
        is_64,
        image_base,
        entry_rva,
        size_of_headers,
        directories,
    })
}

fn read_directories(
    bytes: &[u8],
    optional_offset: usize,
    optional_size: usize,
    directory_offset: usize,
    directory_count_offset: usize,
    admission: &mut Admission,
) -> Result<Vec<DataDirectory>, InspectMemoryError> {
    let directory_count = usize::try_from(u32_at(
        bytes,
        optional_offset + directory_count_offset,
        Endian::Little,
    )?)
    .map_err(|_| ArtifactError::InvalidHeader {
        field: "PE directory count",
    })?;
    let available_directory_bytes =
        optional_size
            .checked_sub(directory_offset)
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE directory table",
            })?;
    let available_directory_count = available_directory_bytes / 8;
    if directory_count > available_directory_count {
        return Err(ArtifactError::InvalidHeader {
            field: "PE directory count",
        }
        .into());
    }
    let retained_count = directory_count.min(RETAINED_DIRECTORY_COUNT);
    let mut directories = admission.vec(retained_count)?;
    for index in 0..retained_count {
        let offset = optional_offset
            .checked_add(directory_offset)
            .and_then(|base| base.checked_add(index.checked_mul(8)?))
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE directory offset",
            })?;
        directories.push(DataDirectory {
            rva: u32_at(bytes, offset, Endian::Little)?,
            size: u32_at(bytes, offset + 4, Endian::Little)?,
        });
    }
    Ok(directories)
}

fn read_sections(
    bytes: &[u8],
    table_offset: usize,
    count: usize,
    image_base: u64,
    size_of_headers: usize,
    admission: &mut Admission,
) -> Result<(Vec<ArtifactSection>, Vec<FileMapping>), InspectMemoryError> {
    let table_size = count.checked_mul(40).ok_or(ArtifactError::InvalidHeader {
        field: "PE section table size",
    })?;
    range(table_offset, table_size, bytes.len())?;
    let mut sections = admission.vec(count)?;
    let mut mappings = Vec::new();
    for index in 0..count {
        let offset = table_offset
            .checked_add(index.checked_mul(40).ok_or(ArtifactError::InvalidHeader {
                field: "PE section header offset",
            })?)
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE section header offset",
            })?;
        let (section, mapping) = read_section(bytes, offset, image_base, admission)?;
        sections.push(section);
        if let Some(mapping) = mapping {
            admission.grow_vec(&mut mappings, 1)?;
            mappings.push(mapping);
        }
    }
    if size_of_headers > 0 {
        admission.grow_vec(&mut mappings, 1)?;
        mappings.push(FileMapping {
            address: image_base,
            file_offset: 0,
            file_size: size_of_headers,
            flags: 0,
            executable: false,
        });
    }
    Ok((sections, mappings))
}

fn read_section(
    bytes: &[u8],
    offset: usize,
    image_base: u64,
    admission: &mut Admission,
) -> Result<(ArtifactSection, Option<FileMapping>), InspectMemoryError> {
    let raw_name = slice(bytes, offset, 8)?;
    let name_length = raw_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(raw_name.len());
    let name_bytes = raw_name
        .get(..name_length)
        .ok_or(ArtifactError::InvalidRange {
            offset,
            length: name_length,
            total: bytes.len(),
        })?;
    let name = admission.lossy_string(name_bytes)?;
    let memory_size =
        usize::try_from(u32_at(bytes, offset + 8, Endian::Little)?).map_err(|_| {
            ArtifactError::InvalidHeader {
                field: "PE virtual section size",
            }
        })?;
    let virtual_address = u64::from(u32_at(bytes, offset + 12, Endian::Little)?);
    let file_size = usize::try_from(u32_at(bytes, offset + 16, Endian::Little)?).map_err(|_| {
        ArtifactError::InvalidHeader {
            field: "PE raw section size",
        }
    })?;
    let file_offset =
        usize::try_from(u32_at(bytes, offset + 20, Endian::Little)?).map_err(|_| {
            ArtifactError::InvalidHeader {
                field: "PE raw section offset",
            }
        })?;
    let flags = u64::from(u32_at(bytes, offset + 36, Endian::Little)?);
    let address = image_base
        .checked_add(virtual_address)
        .ok_or(ArtifactError::InvalidHeader {
            field: "PE section address",
        })?;
    if file_size > 0 {
        range(file_offset, file_size, bytes.len())?;
    } else if file_offset > bytes.len() {
        return Err(ArtifactError::InvalidRange {
            offset: file_offset,
            length: 0,
            total: bytes.len(),
        }
        .into());
    }
    let mapping = (file_size > 0).then_some(FileMapping {
        address,
        file_offset,
        file_size,
        flags,
        executable: flags & u64::from(IMAGE_SCN_MEM_EXECUTE) != 0,
    });
    Ok((
        ArtifactSection {
            name,
            address,
            file_offset: (file_size > 0).then_some(file_offset),
            file_size,
            memory_size,
            flags,
        },
        mapping,
    ))
}

pub(super) fn rva_to_offset(
    image: &PeImage,
    rva: u32,
    length: usize,
) -> Result<usize, ArtifactError> {
    let address =
        image
            .image_base
            .checked_add(u64::from(rva))
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE RVA address",
            })?;
    map_address(&image.mappings, address, length, false)
}
