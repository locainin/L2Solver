//! PE import and export directory parsers

use super::headers::{PeImage, rva_to_offset};
use crate::artifact::{
    ArtifactError, ArtifactReference, ArtifactReferenceKind, FileRange, MAX_REFERENCES,
    bytes::{Endian, c_string, charge_reference_text, slice, u16_at, u32_at, u64_at},
    inspect::{Admission, InspectMemoryError},
};

const MAX_IMPORT_NAME_BYTES: usize = 4_096;
const IMPORT_DIRECTORY: usize = 1;
const EXPORT_DIRECTORY: usize = 0;
const IMPORT_DESCRIPTOR_BYTES: usize = 20;

struct ImportReferences<'a> {
    remaining: usize,
    text_bytes: &'a mut usize,
    records: &'a mut Vec<ArtifactReference>,
}

struct ExportTable {
    function_count: usize,
    name_count: usize,
    functions_rva: u32,
    names_rva: u32,
    ordinals_rva: u32,
}

pub(super) fn parse_imports(
    bytes: &[u8],
    image: &PeImage,
    reference_limit: usize,
    reference_text_bytes: &mut usize,
    admission: &mut Admission,
) -> Result<Vec<ArtifactReference>, InspectMemoryError> {
    let Some((directory_offset, descriptor_count)) = import_directory(image)? else {
        return Ok(Vec::new());
    };
    let mut references = Vec::new();
    let mut terminated = false;
    for index in 0..descriptor_count {
        let offset = directory_offset
            .checked_add(index.checked_mul(IMPORT_DESCRIPTOR_BYTES).ok_or(
                ArtifactError::InvalidHeader {
                    field: "PE import descriptor offset",
                },
            )?)
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE import descriptor offset",
            })?;
        let descriptor = slice(bytes, offset, IMPORT_DESCRIPTOR_BYTES)?;
        if descriptor.iter().all(|byte| *byte == 0) {
            terminated = true;
            break;
        }
        let original_thunk = u32_at(bytes, offset, Endian::Little)?;
        let name_rva = u32_at(bytes, offset + 12, Endian::Little)?;
        let first_thunk = u32_at(bytes, offset + 16, Endian::Little)?;
        if name_rva == 0 || first_thunk == 0 {
            return Err(ArtifactError::InvalidHeader {
                field: "PE import descriptor",
            }
            .into());
        }
        let name_offset = rva_to_offset(image, name_rva, 1)?;
        let (library, library_length) =
            c_string(bytes, name_offset, MAX_IMPORT_NAME_BYTES, admission)?;
        let thunk_rva = if original_thunk == 0 {
            first_thunk
        } else {
            original_thunk
        };
        let remaining_records = reference_limit.saturating_sub(references.len());
        let mut import_references = ImportReferences {
            remaining: remaining_records,
            text_bytes: reference_text_bytes,
            records: &mut references,
        };
        parse_thunks(
            bytes,
            image,
            thunk_rva,
            &library,
            FileRange {
                offset: name_offset,
                length: library_length,
            },
            &mut import_references,
            admission,
        )?;
        let library_bytes = library.capacity();
        drop(library);
        admission.release(library_bytes)?;
    }
    if !terminated {
        return Err(ArtifactError::InvalidHeader {
            field: "PE import terminator",
        }
        .into());
    }
    Ok(references)
}

fn import_directory(image: &PeImage) -> Result<Option<(usize, usize)>, InspectMemoryError> {
    let Some(directory) = image.directories.get(IMPORT_DIRECTORY).copied() else {
        return Ok(None);
    };
    if directory.rva == 0 && directory.size == 0 {
        return Ok(None);
    }
    let directory_size =
        usize::try_from(directory.size).map_err(|_| ArtifactError::InvalidHeader {
            field: "PE import directory size",
        })?;
    if directory_size < IMPORT_DESCRIPTOR_BYTES || directory_size % IMPORT_DESCRIPTOR_BYTES != 0 {
        return Err(ArtifactError::InvalidHeader {
            field: "PE import directory size",
        }
        .into());
    }
    let directory_offset = rva_to_offset(image, directory.rva, directory_size)?;
    let descriptor_count = directory_size / IMPORT_DESCRIPTOR_BYTES;
    Ok(Some((directory_offset, descriptor_count)))
}

fn parse_thunks(
    bytes: &[u8],
    image: &PeImage,
    thunk_rva: u32,
    library: &str,
    library_range: FileRange,
    output: &mut ImportReferences<'_>,
    admission: &mut Admission,
) -> Result<(), InspectMemoryError> {
    let width = if image.is_64 { 8_usize } else { 4_usize };
    let ordinal_mask = if image.is_64 {
        1_u64 << 63
    } else {
        1_u64 << 31
    };
    for index in 0..=output.remaining {
        let displacement = index
            .checked_mul(width)
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE thunk offset",
            })?;
        let rva = u32::try_from(displacement)
            .ok()
            .and_then(|delta| thunk_rva.checked_add(delta))
            .ok_or(ArtifactError::InvalidHeader {
                field: "PE thunk RVA",
            })?;
        let offset = rva_to_offset(image, rva, width)?;
        let value = if image.is_64 {
            u64_at(bytes, offset, Endian::Little)?
        } else {
            u64::from(u32_at(bytes, offset, Endian::Little)?)
        };
        if value == 0 {
            return Ok(());
        }
        if index == output.remaining {
            return Err(ArtifactError::LimitExceeded {
                field: "PE import thunks",
                maximum: MAX_REFERENCES,
            }
            .into());
        }
        let (name, name_range) = if value & ordinal_mask != 0 {
            let ordinal = value & 0xffff;
            (admission.number_name("#", ordinal, "")?, None)
        } else {
            let name_rva = u32::try_from(value).map_err(|_| ArtifactError::InvalidHeader {
                field: "PE import name RVA",
            })?;
            let hint_offset = rva_to_offset(image, name_rva, 2)?;
            let name_offset = hint_offset
                .checked_add(2)
                .ok_or(ArtifactError::InvalidHeader {
                    field: "PE import name offset",
                })?;
            let (name, name_length) =
                c_string(bytes, name_offset, MAX_IMPORT_NAME_BYTES, admission)?;
            (
                name,
                Some(FileRange {
                    offset: name_offset,
                    length: name_length,
                }),
            )
        };
        charge_reference_text(output.text_bytes, &name, Some(library))?;
        let retained_library = admission.copy_str(library)?;
        admission.grow_vec(output.records, 1)?;
        output.records.push(ArtifactReference {
            name,
            library: Some(retained_library),
            library_range: Some(library_range),
            kind: ArtifactReferenceKind::Import,
            record_range: FileRange {
                offset,
                length: width,
            },
            name_range,
            address: None,
        });
    }
    Err(ArtifactError::LimitExceeded {
        field: "PE import thunks",
        maximum: MAX_REFERENCES,
    }
    .into())
}

pub(super) fn parse_exports(
    bytes: &[u8],
    image: &PeImage,
    reference_text_bytes: &mut usize,
    admission: &mut Admission,
) -> Result<Vec<ArtifactReference>, InspectMemoryError> {
    let Some(exports) = export_table(bytes, image)? else {
        return Ok(Vec::new());
    };
    let mut references = admission.vec(exports.name_count)?;
    for index in 0..exports.name_count {
        references.push(parse_export(
            bytes,
            image,
            &exports,
            index,
            reference_text_bytes,
            admission,
        )?);
    }
    Ok(references)
}

fn export_table(bytes: &[u8], image: &PeImage) -> Result<Option<ExportTable>, ArtifactError> {
    let Some(directory) = image.directories.get(EXPORT_DIRECTORY).copied() else {
        return Ok(None);
    };
    if directory.rva == 0 && directory.size == 0 {
        return Ok(None);
    }
    if directory.size < 40 {
        return Err(ArtifactError::InvalidHeader {
            field: "PE export directory size",
        });
    }
    let offset = rva_to_offset(image, directory.rva, 40)?;
    let function_count =
        usize::try_from(u32_at(bytes, offset + 20, Endian::Little)?).map_err(|_| {
            ArtifactError::InvalidHeader {
                field: "PE export function count",
            }
        })?;
    let name_count =
        usize::try_from(u32_at(bytes, offset + 24, Endian::Little)?).map_err(|_| {
            ArtifactError::InvalidHeader {
                field: "PE export name count",
            }
        })?;
    if name_count > MAX_REFERENCES || function_count > MAX_REFERENCES {
        return Err(ArtifactError::LimitExceeded {
            field: "PE export records",
            maximum: MAX_REFERENCES,
        });
    }
    Ok(Some(ExportTable {
        function_count,
        name_count,
        functions_rva: u32_at(bytes, offset + 28, Endian::Little)?,
        names_rva: u32_at(bytes, offset + 32, Endian::Little)?,
        ordinals_rva: u32_at(bytes, offset + 36, Endian::Little)?,
    }))
}

fn parse_export(
    bytes: &[u8],
    image: &PeImage,
    exports: &ExportTable,
    index: usize,
    reference_text_bytes: &mut usize,
    admission: &mut Admission,
) -> Result<ArtifactReference, InspectMemoryError> {
    let index_u32 = u32::try_from(index).map_err(|_| ArtifactError::InvalidHeader {
        field: "PE export name index",
    })?;
    let name_pointer_rva = indexed_rva(exports.names_rva, index_u32, 4, "PE export name pointer")?;
    let record_offset = rva_to_offset(image, name_pointer_rva, 4)?;
    let export_name_rva = u32_at(bytes, record_offset, Endian::Little)?;
    let name_offset = rva_to_offset(image, export_name_rva, 1)?;
    let (name, name_length) = c_string(bytes, name_offset, MAX_IMPORT_NAME_BYTES, admission)?;
    charge_reference_text(reference_text_bytes, &name, None)?;
    let ordinal_index = indexed_rva(
        exports.ordinals_rva,
        index_u32,
        2,
        "PE export ordinal index",
    )?;
    let ordinal_offset = rva_to_offset(image, ordinal_index, 2)?;
    let function_index = usize::from(u16_at(bytes, ordinal_offset, Endian::Little)?);
    if function_index >= exports.function_count {
        return Err(ArtifactError::InvalidHeader {
            field: "PE export ordinal",
        }
        .into());
    }
    let function_index =
        u32::try_from(function_index).map_err(|_| ArtifactError::InvalidHeader {
            field: "PE export function index",
        })?;
    let function_index_rva = indexed_rva(
        exports.functions_rva,
        function_index,
        4,
        "PE export function index",
    )?;
    let function_offset = rva_to_offset(image, function_index_rva, 4)?;
    let function_rva = u32_at(bytes, function_offset, Endian::Little)?;
    Ok(ArtifactReference {
        name,
        library: None,
        library_range: None,
        kind: ArtifactReferenceKind::Symbol,
        record_range: FileRange {
            offset: record_offset,
            length: 4,
        },
        name_range: Some(FileRange {
            offset: name_offset,
            length: name_length,
        }),
        address: image.image_base.checked_add(u64::from(function_rva)),
    })
}

fn indexed_rva(
    base: u32,
    index: u32,
    width: u32,
    field: &'static str,
) -> Result<u32, ArtifactError> {
    let displacement = index
        .checked_mul(width)
        .ok_or(ArtifactError::InvalidHeader { field })?;
    base.checked_add(displacement)
        .ok_or(ArtifactError::InvalidHeader { field })
}
