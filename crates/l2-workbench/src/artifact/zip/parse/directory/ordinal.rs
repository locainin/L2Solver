//! Expose one previously checked central record at a time when names repeat

use super::{
    CENTRAL_ARCHIVE_EXTRA_SIGNATURE, CENTRAL_FILE_HEADER_SIGNATURE, CENTRAL_FILE_HEADER_SIZE,
    DirectoryLayout, Reader, View, ZipArchive, ZipArtifactError,
    central_file_header_size_from_slice, central_variable_record_size, read_u16, read_u32,
    slice_u32_le,
};
use crate::artifact::zip::view::Patch;
use std::{
    cmp::Ordering,
    io::{Read, Seek},
    ops::Range,
};
use zip::read::{ArchiveOffset, Config};

type Archive<'a, R> = ZipArchive<Reader<'a, R>>;

pub(in crate::artifact::zip::parse) struct Directory<'a, R> {
    archive: Archive<'a, R>,
    view: &'a View<R>,
    records: Vec<Range<usize>>,
}

impl<'a, R: Read + Seek> Directory<'a, R> {
    pub(super) fn new(
        view: &'a View<R>,
        archive: Archive<'a, R>,
        layout: DirectoryLayout,
        count: usize,
    ) -> Result<Self, ZipArtifactError> {
        // The ZIP library indexes by name. A smaller index than the independently
        // counted directory means an entry would be silently replaced
        let records = match archive.len().cmp(&count) {
            Ordering::Less => record_ranges(view, layout, count)?,
            Ordering::Equal => Vec::new(),
            Ordering::Greater => return Err(ZipArtifactError::InvalidArchive),
        };
        Ok(Self {
            archive,
            view,
            records,
        })
    }

    pub(super) fn original_name(
        &self,
        ordinal: usize,
    ) -> Result<Option<Vec<u8>>, ZipArtifactError> {
        // Unicode extra fields can collapse distinct names to a common alias.
        // Preserve the bytes from the selected central record as evidence
        let Some(record) = self.records.get(ordinal) else {
            return Ok(None);
        };
        let start = record.start + CENTRAL_FILE_HEADER_SIZE;
        let size = usize::from(
            read_u16(self.view, record.start + 28).ok_or(ZipArtifactError::InvalidArchive)?,
        );
        self.view
            .get(start..start + size)
            .map(Some)
            .ok_or(ZipArtifactError::InvalidArchive)
    }

    pub(in crate::artifact::zip::parse) fn offset(&self) -> u64 {
        self.archive.offset()
    }

    pub(in crate::artifact::zip::parse) fn select(
        &mut self,
        ordinal: usize,
    ) -> Result<(&mut Archive<'a, R>, usize), ZipArtifactError> {
        if self.records.is_empty() {
            return Ok((&mut self.archive, ordinal));
        }
        let record = self
            .records
            .get(ordinal)
            .ok_or(ZipArtifactError::InvalidArchive)?;
        let prefix = self.offset();
        // Only the directory end metadata changes in this private view. Keep
        // local headers, raw names, payloads and descriptors at original offsets
        let offset = u64::try_from(record.start)
            .ok()
            .and_then(|v| v.checked_sub(prefix))
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(ZipArtifactError::InvalidArchive)?;
        let size = u32::try_from(record.len()).map_err(|_| ZipArtifactError::InvalidArchive)?;
        let mut end = b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00".to_vec();
        end.extend_from_slice(&size.to_le_bytes());
        end.extend_from_slice(&offset.to_le_bytes());
        end.extend_from_slice(&[0, 0]);
        let reader = Reader::ending_at(
            self.view,
            Patch {
                offset: record.end,
                bytes: end,
            },
        )
        .ok_or(ZipArtifactError::InvalidArchive)?;
        let config = Config {
            archive_offset: ArchiveOffset::Known(prefix),
        };
        self.archive = ZipArchive::with_config(config, reader)
            .map_err(|_| ZipArtifactError::InvalidArchive)?;
        if self.archive.len() != 1
            || self.archive.central_directory_start()
                != u64::try_from(record.start).map_err(|_| ZipArtifactError::InvalidArchive)?
        {
            return Err(ZipArtifactError::InvalidArchive);
        }
        Ok((&mut self.archive, 0))
    }
}

fn record_ranges(
    view: &View<impl Read + Seek>,
    layout: DirectoryLayout,
    count: usize,
) -> Result<Vec<Range<usize>>, ZipArtifactError> {
    let mut records = Vec::new();
    records
        .try_reserve_exact(count)
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    let mut start = usize::try_from(layout.start).map_err(|_| ZipArtifactError::InvalidArchive)?;
    let end = usize::try_from(layout.size)
        .ok()
        .and_then(|n| start.checked_add(n))
        .ok_or(ZipArtifactError::InvalidArchive)?;
    if read_u32(view, start) == Some(CENTRAL_ARCHIVE_EXTRA_SIGNATURE) {
        start = start
            .checked_add(central_variable_record_size(view, start, 8, 4, true)?)
            .ok_or(ZipArtifactError::InvalidArchive)?;
    }
    for _ in 0..count {
        let header = view
            .array::<34>(start)
            .ok_or(ZipArtifactError::InvalidArchive)?;
        if slice_u32_le(&header, 0) != Some(CENTRAL_FILE_HEADER_SIGNATURE) {
            return Err(ZipArtifactError::InvalidArchive);
        }
        let next = start
            .checked_add(central_file_header_size_from_slice(&header)?)
            .filter(|n| *n <= end)
            .ok_or(ZipArtifactError::InvalidArchive)?;
        records.push(start..next);
        start = next;
    }
    Ok(records)
}
