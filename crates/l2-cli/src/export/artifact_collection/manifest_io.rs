//! Streamed manifest rendering, origin traversal, and temporary index cleanup

use super::ArtifactCollection;
use super::model::{ArtifactProvenance, IndexedArtifact, StoredProvenanceOnly};
use super::storage::{invalid, valid_sha256, write_provenance_json_lines};
use l2_workbench::job::RecoveryArtifactSample;
use std::{
    collections::HashSet,
    error::Error,
    ffi::OsString,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
};

impl ArtifactCollection {
    pub(in crate::export) fn first_artifact_sample(
        &self,
    ) -> Result<Option<RecoveryArtifactSample>, Box<dyn Error>> {
        // Read one bounded index row rather than loading the artifact inventory
        const MAX_INDEX_ROW_BYTES: u64 = 4_096;
        let file = File::open(&self.ordered_records_path)?;
        let mut reader = BufReader::new(file).take(MAX_INDEX_ROW_BYTES + 1);
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        if u64::try_from(line.len())? > MAX_INDEX_ROW_BYTES || !line.ends_with('\n') {
            return Err(invalid("artifact index row is incomplete or too large").into());
        }
        let record: IndexedArtifact = serde_json::from_str(line.trim_end())?;
        let sha256 = record
            .bucket_name
            .split_once('-')
            .and_then(|(_, digest)| l2_workbench::parse_sha256_digest(digest))
            .ok_or_else(|| invalid("artifact index has no valid content digest"))?;
        Ok(Some(RecoveryArtifactSample {
            sha256,
            byte_length: record.byte_length,
        }))
    }

    pub(in crate::export) fn file_names(&self) -> Result<HashSet<OsString>, Box<dyn Error>> {
        let mut names = HashSet::new();
        for record in self.ordered_records()? {
            names.insert(record.file_name.into());
        }
        Ok(names)
    }

    pub(in crate::export) fn visit_artifact_origins(
        &mut self,
        mut visitor: impl FnMut(&str, u64, &ArtifactProvenance) -> Result<(), Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        if let Some(records) = self.ordered_records.as_mut() {
            records.flush()?;
        }
        let mut ordered = BufReader::new(File::open(&self.ordered_records_path)?);
        let mut ordered_line = String::new();
        let mut provenance_line = String::new();
        loop {
            ordered_line.clear();
            if ordered.read_line(&mut ordered_line)? == 0 {
                break;
            }
            let record: IndexedArtifact = serde_json::from_str(ordered_line.trim_end())?;
            let path = self.provenance_path(&record);
            let mut lines = BufReader::new(File::open(path)?);
            loop {
                provenance_line.clear();
                if lines.read_line(&mut provenance_line)? == 0 {
                    break;
                }
                let stored: StoredProvenanceOnly =
                    serde_json::from_str(provenance_line.trim_end())?;
                visitor(&record.file_name, record.byte_length, &stored.provenance)?;
            }
        }
        Ok(())
    }

    pub(in crate::export) fn write_manifest_artifacts(
        &mut self,
        output: &mut impl Write,
    ) -> Result<(), Box<dyn Error>> {
        self.flush_index()?;
        let ordered = File::open(&self.ordered_records_path)?;
        let mut ordered = BufReader::new(ordered);
        let mut line = String::new();
        let mut first = true;
        loop {
            line.clear();
            if ordered.read_line(&mut line)? == 0 {
                break;
            }
            let indexed: IndexedArtifact = serde_json::from_str(line.trim_end())?;
            if !first {
                output.write_all(b",")?;
            }
            first = false;
            output.write_all(b"{\"file\":")?;
            serde_json::to_writer(&mut *output, &indexed.file_name)?;
            // The byte index already stores the digest used when this artifact was staged
            let digest = indexed
                .bucket_name
                .split_once('-')
                .map(|(_, digest)| digest)
                .filter(|digest| valid_sha256(digest))
                .ok_or_else(|| invalid("artifact index has no valid content digest"))?;
            output.write_all(b",\"sha256\":")?;
            serde_json::to_writer(&mut *output, digest)?;
            write!(
                output,
                ",\"byte_length\":{},\"provenance\":[",
                indexed.byte_length
            )?;
            let provenance_path = self.provenance_path(&indexed);
            write_provenance_json_lines(output, &provenance_path)?;
            output.write_all(b"]}")?;
        }
        Ok(())
    }

    pub(in crate::export) fn write_manifest_omissions(
        &mut self,
        output: &mut impl Write,
    ) -> Result<(), Box<dyn Error>> {
        let omitted_records = self
            .omitted_records
            .as_mut()
            .ok_or_else(|| invalid("artifact omission index is already closed"))?;
        omitted_records.flush()?;
        let mut records = BufReader::new(File::open(&self.omitted_records_path)?);
        let mut line = String::new();
        let mut first = true;
        output.write_all(b"{\"details\":[")?;
        loop {
            line.clear();
            if records.read_line(&mut line)? == 0 {
                break;
            }
            if !first {
                output.write_all(b",")?;
            }
            first = false;
            output.write_all(line.trim_end().as_bytes())?;
        }
        write!(
            output,
            "],\"details_retained\":{},\"details_not_retained\":{},\
             \"detail_bytes_retained\":{},\"unidentified\":{}}}",
            self.coverage.omission_details_retained,
            self.coverage.omission_details_not_retained,
            self.coverage.omission_detail_bytes_retained,
            self.coverage.unidentified_omissions
        )?;
        Ok(())
    }

    pub(in crate::export) fn cleanup_index(&mut self) -> Result<(), Box<dyn Error>> {
        // Ephemeral index files are removed immediately before publication; syncing them is wasted I/O
        drop(self.ordered_records.take());
        drop(self.omitted_records.take());
        fs::remove_dir_all(&self.index)?;
        Ok(())
    }

    fn flush_index(&mut self) -> Result<(), Box<dyn Error>> {
        if let Some(mut records) = self.ordered_records.take() {
            records.flush()?;
        }
        Ok(())
    }

    fn ordered_records(&self) -> Result<Vec<IndexedArtifact>, Box<dyn Error>> {
        let file = File::open(&self.ordered_records_path)?;
        BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str::<IndexedArtifact>(&line?).map_err(Into::into))
            .collect()
    }
}
