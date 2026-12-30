//! Install only the sealed traversal, independent of private staging leftovers

use super::super::{MAX_CHILD_BYTES, collection_search, file_digest};
use super::{
    Job, MAX_INDEX_BYTES, Result, SourceIdentity, Value, Workspace, collections, publish, sha256,
};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

impl Workspace {
    pub(super) fn publish(
        &self,
        capture: &Path,
        output: &Path,
        summary: &Value,
        control: &Job,
    ) -> Result<()> {
        self.check()?;
        control.check_cancelled()?;
        if SourceIdentity::sha256_file(capture)? != SourceIdentity::Sha256(self.source.clone()) {
            return Err("investigation source changed before publication".into());
        }
        if fs::read_dir(self.path.join("steps"))?.count() != self.next {
            return Err("unexpected traversal checkpoint".into());
        }
        let index = collections::read(&self.results, "investigation.json", MAX_INDEX_BYTES)?;
        if summary.get("index_sha256").and_then(Value::as_str) != Some(sha256(&index).as_str()) {
            return Err("investigation index changed before publication".into());
        }
        let inspect = |stage: &Path, writing: bool| {
            if !stage.metadata()?.is_dir() {
                return Err("expected investigation directory".into());
            }
            // Only committed captures in the sealed traversal may enter the package
            let mut count = 1usize;
            collection_search::visit_index(&index, |name, _| {
                control.check_cancelled()?;
                self.copy_child(stage, name, writing)?;
                count += 1;
                if name != "root" {
                    let file = format!("{name}.pcap");
                    let dest = stage.join(&file);
                    if writing {
                        let mut input = crate::input::regular_no_follow(&self.results.join(&file))?;
                        if input.metadata()?.len() > MAX_CHILD_BYTES as u64 {
                            return Err("oversize child capture".into());
                        }
                        io::copy(&mut input, &mut File::create_new(&dest)?)?;
                    }
                    if file_digest(&dest, MAX_CHILD_BYTES as u64)? != name {
                        return Err("published child changed".into());
                    }
                    count += 1;
                }
                Ok(())
            })?;
            if writing {
                File::create_new(stage.join("investigation.json"))?.write_all(&index)?;
            } else if collections::read(stage, "investigation.json", MAX_INDEX_BYTES)? != index
                || fs::read_dir(stage)?.count() != count
            {
                return Err("existing publication differs from investigation".into());
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        if output.try_exists()? {
            if !output.symlink_metadata()?.is_dir() {
                return Err("expected investigation directory".into());
            }
            return inspect(output, false);
        }
        if self.inspect_only {
            return Err("completed parent publication is missing".into());
        }
        Ok(publish::create_directory_with_precommit(
            output,
            |stage| inspect(stage, true),
            || {
                control.check_cancelled()?;
                self.check()
            },
        )?)
    }

    pub(super) fn copy_child(&self, stage: &Path, name: &str, writing: bool) -> Result<()> {
        let source = self.results.join(name);
        let dest = stage.join(name);
        if !writing {
            return collections::compare(&source, &dest);
        }
        fs::create_dir(&dest)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let mut input = crate::input::regular_no_follow(&entry.path())?;
            io::copy(
                &mut input,
                &mut File::create_new(dest.join(entry.file_name()))?,
            )?;
        }
        collections::verify_package(&dest)
    }
}
