use super::{Options, paths, schema};
use crate::job::MemoryBudget;
use rusqlite::{Connection, OpenFlags};
use std::{
    error::Error,
    fs::{self, File},
    io,
    path::Path,
};

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Disk index schema, including truncated TCP prefix selection
pub const SCHEMA_VERSION: u32 = 7;

/// One `SQLite` index and content-addressed copies of its original capture sources
pub struct Store {
    pub(super) connection: Connection,
    pub(super) directory: paths::Directory,
    pub(super) sources: paths::Directory,
    pub(super) memory_budget: Option<MemoryBudget>,
    paged_cases: bool,
}

impl Store {
    /// Create a fresh index inside an existing output staging directory
    ///
    /// # Errors
    /// Rejects existing index files, invalid options, and storage failures
    pub fn create(directory: &Path, options: Options) -> Result<Self> {
        options.validate()?;
        let directory = paths::Directory::open(directory)?;
        let path = directory.path().join("index.sqlite");
        // Reserve the destination before SQLite opens it, so creation never replaces evidence
        File::create_new(&path)?;
        fs::create_dir(directory.path().join("sources"))?;
        let sources = paths::Directory::open(&directory.path().join("sources"))?;
        // SQLite resolves its pathname for journal files; it needs the checked physical path
        let database_path = fs::canonicalize(&path)?;
        let mut connection = Connection::open_with_flags(
            &database_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        schema::configure(&connection, options)?;
        schema::create(&mut connection)?;
        Ok(Self {
            connection,
            directory,
            sources,
            memory_budget: None,
            paged_cases: false,
        })
    }

    /// Open a published index without write authority
    ///
    /// # Errors
    /// Rejects non-regular indexes, older indexes requiring a rebuild, and storage failures
    pub fn open(directory: &Path, options: Options) -> Result<Self> {
        options.validate()?;
        let directory = paths::Directory::open(directory)?;
        let sources = paths::Directory::open(&directory.path().join("sources"))?;
        let path = directory.path().join("index.sqlite");
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(invalid("index must be a regular file"));
        }
        let connection = Connection::open_with_flags(
            fs::canonicalize(&path)?,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        schema::configure(&connection, options)?;
        schema::validate(&connection)?;
        Ok(Self {
            connection,
            directory,
            sources,
            memory_budget: None,
            paged_cases: false,
        })
    }

    /// Opt this extraction handle into paged native Cases on 64-bit platforms
    ///
    /// Opening a Store always starts in legacy mode. This policy is never read
    /// from the capture, the index or a previously cached Case
    pub const fn enable_paged_cases(&mut self) {
        self.paged_cases = cfg!(target_pointer_width = "64");
    }

    /// Whether subsequent investigations may use the paged Case policy
    #[must_use]
    pub const fn paged_cases_enabled(&self) -> bool {
        self.paged_cases
    }

    /// Attach the shared budget used by subsequently constructed evidence Cases
    ///
    /// # Errors
    /// Returns an error if a budget has already been attached to this Store
    pub fn set_memory_budget(&mut self, budget: MemoryBudget) -> Result<()> {
        if self.memory_budget.is_some() {
            return Err(invalid("store memory budget is already set"));
        }
        self.memory_budget = Some(budget);
        Ok(())
    }

    /// Return the budget used for evidence Cases, if one was attached
    #[must_use]
    pub const fn memory_budget(&self) -> Option<&MemoryBudget> {
        self.memory_budget.as_ref()
    }

    pub(super) fn read_snapshot<T>(&self, visitor: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        let snapshot = self
            .connection
            .is_autocommit()
            .then(|| self.connection.unchecked_transaction())
            .transpose()?;
        let result = visitor(self);
        match (snapshot, result) {
            (Some(snapshot), Ok(value)) => {
                snapshot.commit()?;
                Ok(value)
            }
            (Some(_) | None, Err(error)) => Err(error),
            (None, Ok(value)) => Ok(value),
        }
    }
}

pub(super) fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}
