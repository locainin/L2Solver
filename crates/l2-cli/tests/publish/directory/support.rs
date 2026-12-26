use super::super::publish;
use super::super::publish::test_hooks::{self, TestFault};
use std::{error::Error, sync::Mutex};

pub(super) fn set_fault(fault: TestFault) {
    test_hooks::TEST_FAULT.with(|slot| slot.set(Some(fault)));
}

pub(super) fn replace_directory<T>(
    prepared: &publish::PreparedDirectoryReplacement,
    write: impl FnOnce(&std::path::Path) -> Result<T, Box<dyn Error>>,
) -> Result<T, publish::DirectoryPublishError> {
    publish::replace_directory_with_precommit(prepared, write, || Ok(())).map(|(result, _)| result)
}

pub(super) fn remember_reader_error(errors: &Mutex<Vec<String>>, message: String) {
    errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(message);
}
