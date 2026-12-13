use std::{error::Error, fmt};

#[derive(Debug)]
pub struct CorrelationError(String);

impl fmt::Display for CorrelationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for CorrelationError {}

pub type Result<T> = std::result::Result<T, CorrelationError>;

pub(super) fn invalid(message: impl Into<String>) -> CorrelationError {
    CorrelationError(message.into())
}

pub(super) struct Work {
    pub(super) maximum: u64,
    pub(super) used: u64,
}

impl Work {
    pub(super) fn charge(&mut self) -> Result<()> {
        if self.used == self.maximum {
            return Err(invalid("correlation work budget exhausted"));
        }
        self.used += 1;
        Ok(())
    }
}
